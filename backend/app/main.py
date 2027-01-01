# SPDX-License-Identifier: AGPL-3.0-or-later
"""kertivo — API FastAPI + interface : inventaire des certificats d'une infrastructure (hyperviseurs VMware, Proxmox,
Hyper-V, XCP-ng, KVM ; BMC ; switchs ; applis HTTPS ; annuaires LDAPS), alertes d'expiration, renouvellement par
autorité interne ou ACME, installation par l'API de l'équipement.

Administration commune : ksocle (copie figée dans app/_vendor) — premier démarrage, Accès & sécurité, Système,
Mises à jour, Sécurité, Configuration (fichier unique : section `settings`), Alertes, Journal d'audit, Sauvegarde de
l'application (.kbak), Ports, À propos. Tables du socle dans <données>/socle.sqlite, celles de kertivo dans
<données>/kertivo.sqlite.

API : /api/v1/* ; sans identité : 401 (publics : /api/v1/health, la racine et la CRL des autorités internes, que
les clients doivent pouvoir télécharger). Rôles : reader (consultation) ⊂ operator (+ lancer une collecte) ⊂ admin
(tout le reste : cibles, identifiants, autorités, ACME, règles, renouvellement, téléchargement d'une clé privée)."""
from __future__ import annotations

import asyncio
import functools
import inspect
import datetime as dt
import ipaddress
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

import ksocle
from ksocle.admin import Appli, Socle, restauration_au_demarrage, assainir_au_demarrage
from ksocle.admin.scelles import exiger
from ksocle.admin.acces import verifier_mdp
from ksocle.admin.messages import Refus
from ksocle.admin.routes import lire_ports_js
from ksocle.cache import installer_cache

from . import acme, adresses, certs, export, messages, sondes, surveillance, textes
from ksocle.appliance import sante as sante_service
from ksocle.appliance import travaux
from .autorite import Autorite, ErreurAutorite, TYPES_CLE, limites_noms
from .coffre import Coffre, ErreurCoffre, cle_maitresse, verifier_temoin
from .connecteurs import ErreurConnecteur, charger
from .db import Base, chemin, dj, j, maintenant
from .defis import RepondeurHttp
from .inventaire import PLATEFORMES, TYPES_CIBLE, Inventaire
from .renouvellement import ErreurRenouvellement, Renouvellement
from .transport import normaliser_empreinte

VERSION = "0.0.1-alpha"
HERE = Path(__file__).resolve().parent
STATIC = HERE / "static"
MAX_CORPS = 2 * 1024 * 1024

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("kertivo")
messages.installer()

HOTE_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def secrets_en_fichiers(noms: tuple[str, ...], env=os.environ) -> None:
    """Secrets Docker : <NOM>_FILE lu au démarrage quand <NOM> est vide (4 Kio au plus, absent = erreur)."""
    for nom in noms:
        f = env.get(f"{nom}_FILE", "").strip()
        if not f or env.get(nom, "").strip():
            continue
        with open(f, "rb") as h:
            v = h.read(4097)
        if len(v) > 4096:
            raise RuntimeError(f"{nom}_FILE : fichier de plus de 4 Kio")
        env[nom] = v.decode().strip()


secrets_en_fichiers(("KERTIVO_CLE_PASSERELLE",))


def donnees() -> Path:
    return Path(os.environ.get("KERTIVO_DONNEES") or os.environ.get("KERTIVO_DATA") or "/data")


def port_acme() -> int | None:
    v = os.environ.get("KERTIVO_PORT_ACME", "8081").strip()
    if v in ("", "0", "non", "off"):
        return None
    p = int(v)
    if not 1 <= p <= 65535:
        raise RuntimeError("KERTIVO_PORT_ACME : 1 à 65535, ou 0 pour désactiver")
    return p


# ---------------------------------------------------------------------------------------------- assemblage
DONNEES = donnees()
DONNEES.mkdir(parents=True, exist_ok=True)
os.environ["KERTIVO_DONNEES"] = str(DONNEES)
os.environ.setdefault("KERTIVO_DEPOT_MAJ", "komavil/kertivo")
restauration_au_demarrage(DONNEES)                    # restauration posée en attente : avant d'ouvrir les bases
assainir_au_demarrage("kertivo", DONNEES / "socle.sqlite")     # appliance : base écrite machine éteinte, avant de l'ouvrir
base = Base(chemin(DONNEES))
coffre = Coffre(cle_maitresse(DONNEES))
verifier_temoin(coffre, base)
autorite = Autorite(base, coffre)
appli = Appli.depuis_env("kertivo", VERSION, base=DONNEES / "socle.sqlite")
appli.confirmer_acces = True             # identité redemandée pour ouvrir un accès, changer ou lire une sauvegarde
appli.corps_max = MAX_CORPS
socle = Socle(appli, surveillance.TITRES)
# la route compte elle-même (certs.MAX_PEM)
socle.envois["/api/v1/targets/{cid}/import"] = None
repondeur = RepondeurHttp("0.0.0.0", port_acme()) if port_acme() else None


def reglages() -> dict:
    v = socle.stock.reglage("kertivo_reglages") or {}
    try:
        return surveillance.valider_reglages(v)
    except ValueError:
        return dict(surveillance.REGLAGES_DEFAUT)


inventaire = Inventaire(base, coffre, float(reglages()["delai_sonde_s"]))
renouv = Renouvellement(base, coffre, inventaire, autorite, repondeur)
adresses.regler(reglages()["adresses_admises"])


def _ecrire_reglages(v: dict) -> None:
    socle.stock.poser("kertivo_reglages", surveillance.valider_reglages(v))
    inventaire.delai = float(reglages()["delai_sonde_s"])
    adresses.regler(reglages()["adresses_admises"])


socle.config.section("settings", reglages, _ecrire_reglages, surveillance.SCHEMA_REGLAGES)
socle.alertes.verifier = lambda: surveillance.problemes(base, reglages())
socle.alertes.rapport_texte = lambda langue: surveillance.rapport(base, reglages(), langue)
socle.ports = lambda: lire_ports_js(STATIC / "ports-data.js")
socle.publiques |= {"/api/v1/health"}
socle.regles += [
    (("POST",), "/api/v1/collect", "operator"),
]
# collecte d'une cible : POST /api/v1/collect/<id> (préfixe /api/v1/collect, opérateur) ; l'ancienne forme
# /api/v1/targets/<id>/collect reste réservée à l'administrateur (règles par préfixe du socle ; revue 0.0.1 A-07)


def _decrire(racine: Path) -> list:
    """Aperçu d'une sauvegarde (.kbak) : contenu de kertivo.sqlite."""
    import sqlite3
    f = racine / "kertivo.sqlite"
    if not f.is_file():
        return []
    c = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
    try:
        return [(fr, en, c.execute(f"SELECT count(*) FROM {t}").fetchone()[0])
                for t, fr, en in (("cibles", "Cibles", "Targets"), ("emplacements", "Certificats suivis",
                                                                    "Watched certificates"),
                                  ("autorites", "Autorités internes", "Internal authorities"),
                                  ("regles", "Règles de renouvellement", "Renewal rules"))]
    except sqlite3.Error:
        return []
    finally:
        c.close()


socle.sauvegarde.decrire = _decrire


def _durcissement() -> list[dict]:
    return [{"id": "kertivo_coffre", "etat": "ok", "titre_fr": "Secrets chiffrés", "titre_en": "Encrypted secrets",
             "detail_fr": "identifiants, clés des autorités, des comptes ACME et des certificats : AES-256-GCM",
             "detail_en": "credentials, authority, ACME account and certificate keys: AES-256-GCM"},
            {"id": "kertivo_epinglage", "etat": "ok", "titre_fr": "Connexions aux équipements vérifiées",
             "titre_en": "Verified device connections",
             "detail_fr": "empreinte approuvée ou autorité vérifiée avant tout envoi d'identifiant",
             "detail_en": "approved fingerprint or verified authority before any credential is sent"}]


socle.securite.durcissement = _durcissement


# ---------------------------------------------------------------------------------------------- tâches de fond
async def boucle_collecte():
    while True:
        try:
            await asyncio.to_thread(collecter_dues)
        except Exception:
            log.exception("tour de collecte en échec")
        await asyncio.sleep(300)


def collecter_dues() -> int:
    if travaux.en_pause():               # mise à jour en train d'être mise en service : au tour suivant
        return 0
    h = reglages()["intervalle_collecte_h"] * 3600
    t = maintenant()
    n = 0
    for c in base.lire("SELECT id, derniere_collecte FROM cibles WHERE actif=1"):
        if travaux.en_pause():
            return n
        if c["derniere_collecte"] is None or t - c["derniere_collecte"] >= h:
            inventaire.collecter(c["id"])
            n += 1
    return n


async def boucle_renouvellement():
    await asyncio.sleep(60)
    while True:
        try:
            if reglages()["renouvellement_auto"]:
                for r in await asyncio.to_thread(renouv.tour):
                    socle.audit.ecrire("kertivo", "auto", "certificate.renew", str(r.get("id")),
                                       {"etat": r["etat"], "cle": r.get("cle")}, "ok" if r["etat"] == "ok" else "echec",
                                       "")
        except Exception:
            log.exception("tour de renouvellement en échec")
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(_app):
    socle.demarre = time.time()
    # ici et pas à l'import : kertivo-ctl importe ce module pendant que le service tourne
    travaux.demarrer(DONNEES, "kertivo")
    base.ecrire("UPDATE renouvellements SET fin=?, etat='echec', erreur_cle='renouvellement.interrompu', erreur='service "
                "arrêté pendant le renouvellement' WHERE etat='en_cours'", (maintenant(),))
    if repondeur is not None:
        # écoute seulement pendant une commande http-01 (defis.RepondeurHttp.preparer / nettoyer)
        log.info("répondeur ACME http-01 : port %s, ouvert seulement pendant un défi", repondeur.port)
    app.state.taches = taches = [asyncio.create_task(x) for x in (
        sante_service.relancee(socle.maj.boucle), socle.alertes.boucle(), socle.sauvegarde.boucle(), sante_service.relancee(socle.securite.boucle), sante_service.relancee(socle.coupure.boucle), boucle_collecte(), boucle_renouvellement())]
    yield
    for t in taches:
        t.cancel()
    if repondeur is not None:
        repondeur.arreter()


travaux.suivre_sauvegarde(socle.sauvegarde)
app = FastAPI(title="kertivo", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
socle.installer(app)

# appliance immuable (.iso / .ova) : page Système immuable, relais du moteur root (absent dans le conteneur)
from ksocle.appliance.page import installer as installer_immuable  # noqa: E402

immuable = installer_immuable(app, socle, "kertivo")
# administration du système de l'appliance : réservée à une personne, jamais à un jeton d'API (comme kuvago)
socle.humains.append((("POST", "PUT", "PATCH", "DELETE"), "/api/v1/immuable", False))
installer_cache(app)


def route(methode: str, *chemins: str):
    def deco(f):
        if inspect.iscoroutinefunction(f):
            @functools.wraps(f)
            async def servi(*a, **k):
                return textes.reponse(await f(*a, **k), messages.CHAMPS_MOTEUR, messages.texte_saisi)
        else:
            @functools.wraps(f)
            def servi(*a, **k):
                return textes.reponse(f(*a, **k), messages.CHAMPS_MOTEUR, messages.texte_saisi)
        for c in chemins:
            app.add_api_route(c, servi, methods=[methode])
        return f
    return deco


def ident(request: Request):
    return request.state.identite


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def audit(request: Request, action: str, objet: str = "", detail=None, resultat: str = "ok") -> None:
    i = ident(request)
    socle.audit.ecrire(i.utilisateur if i else "?", i.methode if i else "", action, objet, detail, resultat,
                       _ip(request))


async def lire_borne(request: Request, maxi: int, taille: str) -> bytes:
    """Corps compté pendant la réception : coupé dès la limite passée, longueur annoncée ou non (revue 0.0.1 A-10)."""
    lg = request.headers.get("content-length", "")
    if lg.isdigit() and int(lg) > maxi:
        raise messages.refus(413, "kv.trop_gros", max=taille)
    morceaux, n = [], 0
    async for m in request.stream():
        n += len(m)
        if n > maxi:
            raise messages.refus(413, "kv.trop_gros", max=taille)
        morceaux.append(m)
    return b"".join(morceaux)


async def corps(request: Request) -> dict:
    brut = await lire_borne(request, MAX_CORPS, "2 Mio")
    if not brut:
        return {}
    import json
    try:
        d = json.loads(brut)
    except (ValueError, RecursionError):
        raise messages.refus(400, "kv.invalide", "JSON illisible") from None
    if not isinstance(d, dict):
        raise messages.refus(400, "kv.invalide", "objet JSON attendu")
    return d


def th(f, *a, **k):
    return asyncio.to_thread(f, *a, **k)


def _err(e: Exception, code: int = 422):
    """Erreur d'un moteur → réponse lisible."""
    cle = getattr(e, "cle", "kv.invalide")
    return messages.refus(code, cle, getattr(e, "detail", str(e)))


# ---------------------------------------------------------------------------------------------- santé, types
@route("GET", "/api/v1/health")
def sante():
    return sante_service.reponse({"version": VERSION, "appli": "kertivo"},
                                 [lambda: base.un("SELECT count(*) AS n FROM cibles"), lambda: socle.stock.reglage("oidc")],
                                 getattr(app.state, "taches", ()), garde=socle.garde)


@route("GET", "/api/v1/types")
def types():
    t = charger()
    return {
        "types": [{"id": "sonde", "deploiement": False, "port": None}] +
                 [{"id": k, "deploiement": v.deploiement, "port": v.port_defaut} for k, v in sorted(t.items())],
        "plateformes": list(PLATEFORMES), "protocoles": list(sondes.PROTOCOLES), "ports": sondes.PORTS_DEFAUT,
        "types_cle": list(TYPES_CLE), "defis": ["http-01", "dns-01"], "port_acme": repondeur.port if repondeur else None,
        "suggestions": SUGGESTIONS,
    }


# ports usuels des services d'infrastructure, proposés par l'interface (aucun balayage : l'administrateur choisit)
SUGGESTIONS = [
    {"id": "esxi", "plateforme": "vmware", "type": "sonde", "protocole": "tls", "port": 443},
    {"id": "vcenter", "plateforme": "vmware", "type": "vcenter", "protocole": "tls", "port": 443},
    {"id": "proxmox_ve", "plateforme": "proxmox", "type": "proxmox", "protocole": "tls", "port": 8006},
    {"id": "proxmox_bs", "plateforme": "proxmox", "type": "sonde", "protocole": "tls", "port": 8007},
    {"id": "winrm", "plateforme": "hyperv", "type": "sonde", "protocole": "tls", "port": 5986},
    {"id": "rdp", "plateforme": "hyperv", "type": "sonde", "protocole": "rdp", "port": 3389},
    {"id": "wac", "plateforme": "hyperv", "type": "sonde", "protocole": "tls", "port": 443},
    {"id": "xapi", "plateforme": "xcpng", "type": "xapi", "protocole": "tls", "port": 443},
    {"id": "libvirt", "plateforme": "kvm", "type": "sonde", "protocole": "tls", "port": 16514},
    {"id": "cockpit", "plateforme": "kvm", "type": "sonde", "protocole": "tls", "port": 9090},
    {"id": "bmc_redfish", "plateforme": "bmc", "type": "redfish", "protocole": "tls", "port": 443},
    {"id": "switch_https", "plateforme": "reseau", "type": "sonde", "protocole": "tls", "port": 443},
    {"id": "ldaps", "plateforme": "annuaire", "type": "sonde", "protocole": "tls", "port": 636},
    {"id": "ldap_starttls", "plateforme": "annuaire", "type": "sonde", "protocole": "ldap", "port": 389},
    {"id": "https", "plateforme": "appli", "type": "sonde", "protocole": "tls", "port": 443},
    {"id": "smtp", "plateforme": "appli", "type": "sonde", "protocole": "smtp", "port": 25},
]


# ---------------------------------------------------------------------------------------------- tableau de bord
def _ligne(r: dict, t: dt.datetime) -> dict:
    f = dj(r["fiche"], {})
    return {"id": r["id"], "cible_id": r["cible_id"], "cible": r["cible"], "plateforme": r["plateforme"],
            "hote": r["hote"], "emplacement": r["emplacement"], "libelle": r["libelle"], "service": r["service"],
            "empreinte": r["empreinte"], "cn": f.get("cn", ""), "noms": f.get("noms", []),
            "emetteur": f.get("emetteur_cn") or f.get("emetteur", ""), "fin": r["fin"],
            "jours": round(certs.jours_restants(r["fin"], t), 1), "constats": dj(r["constats"], []),
            "deployable": bool(r["deployable"]), "present": bool(r["present"]), "auto_signe": f.get("auto_signe"),
            "cle": f.get("cle"), "taille_cle": f.get("taille_cle"), "regle_id": r.get("regle_id"),
            "dernier_vu": r["dernier_vu"]}


SQL_LIGNES = ("SELECT e.*, c.fiche, c.fin, ci.nom AS cible, ci.plateforme, ci.hote, g.id AS regle_id "
              "FROM emplacements e JOIN certificats c ON c.empreinte=e.empreinte JOIN cibles ci ON ci.id=e.cible_id "
              "LEFT JOIN regles g ON g.emplacement_id=e.id")


def _etat(ligne: dict, seuils: list[int]) -> str:
    if ligne["jours"] < 0:
        return "expire"
    if ligne["jours"] <= min(seuils):
        return "critique"
    if ligne["jours"] <= max(seuils):
        return "echeance"
    if any(c["niveau"] in ("critique", "attention") for c in ligne["constats"]):
        return "attention"
    return "ok"


@route("GET", "/api/v1/dashboard")
def tableau():
    t = dt.datetime.now(dt.timezone.utc)
    seuils = reglages()["seuils_jours"]
    lignes = [_ligne(r, t) for r in base.lire(SQL_LIGNES + " WHERE e.present=1")]
    etats = {"expire": 0, "critique": 0, "echeance": 0, "attention": 0, "ok": 0}
    par_plateforme: dict[str, dict] = {}
    calendrier = [0] * 12                     # échéances des 12 prochains mois (30 jours)
    for x in lignes:
        e = _etat(x, seuils)
        x["etat"] = e
        etats[e] += 1
        p = par_plateforme.setdefault(x["plateforme"], {"total": 0, "probleme": 0})
        p["total"] += 1
        p["probleme"] += e != "ok"
        if 0 <= x["jours"] < 360:
            calendrier[int(x["jours"] // 30)] += 1
    prochains = sorted([x for x in lignes if x["service"] != "racine"], key=lambda x: x["jours"])[:10]
    cibles = base.lire("SELECT etat, count(*) AS n FROM cibles WHERE actif=1 GROUP BY etat")
    renouvs = base.lire("SELECT r.id, r.etat, r.debut, r.fin, r.declencheur, e.libelle, ci.nom AS cible "
                        "FROM renouvellements r LEFT JOIN emplacements e ON e.id=r.emplacement_id "
                        "LEFT JOIN cibles ci ON ci.id=e.cible_id ORDER BY r.id DESC LIMIT 8")
    return {"total": len(lignes), "etats": etats, "plateformes": par_plateforme, "calendrier": calendrier,
            "prochains": prochains, "cibles": {c["etat"]: c["n"] for c in cibles}, "renouvellements": renouvs,
            "seuils": seuils, "regles": base.un("SELECT count(*) AS n FROM regles WHERE actif=1")["n"],
            "autorites": base.un("SELECT count(*) AS n FROM autorites WHERE active=1")["n"]}


# ---------------------------------------------------------------------------------------------- certificats
@route("GET", "/api/v1/certificates")
def liste_certificats(q: str = "", etat: str = "", plateforme: str = "", cible: int | None = None,
                      absents: bool = False, tri: str = "jours", limite: int = 200, debut: int = 0):
    t = dt.datetime.now(dt.timezone.utc)
    seuils = reglages()["seuils_jours"]
    sql, p = SQL_LIGNES + " WHERE 1=1", []
    if not absents:
        sql += " AND e.present=1"
    if plateforme:
        sql += " AND ci.plateforme=?"
        p.append(plateforme)
    if cible is not None:
        sql += " AND ci.id=?"
        p.append(cible)
    lignes = [_ligne(r, t) for r in base.lire(sql, p)]
    q = q.strip().lower()[:100]
    sortie = []
    for x in lignes:
        x["etat"] = _etat(x, seuils)
        if etat and x["etat"] != etat:
            continue
        if q and q not in " ".join([x["cible"], x["hote"], x["libelle"], x["cn"], x["emetteur"], x["empreinte"],
                                    *x["noms"]]).lower():
            continue
        sortie.append(x)
    cle = {"jours": lambda x: x["jours"], "cible": lambda x: (x["cible"].lower(), x["jours"]),
           "cn": lambda x: (x["cn"].lower(), x["jours"]), "emetteur": lambda x: (x["emetteur"].lower(), x["jours"]),
           "plateforme": lambda x: (x["plateforme"], x["jours"])}.get(tri.lstrip("-"), lambda x: x["jours"])
    sortie.sort(key=cle, reverse=tri.startswith("-"))
    limite = max(1, min(int(limite), 1000))
    return {"total": len(sortie), "elements": sortie[max(0, debut):max(0, debut) + limite]}


@route("GET", "/api/v1/certificates/{eid}")
def fiche_certificat(eid: int):
    t = dt.datetime.now(dt.timezone.utc)
    r = base.un(SQL_LIGNES + " WHERE e.id=?", (eid,))
    if r is None:
        raise messages.introuvable("emplacement")
    x = _ligne(r, t)
    x["etat"] = _etat(x, reglages()["seuils_jours"])
    chaine = []
    for e in dj(r["chaine"], []):
        c = base.un("SELECT fiche FROM certificats WHERE empreinte=?", (e,))
        if c:
            chaine.append(dj(c["fiche"], {}))
    x["chaine"] = chaine
    x["historique"] = base.lire("SELECT date, ancienne, nouvelle, origine FROM historique WHERE emplacement_id=? "
                                "ORDER BY id DESC LIMIT 50", (eid,))
    g = base.un("SELECT * FROM regles WHERE emplacement_id=?", (eid,))
    x["regle"] = _regle_publique(g) if g else None
    x["renouvellements"] = base.lire("SELECT id, debut, fin, etat, declencheur, auteur, nouvelle, erreur_cle, erreur "
                                     "FROM renouvellements WHERE emplacement_id=? ORDER BY id DESC LIMIT 20", (eid,))
    x["cle_detenue"] = bool(base.un("SELECT 1 FROM cles WHERE empreinte=?", (r["empreinte"],)))
    return x


@route("GET", "/api/v1/pem/{empreinte}")
def pem_certificat(empreinte: str):
    try:
        e = normaliser_empreinte(empreinte)
    except ValueError:
        raise messages.introuvable("certificat") from None
    c = base.un("SELECT pem, fiche FROM certificats WHERE empreinte=?", (e,))
    if c is None:
        raise messages.introuvable("certificat")
    nom = export.nom_fichier(dj(c["fiche"], {}).get("cn") or e[:16])
    return Response(c["pem"], media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{nom}.crt"'})


def _reauth(request: Request, valeur) -> None:
    """Ré-authentification d'un compte local (mot de passe ou code TOTP), comme les actions sensibles du socle
    (§ 3.4, refus 401 auth.reauth : l'interface redemande et rejoue). Comptes OIDC / AD / passerelle : leur
    fournisseur d'identité porte cette exigence."""
    i = ident(request)
    if i.methode != "local":
        return
    exiger(socle.garde, "comptes", i.utilisateur)
    r = socle.stock.lire("SELECT hash, totp_secret, totp_etat FROM socle_comptes WHERE utilisateur=?",
                         (i.utilisateur,))
    v = valeur if isinstance(valeur, str) else ""
    if r and v and (verifier_mdp(v, r[0]["hash"]) or
                    (r[0]["totp_etat"] == "on" and socle.acces._totp_ok(r[0]["totp_secret"], v, i.utilisateur))):
        return
    raise Refus(401, "auth.reauth")


@route("POST", "/api/v1/download/{empreinte}")
async def telecharger(empreinte: str, request: Request):
    """Certificat + chaîne + clé privée (si kertivo la détient) : archive PEM, PKCS#12 ou paquet Windows.
    Administrateur ; la clé privée exige de retaper le nom commun (confirmation) et, pour un compte local, le mot
    de passe ou un code TOTP (reauth) ; audité, refus compris."""
    d = await corps(request)
    try:
        e = normaliser_empreinte(empreinte)
    except ValueError:
        raise messages.introuvable("certificat") from None
    c = base.un("SELECT pem, fiche FROM certificats WHERE empreinte=?", (e,))
    if c is None:
        raise messages.introuvable("certificat")
    fiche_ = dj(c["fiche"], {})
    fmt = d.get("format") or "pem"
    if fmt not in ("pem", "pem_cle", "pfx", "windows"):
        raise messages.refus(400, "kv.invalide", "format : pem, pem_cle, pfx ou windows")
    chaine = _chaine_connue(c["pem"])
    cle_pem = None
    if fmt != "pem":
        k = base.un("SELECT cle FROM cles WHERE empreinte=?", (e,))
        if k is None:
            raise messages.refus(404, "kv.cle_absente")
        attendu = fiche_.get("cn") or e[:16]
        if str(d.get("confirmation", "")).strip() != attendu:
            raise messages.refus(400, "kv.confirmation", attendu=attendu)
        try:
            _reauth(request, d.get("reauth"))        # clé privée : mot de passe ou TOTP redemandé (revue 0.0.1 A-02)
        except Refus:
            audit(request, "certificate.key_download", e, {"format": fmt}, "refus")
            raise
        cle_pem = coffre.dechiffrer(k["cle"], f"cles:cle:{e}")
    nom = export.nom_fichier(fiche_.get("cn") or e[:16])
    try:
        if fmt in ("pem", "pem_cle"):
            data, typ, fichier = export.archive_pem(c["pem"], chaine, cle_pem, nom), "application/zip", f"{nom}.zip"
        elif fmt == "pfx":
            data = export.pfx(c["pem"], cle_pem, chaine, str(d.get("mot_de_passe", "")), nom)
            typ, fichier = "application/x-pkcs12", f"{nom}.pfx"
        else:
            data = export.paquet_windows(c["pem"], cle_pem, chaine, str(d.get("mot_de_passe", "")))
            typ, fichier = "application/zip", f"{nom}-windows.zip"
    except ValueError as x:
        raise messages.refus(400, "kv.invalide", str(x)) from None
    if cle_pem:
        audit(request, "certificate.key_download", e[:16], {"format": fmt, "cn": fiche_.get("cn")})
    return Response(data, media_type=typ, headers={"Content-Disposition": f'attachment; filename="{fichier}"',
                                                   "Cache-Control": "no-store"})


def _chaine_connue(pem: str) -> list[str]:
    """Intermédiaires et racine connus (déjà vus) qui ont émis ce certificat, dans l'ordre."""
    c = x509.load_pem_x509_certificate(pem.encode())
    chaine, courant = [], c
    candidats = [x509.load_pem_x509_certificate(r["pem"].encode()) for r in base.lire(
        "SELECT pem FROM certificats WHERE json_extract(fiche, '$.autorite')=1 LIMIT 2000")]
    candidats += [x509.load_pem_x509_certificate(r["pem"].encode()) for r in base.lire("SELECT pem FROM autorites")]
    for _ in range(8):
        if certs.auto_signe(courant):
            break
        e = next((a for a in candidats if a.subject == courant.issuer and certs.emis_par(courant, a)), None)
        if e is None or certs.pem(e) in chaine:
            break
        chaine.append(certs.pem(e))
        courant = e
    return chaine


# ---------------------------------------------------------------------------------------------- cibles
def _cible_publique(c: dict) -> dict:
    d = {k: v for k, v in c.items() if k != "secret"}
    d["options"] = dj(c.get("options"), {})
    d["identifiants"] = bool(c.get("secret"))
    d["nb_certificats"] = base.un("SELECT count(*) AS n FROM emplacements WHERE cible_id=? AND present=1",
                                  (c["id"],))["n"]
    return d


def _valider_hote(h: str) -> str:
    h = (h or "").strip()
    try:
        return str(ipaddress.ip_address(h.strip("[]")))
    except ValueError:
        pass
    if not HOTE_RE.match(h) or ".." in h:
        raise messages.refus(400, "kv.invalide", "nom d'hôte ou adresse IP invalide")
    return h.lower()


def _valider_cible(d: dict, ancienne: dict | None = None) -> dict:
    a = ancienne or {}
    nom = str(d.get("nom", a.get("nom", ""))).strip()
    if not 1 <= len(nom) <= 80 or any(ord(ch) < 32 for ch in nom):
        raise messages.refus(400, "kv.invalide", "nom : 1 à 80 caractères")
    typ = d.get("type", a.get("type", "sonde"))
    if typ not in TYPES_CIBLE:
        raise messages.refus(400, "kv.invalide", f"type : {', '.join(TYPES_CIBLE)}")
    plateforme = d.get("plateforme", a.get("plateforme", "autre"))
    if plateforme not in PLATEFORMES:
        raise messages.refus(400, "kv.invalide", "plateforme inconnue")
    hote = _valider_hote(d.get("hote", a.get("hote", "")))
    port = d.get("port", a.get("port"))
    if port in ("", None):
        port = None
    else:
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise messages.refus(400, "kv.invalide", "port : entier") from None
        if not 1 <= port <= 65535:
            raise messages.refus(400, "kv.invalide", "port : 1 à 65535")
    protocole = d.get("protocole", a.get("protocole", "tls")) or "tls"
    if protocole not in sondes.PROTOCOLES or (typ != "sonde" and protocole != "tls"):
        raise messages.refus(400, "kv.invalide", "protocole inconnu (API : tls seulement)")
    sni = (d.get("sni", a.get("sni")) or "").strip() or None
    if sni:
        sni = _valider_hote(sni)
    verification = d.get("verification", a.get("verification", "epingle"))
    if verification not in ("epingle", "autorite"):
        raise messages.refus(400, "kv.invalide", "vérification : epingle ou autorite")
    autorites_pem = d.get("autorites_pem", a.get("autorites_pem")) or None
    if autorites_pem is not None and not isinstance(autorites_pem, str):
        raise messages.refus(400, "kv.invalide", "autorites_pem : texte PEM")
    if autorites_pem:
        try:
            certs.lire(autorites_pem)
        except certs.ErreurCertificat as e:
            raise messages.refus(400, "certificat", str(e)) from None
    options = d.get("options", dj(a.get("options"), {})) or {}
    if not isinstance(options, dict) or len(str(options)) > 4000:
        raise messages.refus(400, "kv.invalide", "options : objet de 4 Ko au plus")
    return {"nom": nom, "type": typ, "plateforme": plateforme, "hote": hote, "port": port, "protocole": protocole,
            "sni": sni, "verification": verification, "autorites_pem": autorites_pem, "options": j(options),
            "actif": int(bool(d.get("actif", a.get("actif", True))))}


def _identifiants(d: dict) -> dict | None:
    v = d.get("identifiants")
    if v is None:
        return None
    if not isinstance(v, dict):
        raise messages.refus(400, "kv.invalide", "identifiants : objet")
    propres = {k: str(v[k]) for k in ("utilisateur", "mot_de_passe", "jeton_id", "jeton") if v.get(k)}
    if any(len(x) > 1024 for x in propres.values()):
        raise messages.refus(400, "kv.invalide", "identifiant trop long")
    return propres


@route("GET", "/api/v1/targets")
def liste_cibles():
    return [_cible_publique(c) for c in base.lire("SELECT * FROM cibles ORDER BY nom")]


@route("GET", "/api/v1/targets/{cid}")
def une_cible(cid: int):
    c = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if c is None:
        raise messages.introuvable("cible")
    return _cible_publique(c)


@route("POST", "/api/v1/targets/read-certificate")
async def relever(request: Request):
    """Certificat présenté par le port d'API d'une cible (avant de l'approuver) — aucun identifiant envoyé."""
    d = await corps(request)
    v = _valider_cible({**d, "nom": d.get("nom") or "relevé"})
    try:
        return await th(inventaire.relever_api, v)
    except sondes.ErreurSonde as e:
        raise _err(e, 502) from None


@route("POST", "/api/v1/targets")
async def creer_cible(request: Request):
    d = await corps(request)
    v = _valider_cible(d)
    if v["type"] != "sonde" and v["verification"] == "epingle":
        try:
            v["empreinte"] = normaliser_empreinte(str(d.get("empreinte", "")))
        except ValueError:
            raise messages.refus(400, "kv.empreinte_requise") from None
    else:
        v["empreinte"] = None
    if base.un("SELECT 1 FROM cibles WHERE nom=?", (v["nom"],)):
        raise messages.refus(409, "kv.existe", quoi=v["nom"])
    ids = _identifiants(d)               # contrôlés avant toute écriture : un refus ne laisse aucune cible à moitié
    t = maintenant()
    cols = list(v) + ["cree", "modifie"]
    with base.transaction() as cx:
        cid = cx.execute(f"INSERT INTO cibles ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                         (*v.values(), t, t)).lastrowid
        if ids:
            cx.execute("UPDATE cibles SET secret=? WHERE id=?", (coffre.chiffrer(ids, f"cibles:secret:{cid}"), cid))
    audit(request, "target.create", v["nom"], {"type": v["type"], "hote": v["hote"], "port": v["port"]})
    return une_cible(cid)


@route("POST", "/api/v1/targets/batch")
async def creer_lot(request: Request):
    """Ajout en lot de cibles « sonde » : une ligne par hôte, mêmes port / protocole / plateforme."""
    d = await corps(request)
    hotes = [h.strip() for h in str(d.get("hotes", "")).replace(",", "\n").splitlines() if h.strip()]
    if not 1 <= len(hotes) <= 500:
        raise messages.refus(400, "kv.invalide", "1 à 500 hôtes")
    crees, ignores = [], []
    for h in hotes:
        port = d.get("port") or sondes.PORTS_DEFAUT.get(d.get("protocole") or "tls")
        nom = f"{h}:{port}"
        v = _valider_cible({"nom": nom, "type": "sonde", "plateforme": d.get("plateforme", "autre"), "hote": h,
                            "port": port, "protocole": d.get("protocole") or "tls"})
        if base.un("SELECT 1 FROM cibles WHERE nom=?", (v["nom"],)):
            ignores.append(v["nom"])
            continue
        t = maintenant()
        cols = list(v) + ["cree", "modifie"]
        crees.append(base.ecrire(f"INSERT INTO cibles ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                                 (*v.values(), t, t)))
    audit(request, "target.batch", f"{len(crees)}", {"ignores": len(ignores)})
    return {"crees": len(crees), "ignores": ignores, "ids": crees}


@route("PUT", "/api/v1/targets/{cid}")
async def modifier_cible(cid: int, request: Request):
    a = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if a is None:
        raise messages.introuvable("cible")
    d = await corps(request)
    v = _valider_cible(d, a)
    if v["nom"] != a["nom"] and base.un("SELECT 1 FROM cibles WHERE nom=? AND id<>?", (v["nom"], cid)):
        raise messages.refus(409, "kv.existe", quoi=v["nom"])
    hote_change = (v["hote"], v["port"]) != (a["hote"], a["port"])
    if "empreinte" in d and d["empreinte"]:
        try:
            v["empreinte"] = normaliser_empreinte(str(d["empreinte"]))
        except ValueError:
            raise messages.refus(400, "kv.empreinte_requise") from None
    elif hote_change and v["type"] != "sonde" and v["verification"] == "epingle":
        raise messages.refus(400, "kv.empreinte_requise")     # autre hôte : nouvelle approbation obligatoire
    # identifiants contrôlés AVANT d'écrire la cible (revue 0.0.1 A-16) : un refus après coup laissait la cible
    # repointée avec les identifiants de l'ancien équipement
    ids = _identifiants(d)
    # identifiants liés à l'équipement approuvé : changer d'hôte, de port, de type ou de confiance (empreinte,
    # vérification, autorités) les efface, sauf s'ils sont redonnés dans la même requête (revue 0.0.1 A-01) ; cible
    # et identifiants écrits dans la même transaction
    confiance = (v["hote"], v["port"], v["type"], v["verification"], v.get("empreinte", a["empreinte"]),
                 v.get("autorites_pem", a["autorites_pem"])) != \
        (a["hote"], a["port"], a["type"], a["verification"], a["empreinte"], a["autorites_pem"])
    efface = ids is None and confiance and a["secret"] is not None
    sets = ", ".join(f"{k}=?" for k in v)
    with base.transaction() as cx:
        cx.execute(f"UPDATE cibles SET {sets}, modifie=? WHERE id=?", (*v.values(), maintenant(), cid))
        if ids is not None or efface:
            cx.execute("UPDATE cibles SET secret=? WHERE id=?",
                       (coffre.chiffrer(ids, f"cibles:secret:{cid}") if ids else None, cid))
    audit(request, "target.update", v["nom"], {"empreinte_changee": "empreinte" in d,
                                               "identifiants_changes": ids is not None,
                                               "identifiants_effaces": efface})
    return une_cible(cid)


@route("DELETE", "/api/v1/targets/{cid}")
def supprimer_cible(cid: int, request: Request):
    a = base.un("SELECT nom FROM cibles WHERE id=?", (cid,))
    if a is None:
        raise messages.introuvable("cible")
    base.ecrire("DELETE FROM cibles WHERE id=?", (cid,))
    audit(request, "target.delete", a["nom"])
    return {"ok": True}


@route("POST", "/api/v1/targets/{cid}/collect", "/api/v1/collect/{cid}")
async def collecter_une(cid: int, request: Request):
    if base.un("SELECT 1 FROM cibles WHERE id=?", (cid,)) is None:
        raise messages.introuvable("cible")
    r = await th(inventaire.collecter, cid)
    audit(request, "target.collect", str(cid), {"etat": r["etat"]}, "ok" if r["etat"] == "ok" else "echec")
    return r


@route("POST", "/api/v1/collect")
async def collecter_tout(request: Request):
    ids = [c["id"] for c in base.lire("SELECT id FROM cibles WHERE actif=1")]
    res = {"ok": 0, "erreur": 0}
    for i in ids:
        res[(await th(inventaire.collecter, i))["etat"]] += 1
    audit(request, "target.collect_all", str(len(ids)), res)
    return res


@route("POST", "/api/v1/targets/{cid}/import")
async def importer(cid: int, request: Request):
    c = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
    if c is None:
        raise messages.introuvable("cible")
    brut = await lire_borne(request, certs.MAX_PEM, "1 Mio")
    try:
        r = await th(inventaire.importer, c, brut, request.headers.get("x-libelle", "")[:120])
    except certs.ErreurCertificat as e:
        raise messages.refus(400, "certificat", str(e)) from None
    audit(request, "target.import", c["nom"], r)
    return r


# ---------------------------------------------------------------------------------------------- autorités
def _autorite_publique(a: dict) -> dict:
    f = certs.fiche(x509.load_pem_x509_certificate(a["pem"].encode()))
    limites = limites_noms(x509.load_pem_x509_certificate(a["pem"].encode()))
    return {"id": a["id"], "nom": a["nom"], "active": bool(a["active"]), "cree": a["cree"], "fiche": f,
            "noms_permis": None if limites is None else [str(g.value) for g in limites],
            "emis": base.un("SELECT count(*) AS n FROM emis WHERE autorite_id=?", (a["id"],))["n"],
            "revoques": base.un("SELECT count(*) AS n FROM emis WHERE autorite_id=? AND revoque_le IS NOT NULL",
                                (a["id"],))["n"]}


@route("GET", "/api/v1/authorities")
def liste_autorites():
    return [_autorite_publique(a) for a in base.lire("SELECT * FROM autorites ORDER BY nom")]


@route("POST", "/api/v1/authorities")
async def creer_autorite(request: Request):
    d = await corps(request)
    permis = d.get("noms_permis") or []
    if not isinstance(permis, list) or not all(isinstance(n, str) for n in permis):
        raise messages.refus(400, "kv.invalide", "noms_permis : liste de noms (texte)")
    try:
        aid = await th(autorite.creer, str(d.get("nom", "")), str(d.get("cn", "")), str(d.get("organisation", "")),
                       d.get("type_cle") or "ec384", int(d.get("annees") or 10), permis)
    except (ErreurAutorite, ValueError, TypeError) as e:
        raise _err(e, 400) from None
    audit(request, "authority.create", str(d.get("nom", ""))[:80], {"noms_permis": permis} if permis else None)
    return _autorite_publique(base.un("SELECT * FROM autorites WHERE id=?", (aid,)))


@route("PATCH", "/api/v1/authorities/{aid}")
async def activer_autorite(aid: int, request: Request):
    d = await corps(request)
    if not base.ecrire("UPDATE autorites SET active=? WHERE id=?", (int(bool(d.get("active"))), aid)):
        raise messages.introuvable("autorite")
    audit(request, "authority.update", str(aid), {"active": bool(d.get("active"))})
    return _autorite_publique(base.un("SELECT * FROM autorites WHERE id=?", (aid,)))


@route("GET", "/api/v1/authorities/{aid}/issued")
def emis(aid: int):
    return base.lire("SELECT serie, empreinte, sujet, noms, fin, date, auteur, revoque_le, raison FROM emis "
                     "WHERE autorite_id=? ORDER BY id DESC LIMIT 1000", (aid,))


@route("POST", "/api/v1/authorities/{aid}/issue")
async def emettre(aid: int, request: Request):
    d = await corps(request)
    noms = d.get("noms") or []
    if isinstance(noms, str):
        noms = [n.strip() for n in noms.replace(",", "\n").splitlines() if n.strip()]
    if not isinstance(noms, list) or not all(isinstance(n, str) for n in noms) or \
            not isinstance(d.get("csr_pem") or "", str):
        raise messages.refus(400, "kv.invalide", "noms : liste de noms (texte) ; csr_pem : texte PEM")
    try:
        r = await th(autorite.emettre, aid, noms, int(d.get("duree_jours") or 90), d.get("type_cle") or "ec256",
                     d.get("csr_pem") or None, bool(d.get("client")), ident(request).utilisateur)
    except (ErreurAutorite, ValueError, TypeError) as e:
        raise _err(e, 400) from None
    if r["cle_pem"]:
        base.ecrire("INSERT OR REPLACE INTO cles (empreinte, cle, date) VALUES (?,?,?)",
                    (r["empreinte"], coffre.chiffrer(r["cle_pem"], f"cles:cle:{r['empreinte']}"), maintenant()))
    # gardé avec les certificats connus (téléchargement par son empreinte)
    f = certs.fiche(x509.load_pem_x509_certificate(r["cert_pem"].encode()))
    t = maintenant()
    base.ecrire("INSERT OR IGNORE INTO certificats (empreinte, pem, fiche, fin, premier_vu, dernier_vu) "
                "VALUES (?,?,?,?,?,?)", (r["empreinte"], r["cert_pem"], j(f), f["fin"], t, t))
    audit(request, "authority.issue", str(aid), {"noms": noms[:10], "csr": bool(d.get("csr_pem"))})
    return {"empreinte": r["empreinte"], "fiche": f, "cle_detenue": bool(r["cle_pem"])}


@route("POST", "/api/v1/authorities/{aid}/revoke")
async def revoquer(aid: int, request: Request):
    d = await corps(request)
    try:
        await th(autorite.revoquer, aid, str(d.get("serie", "")), d.get("raison") or "unspecified")
    except ErreurAutorite as e:
        raise _err(e, 400) from None
    audit(request, "authority.revoke", str(aid), {"serie": str(d.get("serie", ""))[:40]})
    return {"ok": True}


def _autorite_ou_404(aid: int) -> dict:
    a = base.un("SELECT * FROM autorites WHERE id=?", (aid,))
    if a is None:
        raise messages.introuvable("autorite")
    return a


@route("GET", "/pki/{aid}/ca.crt")
def racine_publique(aid: int):
    """Racine d'une autorité interne (publique : à installer dans les magasins des clients)."""
    a = _autorite_ou_404(aid)
    return Response(a["pem"], media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": f'attachment; filename="{export.nom_fichier(a["nom"])}.crt"'})


@route("GET", "/pki/{aid}/crl")
async def crl_publique(aid: int):
    _autorite_ou_404(aid)
    try:
        der = await th(autorite.crl_publiee, aid)
    except ErreurAutorite as e:
        raise _err(e, 409) from None
    return Response(der, media_type="application/pkix-crl", headers={"Cache-Control": "public, max-age=3600"})


# ---------------------------------------------------------------------------------------------- ACME
def _compte_public(c: dict) -> dict:
    return {k: c[k] for k in ("id", "nom", "annuaire", "contact", "kid", "cree", "etat")} | \
        {"autorites_pem": bool(c["autorites_pem"])}


@route("GET", "/api/v1/acme/accounts")
def comptes():
    return [_compte_public(c) for c in base.lire("SELECT * FROM comptes_acme ORDER BY nom")]


@route("POST", "/api/v1/acme/accounts")
async def creer_compte(request: Request):
    d = await corps(request)
    nom, annuaire = str(d.get("nom", "")).strip(), str(d.get("annuaire", "")).strip()
    if not 1 <= len(nom) <= 80 or not annuaire.startswith("https://") or len(annuaire) > 500:
        raise messages.refus(400, "kv.invalide", "nom (80 car.) et annuaire https requis")
    if base.un("SELECT 1 FROM comptes_acme WHERE nom=?", (nom,)):
        raise messages.refus(409, "kv.existe", quoi=nom)
    contact = str(d.get("contact", "")).strip()[:200]
    if contact and not re.fullmatch(r"[^@\s,]+@[^@\s,]+(,[^@\s,]+@[^@\s,]+)*", contact):
        raise messages.refus(400, "kv.invalide", "contact : adresse(s) e-mail séparées par des virgules")
    autorites_pem = d.get("autorites_pem") or None
    if autorites_pem is not None and not isinstance(autorites_pem, str):
        raise messages.refus(400, "kv.invalide", "autorites_pem : texte PEM")
    if autorites_pem:
        try:
            certs.lire(autorites_pem)
        except certs.ErreurCertificat as e:
            raise messages.refus(400, "certificat", str(e)) from None
    cle = acme.nouvelle_cle_compte()

    def inscrire():
        with acme.ClientAcme(annuaire, cle, None, autorites_pem) as cl:
            return cl.compte(contact, str(d.get("eab_kid", "")).strip(), str(d.get("eab_hmac", "")).strip())

    with travaux.en_cours("renouvellement"):             # compte créé chez l'autorité : sa clé doit être rangée ici
        try:
            kid = await th(inscrire)
        except acme.ErreurAcme as e:
            raise _err(e, 502) from None
        except (ValueError, TypeError):
            raise messages.refus(400, "kv.invalide", "clé HMAC de l'EAB : base64url attendu") from None
        pem_ = cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()
        with base.transaction() as tx:
            cid = tx.execute("INSERT INTO comptes_acme (nom, annuaire, contact, cle, kid, autorites_pem, cree, etat) "
                             "VALUES (?,?,?,?,?,?,?, 'valide')",
                             (nom, annuaire, contact, b"", kid, autorites_pem, maintenant())).lastrowid
            tx.execute("UPDATE comptes_acme SET cle=? WHERE id=?", (coffre.chiffrer(pem_, f"comptes_acme:cle:{cid}"), cid))
    audit(request, "acme.account_create", nom, {"annuaire": annuaire})
    return _compte_public(base.un("SELECT * FROM comptes_acme WHERE id=?", (cid,)))


@route("DELETE", "/api/v1/acme/accounts/{cid}")
def supprimer_compte(cid: int, request: Request):
    c = base.un("SELECT nom FROM comptes_acme WHERE id=?", (cid,))
    if c is None:
        raise messages.introuvable("compte")
    base.ecrire("DELETE FROM comptes_acme WHERE id=?", (cid,))
    audit(request, "acme.account_delete", c["nom"])
    return {"ok": True}


# ---------------------------------------------------------------------------------------------- règles
def _regle_publique(g: dict) -> dict:
    d = {k: v for k, v in g.items() if k != "dns_secret"}
    d["noms"], d["dns"], d["sujet"] = dj(g["noms"], []), dj(g["dns"], {}), dj(g.get("sujet"), {})
    d["dns_secret"] = bool(g["dns_secret"])
    d["deployer"], d["actif"] = bool(g["deployer"]), bool(g["actif"])
    ok, raison = renouv.a_renouveler(g)
    d["echu"], d["raison"] = ok, raison
    return d


@route("GET", "/api/v1/rules")
def regles():
    return [_regle_publique(g) | {"libelle": g2["libelle"], "cible": g2["cible"]}
            for g in base.lire("SELECT * FROM regles ORDER BY id")
            for g2 in base.lire("SELECT e.libelle, ci.nom AS cible FROM emplacements e JOIN cibles ci ON "
                                "ci.id=e.cible_id WHERE e.id=?", (g["emplacement_id"],))]


@route("POST", "/api/v1/rules")
async def creer_regle(request: Request):
    d = await corps(request)
    eid = d.get("emplacement_id")
    if base.un("SELECT 1 FROM emplacements WHERE id=?", (eid,)) is None:
        raise messages.introuvable("emplacement")
    if base.un("SELECT 1 FROM regles WHERE emplacement_id=?", (eid,)):
        raise messages.refus(409, "kv.existe", quoi="règle")
    try:
        v = renouv.valider_regle(d)
    except ErreurRenouvellement as e:
        raise _err(e, 400) from None
    t = maintenant()
    gid = base.ecrire("INSERT INTO regles (emplacement_id, methode, autorite_id, compte_acme_id, defi, dns, noms, "
                      "sujet, type_cle, duree_jours, seuil_jours, deployer, actif, cree, modifie) VALUES "
                      "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (eid, v["methode"], v["autorite_id"], v["compte_acme_id"], v["defi"], j(v["dns"]), j(v["noms"]),
                       j(v["sujet"]),
                       v["type_cle"], v["duree_jours"], v["seuil_jours"], int(v["deployer"]), int(v["actif"]), t, t))
    _poser_tsig(gid, d)
    audit(request, "rule.create", str(eid), {"methode": v["methode"], "noms": v["noms"][:10]})
    return _regle_publique(base.un("SELECT * FROM regles WHERE id=?", (gid,)))


def _poser_tsig(gid: int, d: dict) -> None:
    s = (d.get("dns") or {}).get("cle_secret") if isinstance(d.get("dns"), dict) else None
    if s:
        if len(str(s)) > 512:
            raise messages.refus(400, "kv.invalide", "secret TSIG trop long")
        base.ecrire("UPDATE regles SET dns_secret=? WHERE id=?",
                    (coffre.chiffrer(str(s), f"regles:dns_secret:{gid}"), gid))


@route("PUT", "/api/v1/rules/{gid}")
async def modifier_regle(gid: int, request: Request):
    g = base.un("SELECT * FROM regles WHERE id=?", (gid,))
    if g is None:
        raise messages.introuvable("regle")
    d = await corps(request)
    try:
        v = renouv.valider_regle(d)
    except ErreurRenouvellement as e:
        raise _err(e, 400) from None
    base.ecrire("UPDATE regles SET methode=?, autorite_id=?, compte_acme_id=?, defi=?, dns=?, noms=?, sujet=?, "
                "type_cle=?, duree_jours=?, seuil_jours=?, deployer=?, actif=?, modifie=? WHERE id=?",
                (v["methode"], v["autorite_id"], v["compte_acme_id"], v["defi"], j(v["dns"]), j(v["noms"]),
                 j(v["sujet"]),
                 v["type_cle"], v["duree_jours"], v["seuil_jours"], int(v["deployer"]), int(v["actif"]), maintenant(),
                 gid))
    _poser_tsig(gid, d)
    audit(request, "rule.update", str(gid), {"methode": v["methode"]})
    return _regle_publique(base.un("SELECT * FROM regles WHERE id=?", (gid,)))


@route("DELETE", "/api/v1/rules/{gid}")
def supprimer_regle(gid: int, request: Request):
    if not base.ecrire("DELETE FROM regles WHERE id=?", (gid,)):
        raise messages.introuvable("regle")
    audit(request, "rule.delete", str(gid))
    return {"ok": True}


@route("POST", "/api/v1/rules/{gid}/run")
async def lancer_regle(gid: int, request: Request):
    if base.un("SELECT 1 FROM regles WHERE id=?", (gid,)) is None:
        raise messages.introuvable("regle")
    try:
        r = await th(renouv.executer, gid, "manuel", ident(request).utilisateur)
    except ErreurRenouvellement as e:
        raise _err(e, 409) from None
    audit(request, "certificate.renew", str(gid), {"etat": r["etat"], "cle": r.get("cle")},
          "ok" if r["etat"] == "ok" else "echec")
    return r


@route("GET", "/api/v1/renewals")
def renouvellements(limite: int = 100):
    rs = base.lire("SELECT r.*, e.libelle, ci.nom AS cible FROM renouvellements r LEFT JOIN emplacements e ON "
                   "e.id=r.emplacement_id LEFT JOIN cibles ci ON ci.id=e.cible_id ORDER BY r.id DESC LIMIT ?",
                   (max(1, min(int(limite), 500)),))
    for r in rs:
        r["etapes"] = dj(r["etapes"], [])
    return rs


# ---------------------------------------------------------------------------------------------- réglages
@route("GET", "/api/v1/settings")
def lire_reglages():
    return reglages() | {"port_acme": repondeur.port if repondeur else None}


@route("PUT", "/api/v1/settings")
async def poser_reglages(request: Request):
    d = await corps(request)
    try:
        _ecrire_reglages({k: v for k, v in d.items() if k != "port_acme"})
    except ValueError as e:
        raise messages.refus(400, "reglages", str(e)) from None
    audit(request, "settings.update", "", d)
    return lire_reglages()


@app.exception_handler(ErreurCoffre)
async def erreur_coffre(request: Request, e: ErreurCoffre):
    log.error("coffre : %s", e)
    r = messages.refus(500, "coffre", str(e))
    from ksocle.admin.routes import LANGUE
    return JSONResponse(r.corps(LANGUE.get()), status_code=500)


@app.exception_handler(ErreurConnecteur)
async def erreur_connecteur(request: Request, e: ErreurConnecteur):
    r = _err(e, 502)
    from ksocle.admin.routes import LANGUE
    return JSONResponse(r.corps(LANGUE.get()), status_code=502)


@app.get("/api/{rest:path}")
def api_404(rest: str):
    raise messages.introuvable(rest[:40])


# interface commune (socle d'administration, composant Ports) servie depuis la copie figée de ksocle
app.mount("/socle", StaticFiles(directory=Path(ksocle.chemin_web()) / "socle"), name="ksocle-socle")
app.mount("/charte", StaticFiles(directory=Path(ksocle.chemin_web()) / "charte"), name="ksocle-charte")


@app.get("/ports-view.js", include_in_schema=False)
def ports_view():
    return FileResponse(Path(ksocle.chemin_web()) / "ports-view.js", media_type="text/javascript")


app.mount("/", StaticFiles(directory=STATIC, html=True, check_dir=False), name="static")
