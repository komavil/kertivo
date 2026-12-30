# SPDX-License-Identifier: AGPL-3.0-or-later
"""Renouvellement : pour un emplacement (un certificat sur une cible), une règle dit d'où vient le nouveau certificat
(autorité interne ou ACME), quels noms il porte, quand le renouveler, et s'il faut l'installer par l'API de
l'équipement.

Déroulé d'un renouvellement (chaque étape notée dans `renouvellements.etapes`) :
1. clé : générée par kertivo, sauf Redfish (le BMC garde sa clé : CSR demandé au BMC par GenerateCSR) ;
2. certificat : émis par l'autorité interne, ou obtenu par ACME (défi http-01 servi par kertivo, ou dns-01 par
   RFC 2136) ;
3. installation (si la règle le demande et que le connecteur sait le faire) : vCenter, Proxmox VE, BMC Redfish,
   XCP-ng ; sinon le certificat reste téléchargeable (fichiers PEM, paquet Windows) ;
4. contrôle : la cible est relue ; si le port d'API présente désormais le nouveau certificat, l'empreinte épinglée
   de la cible est remplacée par la sienne (la connexion suivante reste vérifiée) ;
5. clé privée gardée chiffrée dans le coffre (téléchargement par un administrateur, audité).

Échéance (`a_renouveler`) : jours restants ≤ seuil de la règle, ou, pour ACME, début de la fenêtre conseillée par le
serveur (ARI, RFC 9773) dépassé. Après un échec, nouvel essai automatique au plus tôt 6 h plus tard (RFC 9773 § 4.3.3
conseille 6 h après une erreur durable)."""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import acme, certs, sondes
from ksocle.appliance import travaux
from .autorite import Autorite, ErreurAutorite, generer_cle, pem_cle, TYPES_CLE, noms_valides
from .coffre import Coffre
from .connecteurs import ErreurConnecteur
from .db import Base, dj, j, maintenant
from .defis import ALGOS_TSIG, Dns01, ErreurDefi, RepondeurHttp
from .inventaire import Inventaire
from .transport import normaliser_empreinte

log = logging.getLogger("kertivo.renouvellement")

PAUSE_APRES_ECHEC = 6 * 3600
METHODES = ("autorite", "acme")
DEFIS = ("http-01", "dns-01")


class ErreurRenouvellement(Exception):
    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


def _controler_obtenu(c: x509.Certificate, chaine_pem: list[str], noms: list[str], cle, csr_pem: str | None) -> None:
    """Le certificat obtenu (autorité interne ou serveur ACME, qui peut être hostile) porte bien la clé générée ou celle
    du CSR, exactement les noms demandés, et chaque maillon de la chaîne émet le précédent (revue 0.0.1 A-15)."""
    from cryptography.hazmat.primitives import serialization as s_
    pub = cle.public_key() if cle is not None else x509.load_pem_x509_csr(csr_pem.encode()).public_key()
    brut = s_.PublicFormat.SubjectPublicKeyInfo
    if c.public_key().public_bytes(s_.Encoding.DER, brut) != pub.public_bytes(s_.Encoding.DER, brut):
        raise ErreurRenouvellement("renouvellement.cle_differente",
                                   "le certificat obtenu ne porte pas la clé demandée : refusé")
    def norm(n: str) -> str:
        try:
            return str(ipaddress.ip_address(n))
        except ValueError:
            return n.lower().rstrip(".")
    if sorted(map(norm, certs.noms(c))) != sorted(map(norm, noms)):
        raise ErreurRenouvellement("renouvellement.noms_differents",
                                   "le certificat obtenu ne porte pas exactement les noms demandés : refusé")
    prec = c
    for p in chaine_pem:
        suiv = x509.load_pem_x509_certificate(p.encode())
        if not certs.emis_par(prec, suiv):
            raise ErreurRenouvellement("renouvellement.chaine", "chaîne obtenue incohérente : refusée")
        prec = suiv


def _entier(v, defaut: int) -> int:
    """Entier JSON (pas un booléen ni une chaîne) ; absent = défaut ; ValueError sinon."""
    if v is None or v == "":
        return defaut
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValueError(v)
    return v


class Renouvellement:
    def __init__(self, base: Base, coffre: Coffre, inventaire: Inventaire, autorite: Autorite,
                 repondeur: RepondeurHttp | None = None, attente_api: float = 90.0, attente_acme: float = 300.0):
        self.base, self.coffre, self.inv, self.ca = base, coffre, inventaire, autorite
        self.repondeur = repondeur
        self.attente_api, self.attente_acme = attente_api, attente_acme
        self.attente_csr, self.pause_csr = 720.0, 15.0
        self._en_cours: set[int] = set()
        self._verrou = threading.Lock()

    # ------------------------------------------------------------------ règles
    def valider_regle(self, d: dict) -> dict:
        """Contrôle et normalise une règle reçue de l'API (lève ErreurRenouvellement)."""
        m = d.get("methode")
        if m not in METHODES:
            raise ErreurRenouvellement("regle.methode", "méthode : autorite ou acme")
        if m == "autorite" and not self.base.un("SELECT 1 FROM autorites WHERE id=? AND active=1",
                                                  (d.get("autorite_id"),)):
            raise ErreurRenouvellement("regle.autorite", "autorité interne inconnue ou désactivée")
        if m == "acme" and not self.base.un("SELECT 1 FROM comptes_acme WHERE id=?", (d.get("compte_acme_id"),)):
            raise ErreurRenouvellement("regle.compte_acme", "compte ACME inconnu")
        defi = d.get("defi") or "http-01"
        if defi not in DEFIS:
            raise ErreurRenouvellement("regle.defi", "défi : http-01 ou dns-01")
        if not isinstance(d.get("noms") or [], list) or not isinstance(d.get("dns") or {}, dict) or \
                not isinstance(d.get("sujet") or {}, dict):
            raise ErreurRenouvellement("regle.format", "noms : liste ; dns et sujet : objets")
        noms = [str(n).strip().lower() for n in (d.get("noms") or []) if isinstance(n, str) and str(n).strip()]
        try:
            noms_valides(noms)
        except ErreurAutorite as e:
            raise ErreurRenouvellement("regle." + e.cle.split(".", 1)[1], e.detail) from None
        tc = d.get("type_cle") or "ec256"
        if tc not in TYPES_CLE:
            raise ErreurRenouvellement("regle.type_cle", "type de clé inconnu")
        try:
            duree, seuil = _entier(d.get("duree_jours"), 90), _entier(d.get("seuil_jours"), 30)
        except ValueError:
            raise ErreurRenouvellement("regle.durees", "durée et seuil : nombres entiers de jours") from None
        if not 1 <= duree <= 397 or not 1 <= seuil < max(duree, 2):
            raise ErreurRenouvellement("regle.durees", "durée 1-397 jours, seuil 1 jour à durée - 1")
        dns = {}
        if m == "acme" and defi == "dns-01":
            dns = {k: d.get("dns", {}).get(k) for k in ("serveur", "port", "zone", "cle_nom", "algorithme",
                                                         "attente")}
            if not all(isinstance(dns.get(k), str) and dns.get(k) for k in ("serveur", "zone", "cle_nom")):
                raise ErreurRenouvellement("regle.dns", "dns-01 : serveur, zone et nom de clé TSIG requis")
            try:
                ipaddress.ip_address(dns["serveur"])     # dnspython query.tcp n'accepte qu'une adresse IP
            except ValueError:
                raise ErreurRenouvellement("regle.dns", "dns-01 : serveur = adresse IP du serveur primaire") from None
            try:
                noms_valides([dns["zone"].rstrip(".").lower()])
                noms_valides([dns["cle_nom"].rstrip(".").lower()])
            except ErreurAutorite:
                raise ErreurRenouvellement("regle.dns", "dns-01 : zone ou nom de clé TSIG invalide") from None
            try:
                dns["port"] = _entier(dns.get("port"), 53)
                dns["attente"] = min(max(float(dns.get("attente") or 0), 0), 600)
            except (TypeError, ValueError):
                raise ErreurRenouvellement("regle.dns", "dns-01 : port et attente numériques") from None
            if not 1 <= dns["port"] <= 65535:
                raise ErreurRenouvellement("regle.dns", "dns-01 : port 1 à 65535")
            dns["algorithme"] = dns.get("algorithme") or "hmac-sha256"
            if dns["algorithme"] not in ALGOS_TSIG:
                raise ErreurRenouvellement("regle.dns", "dns-01 : algorithme " + ", ".join(ALGOS_TSIG))
        sujet = {}
        for k, lg in (("pays", 2), ("etat", 64), ("ville", 64), ("organisation", 64), ("unite", 64),
                      ("courriel", 128)):
            v = str((d.get("sujet") or {}).get(k) or "").strip()
            if v:
                if len(v) > lg or not v.isprintable() or (k == "pays" and not (v.isalpha() and v.isupper())):
                    raise ErreurRenouvellement("regle.sujet", f"{k} invalide" + (" (2 lettres majuscules)"
                                                                                 if k == "pays" else ""))
                sujet[k] = v
        return {"sujet": sujet, "methode": m, "autorite_id": d.get("autorite_id") if m == "autorite" else None,
                "compte_acme_id": d.get("compte_acme_id") if m == "acme" else None, "defi": defi, "dns": dns,
                "noms": noms, "type_cle": tc, "duree_jours": duree, "seuil_jours": seuil,
                "deployer": bool(d.get("deployer", True)), "actif": bool(d.get("actif", True))}

    # ------------------------------------------------------------------ échéance
    def a_renouveler(self, regle: dict, maintenant_: dt.datetime | None = None) -> tuple[bool, str]:
        t = maintenant_ or dt.datetime.now(dt.timezone.utc)
        e = self.base.un("SELECT c.fin, c.pem FROM emplacements e JOIN certificats c ON c.empreinte=e.empreinte "
                         "WHERE e.id=?", (regle["emplacement_id"],))
        if e is None:
            return False, "emplacement absent"
        dernier = self.base.un("SELECT etat, debut FROM renouvellements WHERE regle_id=? ORDER BY id DESC LIMIT 1",
                               (regle["id"],))
        if dernier and dernier["etat"] == "echec" and time.time() - dernier["debut"] < PAUSE_APRES_ECHEC:
            return False, "pause après échec"
        reste = certs.jours_restants(e["fin"], t)
        if reste <= regle["seuil_jours"]:
            return True, f"{reste:.0f} jour(s) restant(s)"
        return False, f"{reste:.0f} jour(s) restant(s)"

    def regles_dues(self) -> list[dict]:
        r = []
        for g in self.base.lire("SELECT * FROM regles WHERE actif=1"):
            ok, _ = self.a_renouveler(g)
            if ok:
                r.append(g)
        return r

    def tour(self) -> list[dict]:
        """Renouvelle toutes les règles échues (appelé par la boucle de fond)."""
        return [self.executer(g["id"], "auto") for g in self.regles_dues() if not travaux.en_pause()]

    # ------------------------------------------------------------------ exécution
    def executer(self, regle_id: int, declencheur: str = "manuel", auteur: str = "") -> dict:
        with self._verrou:
            if regle_id in self._en_cours:
                raise ErreurRenouvellement("renouvellement.en_cours", "un renouvellement de cette règle est en cours")
            self._en_cours.add(regle_id)
        try:
            with travaux.en_cours("renouvellement"):       # pas de redémarrage planifié entre l'émission et l'installation
                return self._executer(regle_id, declencheur, auteur)
        finally:
            with self._verrou:
                self._en_cours.discard(regle_id)

    def _executer(self, regle_id: int, declencheur: str, auteur: str) -> dict:
        g = self.base.un("SELECT * FROM regles WHERE id=?", (regle_id,))
        if g is None:
            raise ErreurRenouvellement("regle.inconnue", "règle inconnue")
        emp = self.base.un("SELECT * FROM emplacements WHERE id=?", (g["emplacement_id"],))
        cible = self.base.un("SELECT * FROM cibles WHERE id=?", (emp["cible_id"],)) if emp else None
        if emp is None or cible is None:
            raise ErreurRenouvellement("regle.emplacement", "emplacement ou cible supprimé")
        etapes: list[dict] = []

        def etape(cle: str, detail: str = "", etat: str = "ok"):
            etapes.append({"t": maintenant(), "cle": cle, "detail": detail[:300], "etat": etat})
            self.base.ecrire("UPDATE renouvellements SET etapes=? WHERE id=?", (j(etapes), rid))

        rid = self.base.ecrire("INSERT INTO renouvellements (regle_id, emplacement_id, debut, etat, declencheur, "
                               "auteur, ancienne) VALUES (?,?,?,?,?,?,?)",
                               (regle_id, emp["id"], maintenant(), "en_cours", declencheur, auteur[:100],
                                emp["empreinte"]))
        noms = dj(g["noms"], [])
        try:
            # 1. clé ou CSR de l'équipement
            cle = None
            csr_pem = None
            con = None
            if cible["type"] != "sonde":
                con = self.inv.connecteur(cible)
            if con is not None and cible["type"] == "redfish" and g["deployer"]:
                csr_pem = self._csr_bmc(con, emp["emplacement"], noms, dj(g.get("sujet"), {}), etape)
                etape("csr_equipement", "CSR fourni par le BMC (la clé reste sur le BMC)")
            else:
                cle = generer_cle(g["type_cle"])
                etape("cle", g["type_cle"])
            # 2. certificat
            if g["methode"] == "autorite":
                r = self.ca.emettre(g["autorite_id"], noms, g["duree_jours"], g["type_cle"],
                                    csr_pem=csr_pem or _csr_pem(noms, cle), auteur=auteur or "renouvellement")
                cert_pem, chaine_pem = r["cert_pem"], r["chaine_pem"]
                etape("emission", f"autorité interne n° {g['autorite_id']}")
            else:
                cert_pem, chaine_pem = self._acme(g, noms, cle, csr_pem, emp, etape)
            c = x509.load_pem_x509_certificate(cert_pem.encode())
            _controler_obtenu(c, chaine_pem, noms, cle, csr_pem)
            nouvelle = certs.empreinte(c)
            if cle is not None:
                # jamais d'écrasement : un certificat déjà connu dont kertivo détient la clé garde la sienne
                if self.base.un("SELECT 1 FROM cles WHERE empreinte=?", (nouvelle,)):
                    raise ErreurRenouvellement("renouvellement.certificat_connu",
                                               "le certificat obtenu est déjà connu avec une autre clé : refusé")
                self.base.ecrire("INSERT INTO cles (empreinte, cle, date) VALUES (?,?,?)",
                                 (nouvelle, self.coffre.chiffrer(pem_cle(cle), f"cles:cle:{nouvelle}"), maintenant()))
            # 3. installation
            installe = False
            if g["deployer"] and emp["deployable"] and con is not None:
                msg = con.deployer(emp["emplacement"], cert_pem, pem_cle(cle) if cle is not None else "", chaine_pem)
                etape("installation", msg)
                installe = True
            else:
                etape("installation", "non demandée ou non prise en charge : certificat à télécharger", "info")
            # le certificat obtenu est gardé (téléchargement) ; l'emplacement ne change qu'à la relecture de la cible
            self._garder([cert_pem, *chaine_pem])
            # 4. contrôle et épinglage
            if installe:
                self._apres_installation(cible, nouvelle, etape)
            if installe:
                res = self.inv.collecter(cible["id"])
                etape("relecture", f"collecte : {res.get('etat')}", "ok" if res.get("etat") == "ok" else "attention")
            self.base.ecrire("UPDATE renouvellements SET etat='ok', fin=?, nouvelle=? WHERE id=?",
                             (maintenant(), nouvelle, rid))
            return {"id": rid, "etat": "ok", "nouvelle": nouvelle, "installe": installe, "etapes": etapes}
        except (ErreurConnecteur, ErreurAutorite, acme.ErreurAcme, ErreurDefi, ErreurRenouvellement,
                sondes.ErreurSonde) as e:
            etape("echec", e.detail, "echec")
            self.base.ecrire("UPDATE renouvellements SET etat='echec', fin=?, erreur_cle=?, erreur=? WHERE id=?",
                             (maintenant(), e.cle, e.detail[:500], rid))
            return {"id": rid, "etat": "echec", "cle": e.cle, "detail": e.detail, "etapes": etapes}
        except Exception as e:
            log.exception("renouvellement %s", regle_id)
            etape("echec", type(e).__name__, "echec")
            self.base.ecrire("UPDATE renouvellements SET etat='echec', fin=?, erreur_cle=?, erreur=? WHERE id=?",
                             (maintenant(), "renouvellement.echec", f"erreur inattendue ({type(e).__name__})", rid))
            return {"id": rid, "etat": "echec", "cle": "renouvellement.echec", "detail": type(e).__name__,
                    "etapes": etapes}

    def _csr_bmc(self, con, emplacement: str, noms: list[str], sujet: dict, etape) -> str:
        """CSR généré par le BMC ; génération asynchrone (iLO : jusqu'à 10 min) relue toutes les 15 s."""
        try:
            return con.generer_csr(emplacement, noms[0], noms, **sujet)
        except ErreurConnecteur as e:
            if not e.cle.endswith("csr_en_cours"):
                raise
        etape("csr_equipement", "génération du CSR en cours sur le BMC (jusqu'à 10 minutes)", "info")
        fin = time.monotonic() + self.attente_csr
        while True:
            time.sleep(self.pause_csr)
            try:
                return con.lire_csr(emplacement)
            except ErreurConnecteur as e:
                if not e.cle.endswith("csr_en_cours") or time.monotonic() > fin:
                    raise

    def _acme(self, g: dict, noms: list[str], cle, csr_pem: str | None, emp: dict, etape):
        compte = self.base.un("SELECT * FROM comptes_acme WHERE id=?", (g["compte_acme_id"],))
        if compte is None:
            raise ErreurRenouvellement("regle.compte_acme", "compte ACME supprimé")
        cle_compte = serialization.load_pem_private_key(
            self.coffre.dechiffrer(compte["cle"], f"comptes_acme:cle:{compte['id']}").encode(), None)
        with acme.ClientAcme(compte["annuaire"], cle_compte, compte["kid"], compte["autorites_pem"] or None,
                             attente_max=self.attente_acme, journal=lambda m: etape("acme", m)) as cl:
            if not compte["kid"]:
                kid = cl.compte(compte["contact"])
                self.base.ecrire("UPDATE comptes_acme SET kid=?, etat='valide' WHERE id=?", (kid, compte["id"]))
            if g["defi"] == "http-01":
                if self.repondeur is None:
                    raise ErreurRenouvellement("acme.http01_inactif", "répondeur http-01 désactivé (port ACME)")
                self.repondeur.demarrer()
                prep, net = self.repondeur.preparer, self.repondeur.nettoyer
            else:
                d = dj(g["dns"], {})
                tsig = self.coffre.dechiffrer(g["dns_secret"], f"regles:dns_secret:{g['id']}") or ""
                dd = Dns01(d["serveur"], d["zone"], d["cle_nom"], tsig, d.get("algorithme") or "hmac-sha256",
                           int(d.get("port") or 53), attente=float(d.get("attente") or 0))
                prep, net = dd.preparer, dd.nettoyer
            ancien = self.base.un("SELECT pem FROM certificats WHERE empreinte=?", (emp["empreinte"],))
            remplace = None
            if ancien:
                try:
                    remplace = acme.id_ari(x509.load_pem_x509_certificate(ancien["pem"].encode()))
                except acme.ErreurAcme:
                    remplace = None
            der = x509.load_pem_x509_csr(csr_pem.encode()).public_bytes(serialization.Encoding.DER) \
                if csr_pem else None
            chaine = cl.obtenir(noms, cle, g["defi"], prep, net, remplace=remplace, csr_der=der)
        return chaine[0], chaine[1:]

    def _apres_installation(self, cible: dict, nouvelle: str, etape) -> None:
        """Le port d'API présente-t-il le nouveau certificat ? Si oui et si la cible est épinglée, nouvelle empreinte."""
        if cible.get("verification") != "epingle":
            return
        fin = time.monotonic() + self.attente_api
        while True:
            try:
                f = self.inv.relever_api(cible)
                if f["empreinte"] == nouvelle:
                    self.base.ecrire("UPDATE cibles SET empreinte=?, modifie=? WHERE id=?",
                                     (normaliser_empreinte(nouvelle), maintenant(), cible["id"]))
                    etape("epinglage", "empreinte épinglée remplacée par celle du certificat installé")
                    return
            except sondes.ErreurSonde:
                pass                    # service en cours de redémarrage
            if time.monotonic() > fin:
                etape("epinglage", "le port d'API présente toujours l'ancien certificat : empreinte inchangée",
                      "attention")
                return
            time.sleep(2)


    def _garder(self, pems: list[str]) -> None:
        t = maintenant()
        with self.base.transaction() as tx:
            for p in pems:
                x = x509.load_pem_x509_certificate(p.encode())
                f = certs.fiche(x)
                tx.execute("INSERT INTO certificats (empreinte, pem, fiche, fin, premier_vu, dernier_vu) VALUES "
                           "(?,?,?,?,?,?) ON CONFLICT(empreinte) DO NOTHING",
                           (f["empreinte"], certs.pem(x), j(f), f["fin"], t, t))


def _csr_pem(noms: list[str], cle) -> str:
    der = acme.csr(noms, cle)
    return x509.load_der_x509_csr(der).public_bytes(serialization.Encoding.PEM).decode()


