# SPDX-License-Identifier: AGPL-3.0-or-later
"""Collecte : relève les certificats de chaque cible (sonde TLS ou API), les range en base, note les changements
et les constats (expiration, nom, chaîne, clé faible). Une collecte ratée garde le dernier relevé et note l'erreur."""
from __future__ import annotations

import logging

from cryptography import x509

from . import certs, sondes
from .coffre import Coffre
from .connecteurs import ErreurConnecteur, Trouve, charger
from .db import Base, dj, j, maintenant

log = logging.getLogger("kertivo.inventaire")

TYPES_CIBLE = ("sonde", "vcenter", "proxmox", "redfish", "xapi")
PLATEFORMES = ("vmware", "proxmox", "hyperv", "xcpng", "kvm", "bmc", "reseau", "appli", "annuaire", "autre")


class Inventaire:
    def __init__(self, base: Base, coffre: Coffre, delai_sonde: float = sondes.DELAI):
        self.base, self.coffre, self.delai = base, coffre, delai_sonde

    # ------------------------------------------------------------------ cibles
    def secret(self, cible: dict) -> dict:
        return self.coffre.dechiffrer(cible.get("secret"), f"cibles:secret:{cible['id']}") or {}

    def connecteur(self, cible: dict):
        types = charger()
        if cible["type"] not in types:
            raise ErreurConnecteur("connecteur.type_inconnu", f"type de cible inconnu : {cible['type']}")
        c = dict(cible)
        c["options"] = dj(cible.get("options"), {})
        return types[cible["type"]](c, self.secret(cible))

    def relever_api(self, cible: dict) -> dict:
        """Certificat présenté par le port d'API d'une cible (à approuver avant toute connexion à identifiants)."""
        types = charger()
        port = cible.get("port") or (types[cible["type"]].port_defaut if cible["type"] in types else 443)
        r = sondes.sonder(cible["hote"], port, "tls", sni=cible.get("sni"), delai=self.delai)
        c = x509.load_der_x509_certificate(r.chaine_der[0])
        return certs.fiche(c)

    # ------------------------------------------------------------------ collecte
    def collecter(self, cible_id: int) -> dict:
        cible = self.base.un("SELECT * FROM cibles WHERE id=?", (cible_id,))
        if cible is None:
            raise KeyError(cible_id)
        try:
            trouves = self._trouver(cible)
        except (sondes.ErreurSonde, ErreurConnecteur) as e:
            self.base.ecrire("UPDATE cibles SET derniere_collecte=?, etat='erreur', erreur_cle=?, erreur=? WHERE id=?",
                             (maintenant(), e.cle, e.detail[:500], cible_id))
            return {"etat": "erreur", "cle": e.cle, "detail": e.detail}
        except Exception as e:            # jamais de trace brute vers l'interface ; détail au journal
            log.exception("collecte de la cible %s", cible_id)
            self.base.ecrire("UPDATE cibles SET derniere_collecte=?, etat='erreur', erreur_cle=?, erreur=? WHERE id=?",
                             (maintenant(), "collecte.echec", f"erreur inattendue ({type(e).__name__})", cible_id))
            return {"etat": "erreur", "cle": "collecte.echec", "detail": type(e).__name__}
        bilan = self.enregistrer(cible, trouves, origine="collecte")
        self.base.ecrire("UPDATE cibles SET derniere_collecte=?, etat='ok', erreur_cle=NULL, erreur=NULL WHERE id=?",
                         (maintenant(), cible_id))
        return {"etat": "ok", **bilan}

    def _trouver(self, cible: dict) -> list[Trouve]:
        if cible["type"] == "sonde":
            r = sondes.sonder(cible["hote"], cible.get("port"), cible.get("protocole") or "tls",
                              sni=cible.get("sni"), delai=self.delai)
            chaine = [certs.pem(x509.load_der_x509_certificate(d)) for d in r.chaine_der]
            proto = r.protocole
            return [Trouve(f"{proto}:{r.port}", f"{proto.upper()} {r.port}", chaine, False, proto,
                           {"version_tls": r.version_tls, "suite": r.suite, **r.infos})]
        return self.connecteur(cible).inventaire()

    def enregistrer(self, cible: dict, trouves: list[Trouve], origine: str = "collecte") -> dict:
        """Range les certificats trouvés ; renvoie {"vus", "nouveaux", "changes"}."""
        t = maintenant()
        hote = cible.get("sni") or cible["hote"]
        autorites = self._autorites_connues()
        vus, nouveaux, changes = 0, 0, 0
        presents = []
        with self.base.transaction() as c:
            # au plus 1000 emplacements et 20 certificats par chaîne analysés par collecte (revue 0.0.1 R-07)
            for tr in trouves[:1000]:
                chaine = certs.chaine_triee([x509.load_pem_x509_certificate(p.encode()) for p in tr.chaine_pem[:20]])
                if not chaine:
                    continue
                empreintes = []
                for x in chaine:
                    e = certs.empreinte(x)
                    empreintes.append(e)
                    f = certs.fiche(x)
                    c.execute("INSERT INTO certificats (empreinte, pem, fiche, fin, premier_vu, dernier_vu) VALUES "
                              "(?,?,?,?,?,?) ON CONFLICT(empreinte) DO UPDATE SET dernier_vu=excluded.dernier_vu",
                              (e, certs.pem(x), j(f), f["fin"], t, t))
                # contrôle du nom : pour une racine de confiance ou une autorité, sans objet
                nom = hote if not (tr.service in ("racine", "autorite") or certs.fiche(chaine[0])["autorite"]) else None
                constats = certs.controler(chaine, nom, autorites=autorites)
                ex = c.execute("SELECT id, empreinte FROM emplacements WHERE cible_id=? AND emplacement=?",
                               (cible["id"], tr.emplacement)).fetchone()
                if ex is None:
                    cur = c.execute(
                        "INSERT INTO emplacements (cible_id, emplacement, libelle, service, empreinte, chaine, constats,"
                        " deployable, present, premier_vu, dernier_vu) VALUES (?,?,?,?,?,?,?,?,1,?,?)",
                        (cible["id"], tr.emplacement, tr.libelle[:200], tr.service[:40], empreintes[0], j(empreintes),
                         j(constats), int(tr.deployable), t, t))
                    eid = cur.lastrowid
                    c.execute("INSERT INTO historique (emplacement_id, date, ancienne, nouvelle, origine) VALUES "
                              "(?,?,?,?,?)", (eid, t, None, empreintes[0], origine))
                    nouveaux += 1
                else:
                    eid = ex["id"]
                    change = ex["empreinte"] != empreintes[0]
                    c.execute("UPDATE emplacements SET libelle=?, service=?, empreinte=?, chaine=?, constats=?,"
                              " deployable=?, present=1, dernier_vu=?, change_le=COALESCE(?, change_le) WHERE id=?",
                              (tr.libelle[:200], tr.service[:40], empreintes[0], j(empreintes), j(constats),
                               int(tr.deployable), t, t if change else None, eid))
                    if change:
                        c.execute("INSERT INTO historique (emplacement_id, date, ancienne, nouvelle, origine) VALUES "
                                  "(?,?,?,?,?)", (eid, t, ex["empreinte"], empreintes[0], origine))
                        changes += 1
                presents.append(eid)
                vus += 1
            if origine == "collecte":
                marque = ",".join("?" * len(presents)) or "NULL"
                # les certificats importés à la main (fichier:…) ne sont pas relevés par la collecte : jamais « absents »
                c.execute(f"UPDATE emplacements SET present=0 WHERE cible_id=? AND emplacement NOT LIKE 'fichier:%' "
                          f"AND id NOT IN ({marque})",
                          (cible["id"], *presents))
        return {"vus": vus, "nouveaux": nouveaux, "changes": changes}

    def _autorites_connues(self) -> list[x509.Certificate]:
        """Autorités approuvées par un administrateur, jamais celles qu'un service présente de lui-même (revue 0.0.1
        R-07) : autorités internes, autorités données avec une cible ou un compte ACME, fichiers importés à la main, et
        magasin de racines d'un équipement dont l'identité a été approuvée (connecteur d'API, jamais une sonde)."""
        r = [x509.load_pem_x509_certificate(a["pem"].encode()) for a in self.base.lire("SELECT pem FROM autorites")]
        for a in self.base.lire("SELECT autorites_pem AS p FROM cibles WHERE autorites_pem IS NOT NULL UNION "
                                "SELECT autorites_pem FROM comptes_acme WHERE autorites_pem IS NOT NULL"):
            try:
                r += x509.load_pem_x509_certificates(a["p"].encode())
            except ValueError:
                continue
        for a in self.base.lire(
                "SELECT DISTINCT c.pem FROM emplacements e JOIN cibles i ON i.id=e.cible_id, json_each(e.chaine) m "
                "JOIN certificats c ON c.empreinte=m.value WHERE (e.emplacement LIKE 'fichier:%' OR "
                "(i.type<>'sonde' AND e.service='racine' AND e.present=1)) AND json_extract(c.fiche, '$.autorite')=1 "
                "AND json_extract(c.fiche, '$.auto_signe')=1 LIMIT 500"):
            r.append(x509.load_pem_x509_certificate(a["pem"].encode()))
        return r

    def importer(self, cible: dict, contenu: bytes | str, libelle: str = "") -> dict:
        """Import manuel d'un fichier de certificats (PEM / DER / PKCS#7) rattaché à une cible."""
        cs = certs.chaine_triee(certs.lire(contenu))
        tr = Trouve(f"fichier:{certs.empreinte(cs[0])[:16]}", libelle or f"Fichier — {certs.fiche(cs[0])['cn']}",
                    [certs.pem(x) for x in cs], False, "fichier")
        return self.enregistrer(cible, [tr], origine="import")
