# SPDX-License-Identifier: AGPL-3.0-or-later
"""Instance de démonstration de kertivo, pour les captures d'écran et les essais de l'interface.

  .venv/bin/python tools/demo/demo.py [--port 18098] [--donnees <dossier>]

Remplit une base neuve (dossier temporaire par défaut) avec des cibles et des certificats générés sur place —
noms en exemple.org / exemple.net, adresses des plages de documentation 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24 —, une autorité interne, un compte ACME fictif, des règles et un journal de renouvellements, puis lance
uvicorn sur 127.0.0.1 seulement. Compte : kertivo-admin / demo-mot-de-passe-2026 (sans TOTP).

Aucune connexion réseau sortante : toute connexion vers autre chose que 127.0.0.1 / ::1 est refusée dans ce processus,
les relevés TLS des cibles de démonstration sont simulés et les tâches de fond (collecte, renouvellement, mises à jour,
suivi des vulnérabilités, alertes, sauvegarde) sont arrêtées.
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import ipaddress
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
MDP = "demo-mot-de-passe-2026"
LOCAL = {"127.0.0.1", "::1", "localhost"}


# ---------------------------------------------------------------- aucune connexion hors de la machine
def _hote(adresse):
    return adresse[0] if isinstance(adresse, tuple) else adresse


_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex
_create = socket.create_connection


def _garde(adresse):
    if socket.AF_UNIX and isinstance(adresse, (str, bytes)):
        return
    h = str(_hote(adresse))
    if h not in LOCAL:
        raise ConnectionRefusedError(f"démo : connexion vers {h} refusée (127.0.0.1 seulement)")


def _connect_garde(self, adresse):
    _garde(adresse)
    return _connect(self, adresse)


def _connect_ex_garde(self, adresse):
    _garde(adresse)
    return _connect_ex(self, adresse)


def _create_garde(adresse, *a, **k):
    _garde(adresse)
    return _create(adresse, *a, **k)


socket.socket.connect = _connect_garde
socket.socket.connect_ex = _connect_ex_garde
socket.create_connection = _create_garde


# ---------------------------------------------------------------- certificats générés
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

T0 = dt.datetime.now(dt.timezone.utc)


def _cle(typ="ec", taille=2048):
    return ec.generate_private_key(ec.SECP256R1()) if typ == "ec" else rsa.generate_private_key(65537, taille)


def _nom(cn, o=None):
    a = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if o:
        a.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, o))
    return x509.Name(a)


def autorite_externe(cn, o, jours=3650, emetteur=None):
    k = _cle()
    ca, kca = emetteur or (None, None)
    c = (x509.CertificateBuilder().subject_name(_nom(cn, o)).issuer_name(ca.subject if ca else _nom(cn, o))
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(T0 - dt.timedelta(days=400)).not_valid_after(T0 + dt.timedelta(days=jours))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False))
    if ca is not None:
        c = c.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(kca.public_key()), critical=False)
    return c.sign(kca or k, hashes.SHA256()), k


def feuille(cn, noms, jours, emetteur=None, debut=-60, typ="ec", taille=2048, o=None):
    """Certificat serveur ; sans émetteur : auto-signé. `jours` négatif : déjà expiré."""
    k = _cle(typ, taille)
    gn = []
    for n in noms:
        try:
            gn.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            gn.append(x509.DNSName(n))
    ca, kca = emetteur or (None, None)
    b = (x509.CertificateBuilder().subject_name(_nom(cn, o)).issuer_name(ca.subject if ca else _nom(cn, o))
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(T0 + dt.timedelta(days=min(debut, jours - 1)))
         .not_valid_after(T0 + dt.timedelta(days=jours, hours=6))
         .add_extension(x509.SubjectAlternativeName(gn), critical=False)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    if ca is not None:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(kca.public_key()), critical=False)
    return b.sign(kca or k, hashes.SHA256()), k


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM).decode()


# ---------------------------------------------------------------- environnement de l'appli
def preparer(donnees: Path):
    donnees.mkdir(parents=True, exist_ok=True)
    mdp = donnees / "admin-password.txt"
    mdp.write_text(MDP + "\n", encoding="utf-8")
    os.environ.update({
        "KERTIVO_DONNEES": str(donnees),
        "KERTIVO_DEPOT_MAJ": "",            # aucune recherche de mise à jour
        "KERTIVO_PORT_ACME": "0",           # aucun répondeur http-01 (il écouterait sur toutes les interfaces)
        "KERTIVO_ADMIN_PASSWORD_FILE": str(mdp),
    })
    os.environ.pop("KERTIVO_CLE_PASSERELLE", None)
    sys.path.insert(0, str(RACINE / "backend"))


RELEVES: dict[tuple[str, int], list] = {}        # (hôte, port) -> chaîne présentée (relevé simulé)


def simuler_reseau():
    from app import sondes

    def sonder(hote, port=None, protocole="tls", sni=None, delai=sondes.DELAI):
        chaine = RELEVES.get((hote, int(port or 443)))
        if chaine is None:
            raise sondes.ErreurSonde("sonde.injoignable", "démo : aucune connexion réseau")
        return sondes.Releve(hote, int(port or 443), protocole,
                             [c.public_bytes(serialization.Encoding.DER) for c in chaine], "TLSv1.3",
                             "TLS_AES_256_GCM_SHA384")
    sondes.sonder = sonder


def arreter_taches(main):
    async def rien():
        # sans fin, comme les vraies boucles : une tâche terminée est une panne pour /api/v1/health (503)
        await asyncio.Event().wait()
    for o in (main.socle.maj, main.socle.alertes, main.socle.sauvegarde, main.socle.securite):
        o.boucle = rien
    main.boucle_collecte = rien
    main.boucle_renouvellement = rien


# ---------------------------------------------------------------- données
def remplir(main):
    from app.connecteurs import Trouve
    from app.db import j

    base, coffre = main.base, main.coffre
    now = time.time()
    main.socle.stock.poser("kertivo_reglages", {"seuils_jours": [30, 14, 7], "intervalle_collecte_h": 24,
                                                "delai_sonde_s": 10, "renouvellement_auto": True,
                                                "alerte_nom": True, "alerte_auto_signe": False})

    # autorité interne de kertivo + autorités « externes » (chaîne publique fictive)
    aid = main.autorite.creer("Autorité interne Exemple", "Exemple Root CA 2026", "Exemple", "ec384", 10)
    main.autorite.creer("Laboratoire de recette", "Exemple Lab CA", "Exemple", "ec256", 5)
    pub_racine = autorite_externe("Exemple Public Root X1", "Exemple Trust Services", 4000)
    pub_inter = autorite_externe("Exemple Public CA R11", "Exemple Trust Services", 1500, pub_racine)
    vend_racine = autorite_externe("Exemple Hardware Root", "Exemple Hardware", 5000)

    def interne(noms, jours):
        r = main.autorite.emettre(aid, noms, duree_jours=max(1, min(397, jours)), type_cle="ec256", auteur="kertivo-admin")
        c = x509.load_pem_x509_certificate(r["cert_pem"].encode())
        base.ecrire("INSERT OR IGNORE INTO cles (empreinte, cle, date) VALUES (?,?,?)",
                    (r["empreinte"], coffre.chiffrer(r["cle_pem"], f"cles:cle:{r['empreinte']}"), now))
        return [r["cert_pem"]] + r["chaine_pem"], c

    def publique(cn, noms, jours):
        c, _ = feuille(cn, noms, jours, pub_inter)
        return [pem(c), pem(pub_inter[0])]

    def auto(cn, noms, jours, **k):
        c, _ = feuille(cn, noms, jours, **k)
        return [pem(c)]

    cibles = {}

    def cible(nom, typ, plat, hote, port, proto="tls", etat="ok", erreur_cle=None, erreur=None, il_y_a_h=2.0,
              empreinte=None, identifiants=False, actif=True):
        cid = base.ecrire(
            "INSERT INTO cibles (nom, type, plateforme, hote, port, protocole, verification, empreinte, options, actif,"
            " cree, modifie, derniere_collecte, etat, erreur_cle, erreur) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (nom, typ, plat, hote, port, proto, "epingle", empreinte, "{}", int(actif), now - 86400 * 40, now - 86400 * 3,
             None if etat == "jamais" else now - il_y_a_h * 3600, etat, erreur_cle, erreur))
        if identifiants:
            base.ecrire("UPDATE cibles SET secret=? WHERE id=?",
                        (coffre.chiffrer({"utilisateur": "kertivo", "mot_de_passe": "demo"}, f"cibles:secret:{cid}"), cid))
        cibles[nom] = base.un("SELECT * FROM cibles WHERE id=?", (cid,))
        return cibles[nom]

    def ranger(nom, trouves):
        main.inventaire.enregistrer(cibles[nom], [Trouve(*t) for t in trouves], origine="collecte")

    # VMware
    vc_chaine, _ = interne(["vcsa-01.exemple.org"], 12)
    cible("vcsa-01.exemple.org", "vcenter", "vmware", "vcsa-01.exemple.org", 443, empreinte="00" * 32, identifiants=True)
    ranger("vcsa-01.exemple.org", [
        ("vcenter:machine_ssl", "vCenter — certificat TLS de l'interface", vc_chaine, True, "https"),
        ("vcenter:sts", "vCenter — signature des jetons (STS)",
         auto("ssoserverSign", ["vcsa-01.exemple.org"], 640, typ="rsa"), False, "sts"),
        ("vcenter:racine:1", "vCenter — racine de confiance", [pem(vend_racine[0])], False, "racine"),
    ])
    for i, (jours, ip) in enumerate([(-4, "192.0.2.21"), (26, "192.0.2.22"), (190, "192.0.2.23"), (320, "192.0.2.24")], 1):
        n = f"esx-0{i}.exemple.org"
        ch = interne([n, ip], jours)[0] if jours > 0 else auto(n, [n, ip], jours, typ="rsa")
        cible(n, "sonde", "vmware", n, 443)
        ranger(n, [(f"tls:443", "TLS 443", ch, False, "tls")])
        RELEVES[(n, 443)] = [x509.load_pem_x509_certificate(p.encode()) for p in ch]
    # Proxmox
    cible("pve-01.exemple.net", "proxmox", "proxmox", "pve-01.exemple.net", 8006, empreinte="11" * 32, identifiants=True)
    ranger("pve-01.exemple.net", [
        ("pve:pve-01:pveproxy", "Proxmox VE pve-01 — pveproxy-ssl.pem", interne(["pve-01.exemple.net"], 41)[0], True, "pveproxy"),
        ("pve:pve-02:pveproxy", "Proxmox VE pve-02 — pveproxy-ssl.pem", interne(["pve-02.exemple.net"], 41)[0], True, "pveproxy"),
        ("pve:pve-03:pveproxy", "Proxmox VE pve-03 — pveproxy-ssl.pem",
         auto("pve-03.exemple.net", ["pve-03.exemple.net"], 700, typ="rsa"), True, "pveproxy"),
    ])
    cible("pve-04.exemple.net", "proxmox", "proxmox", "203.0.113.14", 8006, etat="erreur",
          erreur_cle="connecteur.proxmox.auth_refusee", erreur="version : authentification refusée", empreinte="22" * 32,
          identifiants=True)
    cible("pbs-01.exemple.net", "sonde", "proxmox", "pbs-01.exemple.net", 8007)
    ranger("pbs-01.exemple.net", [("tls:8007", "TLS 8007", auto("pbs-01.exemple.net", ["pbs-01.exemple.net"], 250, typ="rsa"), False, "tls")])
    # BMC
    idrac = auto("idrac-r750-01.exemple.org", ["idrac-r750-01.exemple.org"], -12, typ="rsa", o="Exemple Hardware")
    cible("idrac-r750-01.exemple.org", "redfish", "bmc", "idrac-r750-01.exemple.org", 443, empreinte="33" * 32, identifiants=True)
    ranger("idrac-r750-01.exemple.org", [("redfish:bmc", "BMC — HTTPS /redfish/v1/Managers/iDRAC.Embedded.1/NetworkProtocol/HTTPS/Certificates/SecurityCertificate.1", idrac, True, "bmc")])
    cible("ilo-dl380-02.exemple.org", "sonde", "bmc", "ilo-dl380-02.exemple.org", 443)
    ranger("ilo-dl380-02.exemple.org", [("tls:443", "TLS 443", interne(["ilo-dl380-02.exemple.org"], 5)[0], False, "tls")])
    cible("xcc-sr650-03.exemple.org", "sonde", "bmc", "198.51.100.33", 443)
    ranger("xcc-sr650-03.exemple.org", [("tls:443", "TLS 443", auto("XCC-7Z73-SN01", ["xcc-sr650-03"], 1500, typ="rsa", taille=1024), False, "tls")])
    # Windows / Hyper-V
    cible("hv-01.exemple.org (WinRM)", "sonde", "hyperv", "hv-01.exemple.org", 5986)
    ranger("hv-01.exemple.org (WinRM)", [("tls:5986", "TLS 5986", interne(["hv-01.exemple.org"], 19)[0], False, "tls")])
    cible("hv-01.exemple.org (RDP)", "sonde", "hyperv", "hv-01.exemple.org", 3389, proto="rdp")
    ranger("hv-01.exemple.org (RDP)", [("rdp:3389", "RDP 3389", auto("hv-01.exemple.org", ["hv-01.exemple.org"], 160, typ="rsa"), False, "rdp")])
    # XCP-ng, KVM
    cible("xcp-01.exemple.net", "xapi", "xcpng", "xcp-01.exemple.net", 443, empreinte="44" * 32, identifiants=True)
    ranger("xcp-01.exemple.net", [("xapi:hote", "XenAPI xcp-01 — certificat TLS de l'hôte", auto("xcp-01.exemple.net", ["xcp-01.exemple.net"], 33, typ="rsa"), True, "xapi")])
    cible("kvm-01.exemple.net (libvirt)", "sonde", "kvm", "kvm-01.exemple.net", 16514)
    ranger("kvm-01.exemple.net (libvirt)", [("tls:16514", "TLS 16514", interne(["kvm-01.exemple.net"], 75)[0], False, "tls")])
    cible("kvm-01.exemple.net (Cockpit)", "sonde", "kvm", "kvm-01.exemple.net", 9090)
    ranger("kvm-01.exemple.net (Cockpit)", [("tls:9090", "TLS 9090", auto("kvm-01", ["kvm-01"], 300), False, "tls")])
    # réseau, applis, annuaires, messagerie
    cible("sw-core-01.exemple.org", "sonde", "reseau", "192.0.2.2", 443)
    ranger("sw-core-01.exemple.org", [("tls:443", "TLS 443", auto("sw-core-01", ["sw-core-01"], 2900, typ="rsa", taille=1024), False, "tls")])
    cible("intranet.exemple.org", "sonde", "appli", "intranet.exemple.org", 443)
    ranger("intranet.exemple.org", [("tls:443", "TLS 443", publique("intranet.exemple.org", ["intranet.exemple.org", "www.exemple.org"], 24), False, "tls")])
    cible("portail.exemple.net", "sonde", "appli", "portail.exemple.net", 443)
    ranger("portail.exemple.net", [("tls:443", "TLS 443", publique("portail.exemple.net", ["portail.exemple.net"], 67), False, "tls")])
    cible("dc-01.exemple.org", "sonde", "annuaire", "dc-01.exemple.org", 636)
    ranger("dc-01.exemple.org", [("tls:636", "TLS 636", interne(["dc-01.exemple.org", "exemple.org"], 290)[0], False, "tls")])
    cible("dc-02.exemple.org", "sonde", "annuaire", "dc-02.exemple.org", 389, proto="ldap")
    ranger("dc-02.exemple.org", [("ldap:389", "LDAP 389 (StartTLS)", interne(["dc-02.exemple.org", "exemple.org"], 9)[0], False, "ldap")])
    cible("mail.exemple.net", "sonde", "appli", "mail.exemple.net", 25, proto="smtp")
    ranger("mail.exemple.net", [("smtp:25", "SMTP 25 (STARTTLS)", publique("mail.exemple.net", ["mail.exemple.net", "smtp.exemple.net"], 51), False, "smtp")])
    # cibles en erreur ou jamais relevées
    cible("sauvegarde.exemple.net", "sonde", "appli", "198.51.100.77", 443, etat="erreur", erreur_cle="sonde.delai",
          erreur="198.51.100.77:443 ne répond pas (délai 10 s)")
    cible("nas-02.exemple.org", "sonde", "autre", "203.0.113.40", 5001, etat="erreur", erreur_cle="sonde.refuse",
          erreur="203.0.113.40:5001 refuse la connexion")
    cible("wiki.exemple.org", "sonde", "appli", "wiki.exemple.org", 443, etat="jamais")

    # certificat relevable pour l'ajout guidé (étape d'approbation)
    vc2, _ = feuille("vcsa-02.exemple.org", ["vcsa-02.exemple.org"], 210, vend_racine)
    RELEVES[("vcsa-02.exemple.org", 443)] = [vc2, vend_racine[0]]

    # historique : le certificat de l'interface du vCenter a été renouvellé il y a 78 jours puis relu
    emp = lambda nom, e: base.un("SELECT e.* FROM emplacements e JOIN cibles c ON c.id=e.cible_id WHERE c.nom=? "
                                 "AND e.emplacement=?", (nom, e))
    vc = emp("vcsa-01.exemple.org", "vcenter:machine_ssl")
    ancienne = pem(feuille("vcsa-01.exemple.org", ["vcsa-01.exemple.org"], -78, debut=-468)[0])
    from app import certs
    anc = certs.empreinte(x509.load_pem_x509_certificate(ancienne.encode()))
    base.ecrire("UPDATE historique SET date=?, ancienne=?, origine='renouvellement' WHERE emplacement_id=?",
                (now - 78 * 86400, anc, vc["id"]))
    base.ecrire("INSERT INTO historique (emplacement_id, date, ancienne, nouvelle, origine) VALUES (?,?,?,?,?)",
                (vc["id"], now - 420 * 86400, None, anc, "collecte"))

    # compte ACME fictif (aucune inscription réelle : la démo ne sort pas sur le réseau)
    from app import acme
    k = acme.nouvelle_cle_compte()
    cid = base.ecrire("INSERT INTO comptes_acme (nom, annuaire, contact, cle, kid, autorites_pem, cree, etat) VALUES "
                      "(?,?,?,?,?,?,?, 'valide')", ("ACME public Exemple", "https://acme.exemple.net/directory",
                                                    "pki@exemple.org", b"", "https://acme.exemple.net/acct/1042", None,
                                                    now - 30 * 86400))
    base.ecrire("UPDATE comptes_acme SET cle=? WHERE id=?",
                (coffre.chiffrer(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()).decode(), f"comptes_acme:cle:{cid}"), cid))
    cid2 = base.ecrire("INSERT INTO comptes_acme (nom, annuaire, contact, cle, kid, autorites_pem, cree, etat) VALUES "
                       "(?,?,?,?,?,?,?, 'valide')", ("ACME interne", "https://acme.pki.exemple.org/acme/directory", "",
                                                     b"", "https://acme.pki.exemple.org/acme/acct/7", pem(vend_racine[0]),
                                                     now - 12 * 86400))
    base.ecrire("UPDATE comptes_acme SET cle=? WHERE id=?",
                (coffre.chiffrer(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()).decode(), f"comptes_acme:cle:{cid2}"), cid2))

    # règles
    def regle(nom, e, methode, noms, duree, seuil, deployer=True, defi="http-01", dns=None, sujet=None, compte=None,
              type_cle="ec256"):
        x = emp(nom, e)
        gid = base.ecrire(
            "INSERT INTO regles (emplacement_id, methode, autorite_id, compte_acme_id, defi, dns, noms, sujet, type_cle,"
            " duree_jours, seuil_jours, deployer, actif, cree, modifie) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)",
            (x["id"], methode, aid if methode == "autorite" else None, compte if methode == "acme" else None, defi,
             j(dns or {}), j(noms), j(sujet or {}), type_cle, duree, seuil, int(deployer), now - 90 * 86400, now - 9 * 86400))
        if dns:
            base.ecrire("UPDATE regles SET dns_secret=? WHERE id=?",
                        (coffre.chiffrer("ZGVtby10c2lnLWV4ZW1wbGU=", f"regles:dns_secret:{gid}"), gid))
        return gid, x["id"]

    g_vc, e_vc = regle("vcsa-01.exemple.org", "vcenter:machine_ssl", "autorite", ["vcsa-01.exemple.org"], 90, 30)
    g_idrac, e_idrac = regle("idrac-r750-01.exemple.org", "redfish:bmc", "acme", ["idrac-r750-01.exemple.org"], 90, 30,
                             defi="dns-01", compte=cid2, type_cle="rsa2048",
                             dns={"serveur": "192.0.2.53", "port": 53, "zone": "exemple.org", "cle_nom": "kertivo-acme",
                                  "algorithme": "hmac-sha256", "attente": 20},
                             sujet={"pays": "FR", "organisation": "Exemple"})
    g_intra, e_intra = regle("intranet.exemple.org", "tls:443", "acme", ["intranet.exemple.org", "www.exemple.org"], 90, 30,
                             deployer=False, defi="dns-01", compte=cid,
                             dns={"serveur": "192.0.2.53", "port": 53, "zone": "exemple.org", "cle_nom": "kertivo-acme",
                                  "algorithme": "hmac-sha256", "attente": 0})
    regle("pve-01.exemple.net", "pve:pve-01:pveproxy", "autorite", ["pve-01.exemple.net"], 90, 30)
    regle("pve-01.exemple.net", "pve:pve-02:pveproxy", "autorite", ["pve-02.exemple.net"], 90, 30)
    regle("ilo-dl380-02.exemple.org", "tls:443", "autorite", ["ilo-dl380-02.exemple.org"], 90, 21, deployer=False)

    # journal des renouvellements
    def journal(gid, eid, il_y_a_j, etat, declencheur, etapes, duree_s=14, erreur_cle=None, erreur=None, nouvelle=None):
        d = now - il_y_a_j * 86400
        et = [{"t": d + i * max(1, duree_s // max(1, len(etapes))), "cle": c, "detail": det, "etat": e}
              for i, (c, det, e) in enumerate(etapes)]
        base.ecrire("INSERT INTO renouvellements (regle_id, emplacement_id, debut, fin, etat, declencheur, auteur, etapes,"
                    " nouvelle, erreur_cle, erreur) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (gid, eid, d, d + duree_s, etat, declencheur, "kertivo-admin" if declencheur == "manuel" else "",
                     j(et), nouvelle, erreur_cle, erreur))

    nv = base.un("SELECT empreinte FROM emplacements WHERE id=?", (e_vc,))["empreinte"]
    journal(g_vc, e_vc, 78, "ok", "auto", [
        ("cle", "ECDSA P-256", "ok"),
        ("emission", "autorité interne n° 1", "ok"),
        ("installation", "certificat TLS de vCenter remplacé ; les services qui l'utilisent peuvent redémarrer pendant quelques minutes", "ok"),
        ("epinglage", "empreinte épinglée remplacée par celle du certificat installé", "ok"),
        ("relecture", "collecte : ok", "ok")], 412, nouvelle=nv)
    journal(g_idrac, e_idrac, 1, "echec", "auto", [
        ("csr_equipement", "génération du CSR en cours sur le BMC (jusqu'à 10 minutes)", "info"),
        ("csr_equipement", "CSR fourni par le BMC (la clé reste sur le BMC)", "ok"),
        ("acme", "défi dns-01 présenté pour idrac-r750-01.exemple.org", "ok"),
        ("echec", "autorisation invalid : No TXT record found at _acme-challenge.idrac-r750-01.exemple.org", "echec")], 95,
        erreur_cle="acme.echec_autorisation", erreur="autorisation invalid : No TXT record found at _acme-challenge.idrac-r750-01.exemple.org")
    journal(g_intra, e_intra, 3, "ok", "manuel", [
        ("cle", "ECDSA P-256", "ok"),
        ("acme", "certificat reçu", "ok"),
        ("installation", "non demandée ou non prise en charge : certificat à télécharger", "info")], 48,
        nouvelle=base.un("SELECT empreinte FROM emplacements WHERE id=?", (e_intra,))["empreinte"])
    journal(g_vc, e_vc, 168, "ok", "auto", [
        ("cle", "ECDSA P-256", "ok"), ("emission", "autorité interne n° 1", "ok"),
        ("installation", "certificat TLS de vCenter remplacé ; les services qui l'utilisent peuvent redémarrer pendant quelques minutes", "ok"), ("relecture", "collecte : ok", "ok")], 380,
        nouvelle=anc)

    # un certificat émis à la main puis révoqué (liste des émis)
    r = main.autorite.emettre(aid, ["ancien-portail.exemple.org"], duree_jours=90, auteur="kertivo-admin")
    serie = base.un("SELECT serie FROM emis WHERE empreinte=?", (r["empreinte"],))["serie"]
    main.autorite.revoquer(aid, serie, "superseded")


def main_():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--port", type=int, default=18098)
    p.add_argument("--donnees", type=Path, default=None)
    a = p.parse_args()
    donnees = a.donnees or Path(tempfile.mkdtemp(prefix="kertivo-demo-"))
    neuf = not (donnees / "kertivo.sqlite").exists() and not any(donnees.glob("*.sqlite"))
    preparer(donnees)
    simuler_reseau()
    from app import main as m
    arreter_taches(m)
    if neuf:
        remplir(m)
    print(json.dumps({"url": f"http://127.0.0.1:{a.port}/", "donnees": str(donnees), "utilisateur": "kertivo-admin",
                      "mot_de_passe": MDP}, ensure_ascii=False), flush=True)
    import uvicorn
    uvicorn.run(m.app, host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main_()
