# SPDX-License-Identifier: AGPL-3.0-or-later
"""Autorité de certification interne : création d'une racine, émission de certificats serveur (clé générée par
kertivo ou CSR fourni), révocation et liste de révocation (CRL).

Profil des certificats émis (RFC 5280, CA/Browser Forum Baseline Requirements § 7.1.2.7 pour un certificat serveur) :
numéro de série aléatoire de 159 bits, SAN obligatoire (DNS et IP), EKU serverAuth (+ clientAuth sur demande),
KeyUsage digitalSignature (+ keyEncipherment pour RSA), BasicConstraints CA:FALSE, AKI / SKI, durée bornée
(397 jours au plus). Racine : BasicConstraints CA:TRUE pathlen 0 (aucune autorité intermédiaire ne peut en
dériver), KeyUsage keyCertSign + cRLSign, clé EC P-384 ou RSA 4096, 10 ans par défaut.
La clé privée de la racine est chiffrée dans le coffre (AES-256-GCM) ; elle n'est jamais exportée par l'API."""
from __future__ import annotations

import datetime as dt
import ipaddress
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import certs
from .coffre import Coffre
from .db import Base, j, maintenant

DUREE_MAX = 397
TYPES_CLE = ("ec256", "ec384", "rsa2048", "rsa3072", "rsa4096")


class ErreurAutorite(ValueError):
    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


def generer_cle(type_cle: str):
    if type_cle == "ec256":
        return ec.generate_private_key(ec.SECP256R1())
    if type_cle == "ec384":
        return ec.generate_private_key(ec.SECP384R1())
    if type_cle in ("rsa2048", "rsa3072", "rsa4096"):
        return rsa.generate_private_key(65537, int(type_cle[3:]))
    raise ErreurAutorite("autorite.type_cle", f"type de clé inconnu : {type_cle}")


def pem_cle(k) -> str:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()


def noms_valides(noms: list[str]) -> list[x509.GeneralName]:
    """Noms DNS (LDH, joker sur le seul label de gauche) ou adresses IP ; refus explicite sinon."""
    sortie = []
    if not noms:
        raise ErreurAutorite("autorite.sans_nom", "au moins un nom (DNS ou IP) est requis")
    if len(noms) > 100:
        raise ErreurAutorite("autorite.trop_de_noms", "100 noms au plus")
    for n in noms:
        n = (n or "").strip().rstrip(".").lower()
        try:
            sortie.append(x509.IPAddress(ipaddress.ip_address(n)))
            continue
        except ValueError:
            pass
        labels = n.split(".")
        ok = 0 < len(n) <= 253 and all(
            0 < len(lb) <= 63 and all(ch.isalnum() and ch.isascii() or ch == "-" for ch in lb)
            and not lb.startswith("-") and not lb.endswith("-")
            for lb in (labels[1:] if labels[0] == "*" else labels))
        if not ok or (labels[0] == "*" and len(labels) < 3):
            raise ErreurAutorite("autorite.nom_invalide", f"nom invalide : {n[:80]}")
        sortie.append(x509.DNSName(n))
    return sortie


def contraintes_noms(permis: list[str]) -> x509.NameConstraints | None:
    """« exemple.org » (et ses sous-domaines), « 10.0.0.0/8 » → extension. Une famille sans rien de permis est exclue
    en entier : la RFC 5280 laisse libre toute famille dont l'extension ne parle pas."""
    noms = [n.strip().rstrip(".").lower() for n in permis if n.strip()]
    if not noms:
        return None
    if len(noms) > 50:
        raise ErreurAutorite("autorite.limites", "noms permis : 50 au plus")
    dns, reseaux = [], []
    for n in dict.fromkeys(noms):
        try:
            reseaux.append(x509.IPAddress(ipaddress.ip_network(n)))
            continue
        except ValueError:
            pass
        if "*" in n or "/" in n or ":" in n or n.replace(".", "").isdigit():
            raise ErreurAutorite("autorite.limites", f"nom permis invalide (domaine ou réseau CIDR) : {n[:80]}")
        dns += noms_valides([n.lstrip(".")])
    exclus = [] if dns else [x509.DNSName("")]
    versions = {r.value.version for r in reseaux}
    exclus += [x509.IPAddress(ipaddress.ip_network(r)) for v, r in ((4, "0.0.0.0/0"), (6, "::/0")) if v not in versions]
    return x509.NameConstraints(permitted_subtrees=dns + reseaux, excluded_subtrees=exclus or None)


def limites_noms(ca: x509.Certificate) -> list[x509.GeneralName] | None:
    """Noms permis par une racine, None si elle n'a pas de limite."""
    try:
        return list(ca.extensions.get_extension_for_class(x509.NameConstraints).value.permitted_subtrees or [])
    except x509.ExtensionNotFound:
        return None


def _permis(g: x509.GeneralName, limites: list[x509.GeneralName]) -> bool:
    if isinstance(g, x509.IPAddress):
        return any(isinstance(p, x509.IPAddress) and g.value in p.value for p in limites)
    nom = g.value.removeprefix("*.")
    return any(isinstance(p, x509.DNSName) and (nom == p.value or nom.endswith("." + p.value)) for p in limites)


class Autorite:
    def __init__(self, base: Base, coffre: Coffre):
        self.base, self.coffre = base, coffre
        self._crl: dict[int, tuple[tuple, float, bytes]] = {}
        self._verrou_crl = threading.Lock()

    def creer(self, nom: str, cn: str, organisation: str = "", type_cle: str = "ec384", annees: int = 10,
              noms_permis: list[str] | None = None) -> int:
        """`noms_permis` : domaines DNS et réseaux IP hors desquels aucun certificat de cette racine n'est accepté par
        les clients (Name Constraints critiques, RFC 5280 § 4.2.1.10) ; vide = sans limite (revue 0.0.1 R-09)."""
        nom, cn = (nom or "").strip(), (cn or "").strip()
        if not nom or len(nom) > 80 or not cn or len(cn) > 64:
            raise ErreurAutorite("autorite.nom_requis", "nom (80 car.) et nom commun (64 car.) requis")
        if not 1 <= int(annees) <= 25:
            raise ErreurAutorite("autorite.duree", "durée de la racine : 1 à 25 ans")
        if self.base.un("SELECT 1 FROM autorites WHERE nom=?", (nom,)):
            raise ErreurAutorite("autorite.existe", "une autorité porte déjà ce nom")
        contraintes = contraintes_noms(noms_permis or [])
        k = generer_cle(type_cle)
        attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
        if organisation.strip():
            attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organisation.strip()[:64]))
        sujet = x509.Name(attrs)
        t = dt.datetime.now(dt.timezone.utc)
        c = (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(t - dt.timedelta(minutes=5)).not_valid_after(t + dt.timedelta(days=365 * int(annees)))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False))
        if contraintes is not None:
            c = c.add_extension(contraintes, critical=True)
        c = c.sign(k, hashes.SHA384() if type_cle == "ec384" else hashes.SHA256())
        with self.base.transaction() as tx:
            cur = tx.execute("INSERT INTO autorites (nom, pem, cle, empreinte, cree) VALUES (?,?,?,?,?)",
                             (nom, certs.pem(c), b"", certs.empreinte(c), maintenant()))
            aid = cur.lastrowid
            tx.execute("UPDATE autorites SET cle=? WHERE id=?",
                       (self.coffre.chiffrer(pem_cle(k), f"autorites:cle:{aid}"), aid))
        return aid

    def _charger(self, aid: int):
        a = self.base.un("SELECT * FROM autorites WHERE id=?", (aid,))
        if a is None:
            raise ErreurAutorite("autorite.inconnue", "autorité inconnue")
        if not a["active"]:
            raise ErreurAutorite("autorite.inactive", "autorité désactivée")
        c = x509.load_pem_x509_certificate(a["pem"].encode())
        k = serialization.load_pem_private_key(self.coffre.dechiffrer(a["cle"], f"autorites:cle:{aid}").encode(), None)
        return a, c, k

    def emettre(self, aid: int, noms: list[str], duree_jours: int = 90, type_cle: str = "ec256",
                csr_pem: str | None = None, client: bool = False, auteur: str = "") -> dict:
        """Émet un certificat serveur. Sans CSR : la clé est générée et rendue (PEM) avec le certificat."""
        a, ca, kca = self._charger(aid)
        duree = int(duree_jours)
        if not 1 <= duree <= DUREE_MAX:
            raise ErreurAutorite("autorite.duree", f"durée : 1 à {DUREE_MAX} jours")
        gn = noms_valides(noms)
        limites = limites_noms(ca)
        for g in gn if limites is not None else ():
            if not _permis(g, limites):
                raise ErreurAutorite("autorite.nom_hors_limites", f"nom hors des limites de cette autorité : {g.value}")
        cle_pem = None
        if csr_pem:
            try:
                csr = x509.load_pem_x509_csr(csr_pem.encode() if isinstance(csr_pem, str) else csr_pem)
            except ValueError:
                raise ErreurAutorite("autorite.csr_illisible", "CSR PEM illisible") from None
            if not csr.is_signature_valid:
                raise ErreurAutorite("autorite.csr_signature", "signature du CSR invalide")
            pub = csr.public_key()
            typ, taille = certs.cle_publique_objet(pub)
            if (typ == "RSA" and taille < 2048) or (typ.startswith("EC") and taille < 256) or typ == "DSA":
                raise ErreurAutorite("autorite.cle_faible", f"clé du CSR trop faible ({typ} {taille})")
        else:
            k = generer_cle(type_cle)
            pub, cle_pem = k.public_key(), pem_cle(k)
        t = dt.datetime.now(dt.timezone.utc)
        fin = min(t + dt.timedelta(days=duree), ca.not_valid_after_utc)
        premier = gn[0]
        cn = str(premier.value)
        if limites is not None and not any(isinstance(g, x509.DNSName) for g in gn):
            cn = f"IP {cn}"              # sans nom DNS, OpenSSL contrôle le CN comme un nom DNS : une IP nue serait refusée
        usages = [ExtendedKeyUsageOID.SERVER_AUTH] + ([ExtendedKeyUsageOID.CLIENT_AUTH] if client else [])
        est_rsa = isinstance(pub, rsa.RSAPublicKey)
        c = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn[:64])]))
             .issuer_name(ca.subject).public_key(pub)
             .serial_number(x509.random_serial_number())
             .not_valid_before(t - dt.timedelta(minutes=5)).not_valid_after(fin)
             .add_extension(x509.SubjectAlternativeName(gn), critical=False)
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(True, False, est_rsa, False, False, False, False, False, False),
                            critical=True)
             .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(kca.public_key()), critical=False)
             .sign(kca, hashes.SHA384() if isinstance(kca, ec.EllipticCurvePrivateKey)
                   and kca.curve.key_size >= 384 else hashes.SHA256()))
        self.base.ecrire("INSERT INTO emis (autorite_id, serie, empreinte, sujet, noms, fin, date, auteur) VALUES "
                         "(?,?,?,?,?,?,?,?)", (aid, format(c.serial_number, "x"), certs.empreinte(c),
                                               c.subject.rfc4514_string(), j([str(g.value) for g in gn]),
                                               c.not_valid_after_utc.isoformat(), maintenant(), auteur[:100]))
        return {"cert_pem": certs.pem(c), "cle_pem": cle_pem, "chaine_pem": [a["pem"]],
                "empreinte": certs.empreinte(c)}

    def revoquer(self, aid: int, serie: str, raison: str = "unspecified") -> None:
        if raison not in RAISONS:
            raise ErreurAutorite("autorite.raison", "raison de révocation inconnue")
        n = self.base.ecrire("UPDATE emis SET revoque_le=?, raison=? WHERE autorite_id=? AND serie=? AND revoque_le "
                             "IS NULL", (maintenant(), raison, aid, serie.lower()))
        if not n:
            raise ErreurAutorite("autorite.serie_inconnue", "numéro de série inconnu ou déjà révoqué")

    def crl_publiee(self, aid: int, jours: int = 7) -> bytes:
        """CRL servie sans authentification (/pki/<id>/crl) : gardée en mémoire et refaite seulement après une
        révocation, un changement d'état de l'autorité ou à mi-validité ; jamais une écriture en base par requête
        (revue 0.0.1 A-03)."""
        etat = self.base.un("SELECT a.active, (SELECT count(*) FROM emis e WHERE e.autorite_id=a.id AND "
                            "e.revoque_le IS NOT NULL) AS n, (SELECT max(revoque_le) FROM emis e WHERE "
                            "e.autorite_id=a.id) AS m FROM autorites a WHERE a.id=?", (aid,))
        if etat is None:
            raise ErreurAutorite("autorite.inconnue", "autorité inconnue")
        cle = (etat["active"], etat["n"], etat["m"])
        with self._verrou_crl:
            c = self._crl.get(aid)
            if c and c[0] == cle and time.monotonic() - c[1] < jours * 43200:
                return c[2]
            der = self.crl(aid, jours)
            self._crl[aid] = (cle, time.monotonic(), der)
            return der

    def crl(self, aid: int, jours: int = 7) -> bytes:
        """CRL (DER) signée de l'autorité, valable `jours` jours, numéro croissant (RFC 5280 § 5.2.3)."""
        a, ca, kca = self._charger(aid)
        with self.base.transaction() as tx:
            tx.execute("UPDATE autorites SET crl_numero=crl_numero+1 WHERE id=?", (aid,))
            numero = tx.execute("SELECT crl_numero FROM autorites WHERE id=?", (aid,)).fetchone()[0]
        t = dt.datetime.now(dt.timezone.utc)
        b = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(t)
             .next_update(t + dt.timedelta(days=jours))
             .add_extension(x509.CRLNumber(numero), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(kca.public_key()), critical=False))
        for r in self.base.lire("SELECT serie, revoque_le, raison FROM emis WHERE autorite_id=? AND revoque_le IS NOT "
                                "NULL", (aid,)):
            rc = (x509.RevokedCertificateBuilder().serial_number(int(r["serie"], 16))
                  .revocation_date(dt.datetime.fromtimestamp(r["revoque_le"], dt.timezone.utc)))
            if r["raison"] and r["raison"] != "unspecified":
                rc = rc.add_extension(x509.CRLReason(RAISONS[r["raison"]]), critical=False)
            b = b.add_revoked_certificate(rc.build())
        crl = b.sign(kca, hashes.SHA256())
        return crl.public_bytes(serialization.Encoding.DER)


RAISONS = {
    "unspecified": x509.ReasonFlags.unspecified,
    "keyCompromise": x509.ReasonFlags.key_compromise,
    "superseded": x509.ReasonFlags.superseded,
    "cessationOfOperation": x509.ReasonFlags.cessation_of_operation,
    "affiliationChanged": x509.ReasonFlags.affiliation_changed,
}
