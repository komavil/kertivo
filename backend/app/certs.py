# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analyse des certificats X.509 : lecture PEM / DER / PKCS#7, fiche normalisée, contrôles (expiration, nom,
chaîne, clé faible, signature faible, auto-signé).

La fiche est un dict JSON (stockée telle quelle en base, renvoyée par l'API) ; elle ne contient jamais de clé
privée. Sources : RFC 5280 (profil X.509), RFC 6125 / RFC 9525 (vérification du nom de service : SAN d'abord, le CN
n'est plus consulté quand un SAN DNS existe), CA/Browser Forum Baseline Requirements § 6.1.5 (tailles de clé
minimales : RSA 2048, ECDSA P-256) et § 7.1.3 (SHA-1 interdit)."""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

MAX_PEM = 1024 * 1024          # 1 Mio de texte au plus par import
MAX_CERTS = 50                 # certificats par fichier importé ou par chaîne
_PEM_RE = re.compile(rb"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----.+?-----END (?:X509 |TRUSTED )?CERTIFICATE-----",
                     re.S)


class ErreurCertificat(ValueError):
    pass


def lire(donnees: bytes | str) -> list[x509.Certificate]:
    """Tous les certificats d'un contenu PEM (un ou plusieurs blocs), DER, ou PKCS#7 (PEM / DER)."""
    if isinstance(donnees, str):
        donnees = donnees.encode()
    if len(donnees) > MAX_PEM:
        raise ErreurCertificat("contenu trop gros (1 Mio au plus)")
    if b"-----BEGIN PKCS7-----" in donnees:
        try:
            certs = pkcs7.load_pem_pkcs7_certificates(donnees)
        except ValueError as e:
            raise ErreurCertificat(f"PKCS#7 illisible : {e}") from None
    elif b"-----BEGIN" in donnees:
        blocs = _PEM_RE.findall(donnees)
        if not blocs:
            raise ErreurCertificat("aucun bloc CERTIFICATE dans le PEM")
        certs = []
        for b in blocs[:MAX_CERTS + 1]:
            try:
                certs.append(x509.load_pem_x509_certificate(b))
            except ValueError as e:
                raise ErreurCertificat(f"certificat PEM illisible : {e}") from None
    else:
        try:
            certs = [x509.load_der_x509_certificate(donnees)]
        except ValueError:
            try:
                certs = pkcs7.load_der_pkcs7_certificates(donnees)
            except ValueError:
                raise ErreurCertificat("ni PEM, ni DER, ni PKCS#7") from None
    if not certs:
        raise ErreurCertificat("aucun certificat")
    if len(certs) > MAX_CERTS:
        raise ErreurCertificat(f"plus de {MAX_CERTS} certificats")
    return certs


def pem(c: x509.Certificate) -> str:
    return c.public_bytes(serialization.Encoding.PEM).decode()


def empreinte(c: x509.Certificate) -> str:
    return hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


def _nom(n: x509.Name) -> str:
    return n.rfc4514_string()


def _cn(n: x509.Name) -> str:
    v = n.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(v[0].value) if v else ""


def _ext(c: x509.Certificate, oid):
    try:
        return c.extensions.get_extension_for_oid(oid).value
    except x509.ExtensionNotFound:
        return None
    except ValueError:            # extension mal formée : traitée comme absente (la fiche le signale)
        return None


def cle_publique(c: x509.Certificate) -> tuple[str, int]:
    return cle_publique_objet(c.public_key())


def cle_publique_objet(k) -> tuple[str, int]:
    if isinstance(k, rsa.RSAPublicKey):
        return "RSA", k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return f"EC {k.curve.name}", k.curve.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(k, dsa.DSAPublicKey):
        return "DSA", k.key_size
    return type(k).__name__, 0


def _algo_signature(c: x509.Certificate) -> str:
    oid = c.signature_algorithm_oid
    return getattr(oid, "_name", "") or oid.dotted_string


def _hash_signature(c: x509.Certificate) -> str:
    try:
        h = c.signature_hash_algorithm
    except Exception:
        return ""
    return h.name if h is not None else ""


def noms(c: x509.Certificate) -> list[str]:
    """SAN DNS et IP (dans l'ordre du certificat)."""
    san = _ext(c, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    if san is None:
        return []
    r = [str(v) for v in san.get_values_for_type(x509.DNSName)]
    r += [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    return r


def nom_correspond(c: x509.Certificate, hote: str) -> bool:
    """RFC 6125 / 9525 : SAN DNS (joker sur le seul label le plus à gauche) ou SAN IP ; CN seulement sans SAN."""
    hote = (hote or "").strip().rstrip(".").lower()
    if not hote:
        return False
    try:
        ip = ipaddress.ip_address(hote.strip("[]"))
    except ValueError:
        ip = None
    san = _ext(c, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    if san is not None:
        if ip is not None:
            return ip in san.get_values_for_type(x509.IPAddress)
        return any(_joker(str(n).lower().rstrip("."), hote) for n in san.get_values_for_type(x509.DNSName))
    cn = _cn(c.subject).lower()
    return ip is None and bool(cn) and _joker(cn, hote)


def _joker(motif: str, hote: str) -> bool:
    if motif == hote:
        return True
    if motif.startswith("*.") and "." in hote:
        tete, reste = hote.split(".", 1)
        return bool(tete) and reste == motif[2:] and motif.count(".") >= 2
    return False


def auto_signe(c: x509.Certificate) -> bool:
    if c.issuer != c.subject:
        return False
    try:
        c.verify_directly_issued_by(c)
        return True
    except Exception:
        return False


def emis_par(c: x509.Certificate, emetteur: x509.Certificate) -> bool:
    try:
        c.verify_directly_issued_by(emetteur)
        return True
    except Exception:
        return False


def fiche(c: x509.Certificate) -> dict:
    """Fiche normalisée d'un certificat (sans contrôle lié à un usage : voir controler())."""
    typ, taille = cle_publique(c)
    bc = _ext(c, ExtensionOID.BASIC_CONSTRAINTS)
    eku = _ext(c, ExtensionOID.EXTENDED_KEY_USAGE)
    ski = _ext(c, ExtensionOID.SUBJECT_KEY_IDENTIFIER)
    aki = _ext(c, ExtensionOID.AUTHORITY_KEY_IDENTIFIER)
    usages = []
    if eku is not None:
        for u in eku:
            usages.append({ExtendedKeyUsageOID.SERVER_AUTH: "serverAuth", ExtendedKeyUsageOID.CLIENT_AUTH: "clientAuth",
                           ExtendedKeyUsageOID.CODE_SIGNING: "codeSigning"}.get(u, u.dotted_string))
    return {
        "empreinte": empreinte(c),
        "sujet": _nom(c.subject),
        "cn": _cn(c.subject),
        "emetteur": _nom(c.issuer),
        "emetteur_cn": _cn(c.issuer),
        "serie": format(c.serial_number, "x"),
        "debut": c.not_valid_before_utc.isoformat(),
        "fin": c.not_valid_after_utc.isoformat(),
        "noms": noms(c),
        "cle": typ,
        "taille_cle": taille,
        "signature": _algo_signature(c),
        "hash_signature": _hash_signature(c),
        "autorite": bool(bc.ca) if bc is not None else False,
        "auto_signe": auto_signe(c),
        "usages": usages,
        "ski": ski.digest.hex() if ski is not None else "",
        "aki": aki.key_identifier.hex() if aki is not None and aki.key_identifier else "",
        "version": c.version.name,
    }


def jours_restants(fin_iso: str, maintenant: dt.datetime | None = None) -> float:
    maintenant = maintenant or dt.datetime.now(dt.timezone.utc)
    return (dt.datetime.fromisoformat(fin_iso) - maintenant).total_seconds() / 86400


def controler(chaine: list[x509.Certificate], hote: str | None = None, maintenant: dt.datetime | None = None,
              autorites: list[x509.Certificate] | None = None) -> list[dict]:
    """Constats sur une chaîne présentée (feuille d'abord) : [{"code", "niveau", "params"}].
    niveau : "critique" | "attention" | "info". Les seuils d'expiration sont appliqués ailleurs (alertes)."""
    maintenant = maintenant or dt.datetime.now(dt.timezone.utc)
    r = []
    if not chaine:
        return [{"code": "chaine_vide", "niveau": "critique", "params": {}}]
    f = chaine[0]
    if f.not_valid_after_utc < maintenant:
        r.append({"code": "expire", "niveau": "critique", "params": {"fin": f.not_valid_after_utc.isoformat()}})
    if f.not_valid_before_utc > maintenant:
        r.append({"code": "pas_encore_valide", "niveau": "critique",
                  "params": {"debut": f.not_valid_before_utc.isoformat()}})
    if hote and not nom_correspond(f, hote):
        r.append({"code": "nom_different", "niveau": "attention", "params": {"hote": hote, "noms": noms(f)}})
    typ, taille = cle_publique(f)
    if (typ == "RSA" and taille < 2048) or (typ == "DSA") or (typ.startswith("EC") and taille < 256):
        r.append({"code": "cle_faible", "niveau": "critique", "params": {"cle": typ, "taille": taille}})
    h = _hash_signature(f)
    if h in ("sha1", "md5"):
        r.append({"code": "signature_faible", "niveau": "critique", "params": {"hash": h}})
    bc = _ext(f, ExtensionOID.BASIC_CONSTRAINTS)
    if auto_signe(f) and not (bc is not None and bc.ca):
        r.append({"code": "auto_signe", "niveau": "info", "params": {}})
    # chaîne : chaque maillon émis par le suivant ; maillon manquant signalé
    for i in range(len(chaine) - 1):
        if not emis_par(chaine[i], chaine[i + 1]):
            r.append({"code": "chaine_desordre", "niveau": "attention", "params": {"rang": i}})
            break
    dernier = chaine[-1]
    if not auto_signe(dernier):
        connues = autorites or []
        if not any(emis_par(dernier, a) for a in connues):
            r.append({"code": "chaine_incomplete", "niveau": "info" if not connues else "attention",
                      "params": {"emetteur": _nom(dernier.issuer)}})
    for i, c in enumerate(chaine[1:], 1):
        if c.not_valid_after_utc < maintenant:
            r.append({"code": "intermediaire_expire", "niveau": "critique",
                      "params": {"rang": i, "cn": _cn(c.subject)}})
    return r


def chaine_triee(certs: list[x509.Certificate]) -> list[x509.Certificate]:
    """Remet une liste dans l'ordre feuille → racine (la feuille = celui qui n'émet aucun autre de la liste)."""
    if len(certs) <= 1:
        return list(certs)
    restants = list(certs)
    emetteurs = {id(c) for c in restants for d in restants if d is not c and emis_par(d, c)}
    feuilles = [c for c in restants if id(c) not in emetteurs] or [restants[0]]
    ordre = [feuilles[0]]
    restants.remove(feuilles[0])
    while restants:
        suivant = next((c for c in restants if emis_par(ordre[-1], c)), None)
        if suivant is None:
            break
        ordre.append(suivant)
        restants.remove(suivant)
    return ordre + restants


def sha256_der(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def cle_privee_correspond(c: x509.Certificate, cle_pem: str | bytes) -> bool:
    if isinstance(cle_pem, str):
        cle_pem = cle_pem.encode()
    k = serialization.load_pem_private_key(cle_pem, None)
    pub = serialization.PublicFormat.SubjectPublicKeyInfo
    return (k.public_key().public_bytes(serialization.Encoding.DER, pub)
            == c.public_key().public_bytes(serialization.Encoding.DER, pub))


__all__ = ["ErreurCertificat", "lire", "pem", "empreinte", "fiche", "controler", "nom_correspond", "noms",
           "auto_signe", "emis_par", "jours_restants", "chaine_triee", "cle_privee_correspond", "hashes"]
