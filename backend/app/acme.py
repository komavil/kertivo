# SPDX-License-Identifier: AGPL-3.0-or-later
"""Client ACME (RFC 8555) : compte, commande, défis http-01 et dns-01, finalisation, téléchargement de la chaîne ;
External Account Binding (§ 7.3.4) pour les autorités qui l'exigent ; ACME Renewal Information (RFC 9773).

Pourquoi un client maison plutôt que la bibliothèque `acme` de Certbot : elle tire pyOpenSSL et josepy (pyOpenSSL
est déconseillé par ses propres auteurs pour un nouveau code) ; le protocole tient ici en un module de la
bibliothèque standard + `cryptography` + `httpx`, déjà présents, et il est essayé contre Pebble, le serveur de test
de Let's Encrypt (tests/test_acme.py).

Points du protocole appliqués :
- JWS ES256 (clé de compte EC P-256), en-tête protégé `alg`, `nonce`, `url`, et `jwk` (newAccount) ou `kid` (le
  reste) ; signature ECDSA au format brut r‖s (RFC 7518 § 3.4) ; `Content-Type: application/jose+json` ;
- POST-as-GET (§ 6.3, corps vide) pour toute lecture ; nonce repris de chaque réponse, `badNonce` rejoué (3 fois) ;
- `Retry-After` respecté entre 1 et 30 s, attente totale bornée ;
- key authorization = token « . » base64url(empreinte RFC 7638 SHA-256 de la clé publique du compte) ;
  http-01 : corps servi sur http://<nom>/.well-known/acme-challenge/<token> ; dns-01 : TXT
  `_acme-challenge.<nom>` = base64url(SHA-256(key authorization)) ;
- finalisation : CSR PKCS#10 en DER base64url ; chaîne téléchargée en `application/pem-certificate-chain` ;
- ARI : identifiant base64url(keyIdentifier de l'AKI) « . » base64url(numéro de série DER), `suggestedWindow`.
Sources : https://www.rfc-editor.org/rfc/rfc8555.html, https://www.rfc-editor.org/rfc/rfc7638.html,
https://www.rfc-editor.org/rfc/rfc9773.html, https://github.com/letsencrypt/pebble (consultées le 2026-12-28)."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import re
import time
from typing import Callable

import httpx
from ksocle.admin import lecture as _lecture
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtensionOID, NameOID

from . import adresses, transport

MAX_REPONSE = 1024 * 1024
ATTENTE_MAX = 300.0
JETON_RE = re.compile(r"^[A-Za-z0-9_-]{1,256}$")


class ErreurAcme(Exception):
    def __init__(self, cle: str, detail: str, type_acme: str = ""):
        super().__init__(detail)
        self.cle, self.detail, self.type_acme = cle, detail, type_acme


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def nouvelle_cle_compte() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def jwk(cle: ec.EllipticCurvePrivateKey) -> dict:
    n = cle.public_key().public_numbers()
    return {"crv": "P-256", "kty": "EC", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}


def empreinte_jwk(cle: ec.EllipticCurvePrivateKey) -> str:
    """RFC 7638 : membres obligatoires, ordre lexicographique, sans espace."""
    k = jwk(cle)
    brut = json.dumps({m: k[m] for m in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return b64u(hashlib.sha256(brut.encode()).digest())


def autorisation_cle(token: str, cle: ec.EllipticCurvePrivateKey) -> str:
    return f"{token}.{empreinte_jwk(cle)}"


def valeur_dns01(key_authorization: str) -> str:
    return b64u(hashlib.sha256(key_authorization.encode()).digest())


def id_ari(cert: x509.Certificate) -> str:
    """RFC 9773 § 4.1."""
    try:
        aki = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value.key_identifier
    except x509.ExtensionNotFound:
        aki = None
    if not aki:
        raise ErreurAcme("acme.ari_sans_aki", "certificat sans AuthorityKeyIdentifier : ARI impossible")
    n = cert.serial_number
    der = n.to_bytes((n.bit_length() + 8) // 8 or 1, "big")      # entier DER positif (octet 0 de tête si besoin)
    return f"{b64u(aki)}.{b64u(der)}"


def csr(noms: list[str], cle) -> bytes:
    """CSR PKCS#10 (DER) : CN = premier nom, SAN = tous les noms (DNS ou IP)."""
    import ipaddress
    gn = []
    for n in noms:
        try:
            gn.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            gn.append(x509.DNSName(n))
    b = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, noms[0][:64])])
    ).add_extension(x509.SubjectAlternativeName(gn), critical=False)
    return b.sign(cle, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class _Reponse:
    """Réponse HTTP déjà lue (corps borné)."""
    __slots__ = ("status_code", "headers", "contenu")

    def __init__(self, status_code: int, headers, contenu: bytes):
        self.status_code, self.headers, self.contenu = status_code, headers, contenu


class ClientAcme:
    def __init__(self, annuaire: str, cle: ec.EllipticCurvePrivateKey, kid: str | None = None,
                 autorites_pem: str | None = None, delai: float = 30.0, attente_max: float = ATTENTE_MAX,
                 journal: Callable[[str], None] | None = None):
        if not annuaire.startswith("https://"):
            raise ErreurAcme("acme.annuaire_https", "l'annuaire ACME doit être en https")
        if not isinstance(cle, ec.EllipticCurvePrivateKey) or cle.curve.name != "secp256r1":
            raise ErreurAcme("acme.cle_compte", "clé de compte EC P-256 attendue")
        self.annuaire_url, self.cle, self.kid = annuaire, cle, kid
        self.attente_max = attente_max
        self.journal = journal or (lambda m: None)
        ctx = transport.contexte_autorite(autorites_pem)
        self.http = httpx.Client(verify=ctx, timeout=delai, follow_redirects=False, trust_env=False,
                                 headers={"User-Agent": "kertivo-acme", **_lecture.ENTETES},
                                 event_hooks={"request": [adresses.avant_requete]})
        self._annuaire: dict | None = None
        self._nonce: str | None = None

    def fermer(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.fermer()

    # ------------------------------------------------------------------ transport
    def _requete(self, methode: str, url: str, **kw) -> "_Reponse":
        """Requête lue en flux et bornée à MAX_REPONSE : un serveur ACME hostile ne peut pas faire lire une réponse
        géante en mémoire (revue 0.0.1 A-08) ; réponse compressée refusée sans être décompressée (CVE-2026-142228)."""
        try:
            with self.http.stream(methode, url, **kw) as r:
                try:
                    corps = _lecture.lire(r, MAX_REPONSE)
                except _lecture.ReponseRefusee as e:
                    cle = "trop_grosse" if "trop grande" in str(e) else "compressee"
                    raise ErreurAcme(f"acme.reponse_{cle}", f"réponse ACME refusée (1 Mio au plus) : {e}") from None
                return _Reponse(r.status_code, r.headers, corps)
        except adresses.AdresseRefusee as e:
            raise ErreurAcme("acme.adresse_refusee", e.detail) from None

    @staticmethod
    def _lire(r: "_Reponse") -> bytes:
        return r.contenu

    def annuaire(self) -> dict:
        if self._annuaire is None:
            try:
                r = self._requete("GET", self.annuaire_url)
            except httpx.HTTPError as e:
                raise ErreurAcme("acme.injoignable", f"annuaire ACME injoignable : {type(e).__name__}") from None
            if r.status_code != 200:
                raise ErreurAcme("acme.annuaire", f"annuaire ACME : HTTP {r.status_code}")
            try:
                d = json.loads(self._lire(r))
            except ValueError:
                raise ErreurAcme("acme.annuaire", "annuaire ACME illisible") from None
            for k in ("newNonce", "newAccount", "newOrder"):
                if not isinstance(d.get(k), str) or not d[k].startswith("https://"):
                    raise ErreurAcme("acme.annuaire", f"annuaire ACME sans {k} https")
            self._annuaire = d
        return self._annuaire

    def _nouveau_nonce(self) -> str:
        r = self._requete("HEAD", self.annuaire()["newNonce"])
        n = r.headers.get("Replay-Nonce")
        if not n:
            raise ErreurAcme("acme.nonce", "le serveur ACME n'a pas fourni de nonce")
        return n

    def _signer(self, url: str, payload, avec_jwk: bool) -> bytes:
        nonce = self._nonce or self._nouveau_nonce()
        self._nonce = None
        protege = {"alg": "ES256", "nonce": nonce, "url": url}
        if avec_jwk or not self.kid:
            protege["jwk"] = jwk(self.cle)
        else:
            protege["kid"] = self.kid
        p64 = b64u(json.dumps(protege, separators=(",", ":")).encode())
        c64 = "" if payload is None else b64u(json.dumps(payload, separators=(",", ":")).encode())
        r_, s_ = decode_dss_signature(self.cle.sign(f"{p64}.{c64}".encode(), ec.ECDSA(hashes.SHA256())))
        sig = r_.to_bytes(32, "big") + s_.to_bytes(32, "big")
        return json.dumps({"protected": p64, "payload": c64, "signature": b64u(sig)}).encode()

    def post(self, url: str, payload=None, avec_jwk: bool = False, accepter: str = "application/json"):
        """payload None = POST-as-GET. Renvoie (réponse, corps)."""
        if not url.startswith("https://"):
            raise ErreurAcme("acme.url", "URL ACME non https refusée")
        for essai in range(4):
            corps = self._signer(url, payload, avec_jwk)
            try:
                r = self._requete("POST", url, content=corps, headers={"Content-Type": "application/jose+json",
                                                                "Accept": accepter})
            except httpx.HTTPError as e:
                raise ErreurAcme("acme.injoignable", f"serveur ACME injoignable : {type(e).__name__}") from None
            self._nonce = r.headers.get("Replay-Nonce") or None
            brut = self._lire(r)
            if r.status_code < 400:
                return r, brut
            try:
                err = json.loads(brut)
            except ValueError:
                err = {}
            typ = str(err.get("type", ""))
            if typ.endswith(":badNonce") and essai < 3:
                continue
            detail = str(err.get("detail", ""))[:300] or f"HTTP {r.status_code}"
            raise ErreurAcme("acme.refus", f"ACME : {detail}", typ)
        raise ErreurAcme("acme.nonce", "nonces refusés à répétition")

    def _json(self, brut: bytes) -> dict:
        try:
            d = json.loads(brut)
        except ValueError:
            raise ErreurAcme("acme.reponse_invalide", "réponse ACME illisible") from None
        if not isinstance(d, dict):
            raise ErreurAcme("acme.reponse_invalide", "réponse ACME inattendue")
        return d

    # ------------------------------------------------------------------ compte
    def compte(self, contact: str = "", eab_kid: str = "", eab_hmac: str = "") -> str:
        """Crée le compte (ou retrouve le compte existant de cette clé) ; renvoie son URL (kid)."""
        url = self.annuaire()["newAccount"]
        charge: dict = {"termsOfServiceAgreed": True}
        if contact:
            charge["contact"] = [c if c.startswith("mailto:") else f"mailto:{c}" for c in contact.split(",") if c]
        if eab_kid:
            p64 = b64u(json.dumps({"alg": "HS256", "kid": eab_kid, "url": url}, separators=(",", ":")).encode())
            c64 = b64u(json.dumps(jwk(self.cle), separators=(",", ":")).encode())
            mac = hmac.new(b64u_dec(eab_hmac), f"{p64}.{c64}".encode(), hashlib.sha256).digest()
            charge["externalAccountBinding"] = {"protected": p64, "payload": c64, "signature": b64u(mac)}
        elif self.annuaire().get("meta", {}).get("externalAccountRequired"):
            raise ErreurAcme("acme.eab_requis", "ce serveur ACME exige un External Account Binding (kid + clé HMAC)")
        r, _ = self.post(url, charge, avec_jwk=True)
        kid = r.headers.get("Location")
        if not kid or not kid.startswith("https://"):
            raise ErreurAcme("acme.compte", "le serveur ACME n'a pas renvoyé l'URL du compte")
        self.kid = kid
        return kid

    # ------------------------------------------------------------------ commande
    def _attendre(self, url: str, fini: set[str], echec: set[str], quoi: str) -> dict:
        fin = time.monotonic() + self.attente_max
        while True:
            r, brut = self.post(url)
            d = self._json(brut)
            st = d.get("status")
            if st in fini:
                return d
            if st in echec:
                err = d.get("error") or next((c.get("error") for c in d.get("challenges", []) if c.get("error")), {})
                raise ErreurAcme("acme.echec_" + quoi, f"{quoi} {st} : {str((err or {}).get('detail', ''))[:300]}",
                                 str((err or {}).get("type", "")))
            if time.monotonic() > fin:
                raise ErreurAcme("acme.delai", f"{quoi} : toujours « {st} » après {self.attente_max:g} s")
            try:
                pause = float(r.headers.get("Retry-After", "2"))
            except ValueError:
                pause = 2.0
            time.sleep(min(max(pause, 0.5), 30.0, max(fin - time.monotonic(), 0.1)))

    def obtenir(self, noms: list[str], cle_cert, defi: str, preparer: Callable[[str, str, str, str], None],
                nettoyer: Callable[[str, str, str, str], None], remplace: str | None = None,
                csr_der: bytes | None = None) -> list[str]:
        """Commande → défis → finalisation → chaîne (liste PEM, feuille d'abord).
        preparer / nettoyer(type, nom, token, key_authorization) : publient puis retirent la réponse au défi.
        csr_der : CSR fourni par l'équipement (BMC qui garde sa clé) ; sinon construit avec cle_cert."""
        if defi not in ("http-01", "dns-01"):
            raise ErreurAcme("acme.defi", f"défi non pris en charge : {defi}")
        if not self.kid:
            raise ErreurAcme("acme.sans_compte", "compte ACME non créé")
        import ipaddress
        ids = []
        for n in noms:
            try:
                ipaddress.ip_address(n)
                ids.append({"type": "ip", "value": n})          # RFC 8738
            except ValueError:
                ids.append({"type": "dns", "value": n})
        demandes = {n.lower() for n in noms}
        charge: dict = {"identifiers": ids}
        if remplace and self.annuaire().get("renewalInfo"):
            charge["replaces"] = remplace
        r, brut = self.post(self.annuaire()["newOrder"], charge)
        ordre_url = r.headers.get("Location", "")
        ordre = self._json(brut)
        if not ordre_url.startswith("https://"):
            raise ErreurAcme("acme.reponse_invalide", "commande sans URL")
        self.journal(f"commande créée ({len(ids)} nom(s))")
        publies = []
        try:
            for az_url in ordre.get("authorizations", [])[:100]:
                _, b = self.post(az_url)
                az = self._json(b)
                if az.get("status") == "valid":
                    continue
                ident_ = az.get("identifier") if isinstance(az.get("identifier"), dict) else {}
                nom = str(ident_.get("value", "")).lower()
                # seuls les noms demandés : un serveur hostile ne fait pas publier un défi pour un autre nom de la
                # zone (revue 0.0.1 A-09)
                if nom not in demandes and not (az.get("wildcard") is True and f"*.{nom}" in demandes):
                    raise ErreurAcme("acme.reponse_invalide", f"autorisation pour un nom non demandé : {nom[:80]}")
                ch = next((c for c in az.get("challenges", []) if c.get("type") == defi), None)
                if ch is None:
                    raise ErreurAcme("acme.defi_absent", f"le serveur ne propose pas {defi} pour {nom}")
                token = str(ch.get("token", ""))
                if not JETON_RE.match(token):
                    raise ErreurAcme("acme.reponse_invalide", "jeton de défi invalide")
                ka = autorisation_cle(token, self.cle)
                preparer(defi, nom, token, ka)
                publies.append((defi, nom, token, ka))
                self.post(ch["url"], {})
                self.journal(f"défi {defi} présenté pour {nom}")
                self._attendre(az_url, {"valid"}, {"invalid", "deactivated", "expired", "revoked"}, "autorisation")
                self.journal(f"autorisation valide pour {nom}")
            ordre = self._attendre(ordre_url, {"ready", "valid"}, {"invalid"}, "commande")
            if ordre.get("status") == "ready":
                self.post(ordre["finalize"], {"csr": b64u(csr_der or csr(noms, cle_cert))})
                ordre = self._attendre(ordre_url, {"valid"}, {"invalid"}, "commande")
            cert_url = ordre.get("certificate")
            if not isinstance(cert_url, str):
                raise ErreurAcme("acme.reponse_invalide", "commande valide sans certificat")
            _, pem = self.post(cert_url, accepter="application/pem-certificate-chain")
        finally:
            for p in publies:
                try:
                    nettoyer(*p)
                except Exception:          # un nettoyage raté ne masque pas le résultat
                    self.journal(f"nettoyage du défi {p[0]} pour {p[1]} en échec")
        blocs = re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
        if not blocs:
            raise ErreurAcme("acme.reponse_invalide", "chaîne de certificats illisible")
        self.journal("certificat reçu")
        return [b.decode() + "\n" for b in blocs]

    # ------------------------------------------------------------------ ARI
    def fenetre_renouvellement(self, cert: x509.Certificate) -> tuple[dt.datetime, dt.datetime] | None:
        """RFC 9773 : fenêtre conseillée par le serveur, ou None s'il ne la propose pas."""
        base = self.annuaire().get("renewalInfo")
        if not isinstance(base, str) or not base.startswith("https://"):
            return None
        try:
            r = self._requete("GET", f"{base.rstrip('/')}/{id_ari(cert)}")
        except httpx.HTTPError:
            return None
        if r.status_code != 200:
            return None
        try:
            w = self._json(self._lire(r))["suggestedWindow"]
            debut = dt.datetime.fromisoformat(w["start"].replace("Z", "+00:00"))
            fin = dt.datetime.fromisoformat(w["end"].replace("Z", "+00:00"))
        except (KeyError, ValueError, TypeError, AttributeError):
            return None
        return (debut, fin) if fin > debut else None
