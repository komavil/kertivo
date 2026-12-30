# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sondes TLS : relever la chaîne de certificats qu'un service présente, sans identifiant.

Protocoles : TLS direct (HTTPS, LDAPS, WinRM HTTPS 5986, Proxmox 8006, libvirt 16514, Cockpit 9090…), STARTTLS
LDAP (RFC 4511 § 4.14, OID 1.3.6.1.4.1.1466.20037), SMTP (RFC 3207), IMAP (RFC 9051 § 6.2.1), POP3 (RFC 2595
§ 4), FTP (RFC 4217, AUTH TLS), PostgreSQL (SSLRequest, protocole frontend/backend § 55.2.10), et RDP (MS-RDPBCGR
§ 2.2.1.1 : X.224 Connection Request + RDP_NEG_REQ, puis TLS).

La sonde n'authentifie rien : elle accepte tout certificat pour le LIRE (verify_mode CERT_NONE), ne transmet aucun
secret, et referme la connexion juste après la poignée de main. Elle ne va que vers les cibles déclarées par un
administrateur (aucun balayage de réseau). Lectures bornées (délai, octets) : un service muet ou bavard ne bloque pas
la collecte. La chaîne complète vient de `SSLSocket.get_unverified_chain()` (Python ≥ 3.13) ; avant, la feuille
seule."""
from __future__ import annotations

import socket
import ssl
import threading
import time
from dataclasses import dataclass, field

from . import adresses

DUREE_MAX = 60.0                         # échange complet d'une sonde, secondes au plus
DELAI = 10.0
MAX_LIGNE = 8192
MAX_LIGNES = 64

PROTOCOLES = ("tls", "ldap", "smtp", "imap", "pop3", "ftp", "postgres", "rdp")
PORTS_DEFAUT = {"tls": 443, "ldap": 389, "smtp": 25, "imap": 143, "pop3": 110, "ftp": 21, "postgres": 5432,
                "rdp": 3389}

# LDAPMessage { messageID 1, extendedReq [APPLICATION 23] { requestName [0] "1.3.6.1.4.1.1466.20037" } }
_LDAP_STARTTLS = bytes.fromhex("301d02010177188016") + b"1.3.6.1.4.1.1466.20037"
# TPKT (version 3, longueur 19) + X.224 CR (LI 14, code 0xE0) + RDP_NEG_REQ (type 1, longueur 8,
# requestedProtocols = PROTOCOL_SSL | PROTOCOL_HYBRID)
_RDP_CR = bytes.fromhex("03000013" "0ee000000000" "00" "0100080003000000")
_PG_SSLREQUEST = bytes.fromhex("0000000804d2162f")


class ErreurSonde(Exception):
    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


@dataclass
class Releve:
    hote: str
    port: int
    protocole: str
    chaine_der: list[bytes]
    version_tls: str = ""
    suite: str = ""
    duree_ms: int = 0
    nom_sni: str = ""
    infos: dict = field(default_factory=dict)


def _lignes(s: socket.socket, fin) -> list[str]:
    """Lit des lignes CRLF jusqu'à ce que fin(ligne) soit vrai ; bornée."""
    tampon, lignes = b"", []
    while len(lignes) < MAX_LIGNES:
        while b"\n" not in tampon:
            d = s.recv(1024)
            if not d:
                raise ErreurSonde("sonde.fermee", "connexion fermée par le service avant STARTTLS")
            tampon += d
            if len(tampon) > MAX_LIGNE:
                raise ErreurSonde("sonde.reponse_longue", "réponse en clair trop longue")
        ligne, tampon = tampon.split(b"\n", 1)
        t = ligne.decode("utf-8", "replace").rstrip("\r")
        lignes.append(t)
        if fin(t):
            return lignes
    raise ErreurSonde("sonde.reponse_longue", "trop de lignes avant STARTTLS")


def _code(lignes: list[str], attendu: str, quoi: str) -> None:
    if not lignes or not lignes[-1].startswith(attendu):
        vu = (lignes[-1] if lignes else "")[:80]
        raise ErreurSonde("sonde.starttls_refuse", f"{quoi} : réponse inattendue « {vu} »")


def _smtp_fin(t: str) -> bool:
    return len(t) >= 4 and t[3] == " "


def _avant_tls(s: socket.socket, protocole: str) -> dict:
    infos: dict = {}
    if protocole == "ldap":
        s.sendall(_LDAP_STARTTLS)
        rep = s.recv(4096)
        # ExtendedResponse [APPLICATION 24] = 0x78 ; resultCode ENUMERATED (0x0a 0x01 <code>)
        i = rep.find(b"\x78")
        j = rep.find(b"\x0a\x01", i if i >= 0 else 0)
        if i < 0 or j < 0 or j + 2 >= len(rep):
            raise ErreurSonde("sonde.starttls_refuse", "LDAP : réponse StartTLS illisible")
        if rep[j + 2] != 0:
            raise ErreurSonde("sonde.starttls_refuse", f"LDAP : StartTLS refusé (resultCode {rep[j + 2]})")
    elif protocole == "smtp":
        banniere = _lignes(s, _smtp_fin)
        _code(banniere, "220", "SMTP")
        infos["banniere"] = banniere[0][:120]
        s.sendall(b"EHLO kertivo\r\n")
        ehlo = _lignes(s, _smtp_fin)
        _code(ehlo, "250", "SMTP EHLO")
        if not any(ligne[4:].upper().startswith("STARTTLS") for ligne in ehlo):
            raise ErreurSonde("sonde.starttls_absent", "SMTP : STARTTLS non annoncé")
        s.sendall(b"STARTTLS\r\n")
        _code(_lignes(s, _smtp_fin), "220", "SMTP STARTTLS")
    elif protocole == "imap":
        _code(_lignes(s, lambda t: True), "* OK", "IMAP")
        s.sendall(b"k1 STARTTLS\r\n")
        _code(_lignes(s, lambda t: t.startswith("k1 ")), "k1 OK", "IMAP STARTTLS")
    elif protocole == "pop3":
        _code(_lignes(s, lambda t: True), "+OK", "POP3")
        s.sendall(b"STLS\r\n")
        _code(_lignes(s, lambda t: True), "+OK", "POP3 STLS")
    elif protocole == "ftp":
        _code(_lignes(s, _smtp_fin), "220", "FTP")
        s.sendall(b"AUTH TLS\r\n")
        _code(_lignes(s, _smtp_fin), "234", "FTP AUTH TLS")
    elif protocole == "postgres":
        s.sendall(_PG_SSLREQUEST)
        r = s.recv(1)
        if r != b"S":
            raise ErreurSonde("sonde.starttls_refuse", "PostgreSQL : TLS refusé par le serveur")
    elif protocole == "rdp":
        s.sendall(_RDP_CR)
        r = b""
        while len(r) < 4:
            d = s.recv(4 - len(r))
            if not d:
                raise ErreurSonde("sonde.fermee", "RDP : connexion fermée")
            r += d
        if r[0] != 3:
            raise ErreurSonde("sonde.rdp_illisible", "RDP : réponse TPKT invalide")
        n = int.from_bytes(r[2:4], "big")
        if not 11 <= n <= 512:
            raise ErreurSonde("sonde.rdp_illisible", "RDP : longueur TPKT invalide")
        while len(r) < n:
            d = s.recv(n - len(r))
            if not d:
                raise ErreurSonde("sonde.fermee", "RDP : connexion fermée")
            r += d
        neg = r[11:]
        if len(neg) >= 8 and neg[0] == 0x03:
            raise ErreurSonde("sonde.rdp_refuse",
                              f"RDP : négociation TLS refusée (code {int.from_bytes(neg[4:8], 'little')})")
        if len(neg) >= 8 and neg[0] == 0x02:
            infos["protocole_rdp"] = int.from_bytes(neg[4:8], "little")
            if infos["protocole_rdp"] == 0:
                raise ErreurSonde("sonde.rdp_sans_tls", "RDP : le serveur n'accepte que la sécurité RDP standard")
        else:
            raise ErreurSonde("sonde.rdp_illisible", "RDP : pas de réponse de négociation (serveur ancien)")
    return infos


def contexte_lecture() -> ssl.SSLContext:
    """Contexte qui lit tout certificat (sans le valider) : la validation est faite par kertivo sur la chaîne."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")      # lire aussi les vieux équipements (lecture seule, sans secret)
    except ssl.SSLError:
        pass
    return ctx


def sonder(hote: str, port: int | None = None, protocole: str = "tls", sni: str | None = None,
           delai: float = DELAI) -> Releve:
    if protocole not in PROTOCOLES:
        raise ErreurSonde("sonde.protocole_inconnu", f"protocole inconnu : {protocole}")
    port = int(port or PORTS_DEFAUT[protocole])
    if not 1 <= port <= 65535:
        raise ErreurSonde("sonde.port_invalide", "port hors de 1-65535")
    t0 = time.monotonic()
    try:
        adresses.resoudre(hote, port)
        brut = socket.create_connection((hote, port), timeout=delai)
        adresses.verifier_socket(brut)
    except adresses.AdresseRefusee as e:
        raise ErreurSonde("sonde.adresse_refusee", e.detail) from None
    except socket.gaierror:
        raise ErreurSonde("sonde.nom_inconnu", f"nom d'hôte non résolu : {hote}") from None
    except (TimeoutError, socket.timeout):
        raise ErreurSonde("sonde.delai", f"{hote}:{port} ne répond pas (délai {delai:g} s)") from None
    except ConnectionRefusedError:
        raise ErreurSonde("sonde.refuse", f"{hote}:{port} refuse la connexion") from None
    except OSError as e:
        raise ErreurSonde("sonde.injoignable", f"{hote}:{port} injoignable : {e.strerror or e}") from None
    # échéance de tout l'échange (dialogue en clair + poignée de main) : un service qui envoie un octet de temps en
    # temps ne bloque pas la collecte (le délai ne vaut que par lecture ; revue 0.0.1 R-02)
    coupe = threading.Event()

    def couper():
        coupe.set()
        try:
            brut.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    minuterie = threading.Timer(min(3 * delai, DUREE_MAX), couper)
    minuterie.daemon = True
    minuterie.start()
    try:
        brut.settimeout(delai)
        infos = _avant_tls(brut, protocole)
        nom_sni = sni if sni is not None else _sni(hote)
        try:
            s = contexte_lecture().wrap_socket(brut, server_hostname=nom_sni or None)
        except ssl.SSLError as e:
            raise ErreurSonde("sonde.tls", f"poignée de main TLS échouée : {e.reason or e}") from None
        except (TimeoutError, socket.timeout):
            raise ErreurSonde("sonde.delai", "poignée de main TLS trop longue") from None
        try:
            chaine = _chaine(s)
            if not chaine:
                raise ErreurSonde("sonde.sans_certificat", "le service n'a présenté aucun certificat")
            ci = s.cipher() or ("", "", 0)
            return Releve(hote, port, protocole, chaine, s.version() or "", ci[0] or "",
                          int((time.monotonic() - t0) * 1000), nom_sni or "", infos)
        finally:
            s.close()
    except (TimeoutError, socket.timeout):
        raise ErreurSonde("sonde.delai", f"{hote}:{port} : délai dépassé pendant le dialogue") from None
    except (ConnectionError, ErreurSonde, ssl.SSLError, OSError) as e:
        if coupe.is_set():
            raise ErreurSonde("sonde.delai", f"{hote}:{port} : échange trop long (plus de "
                                             f"{min(3 * delai, DUREE_MAX):g} s)") from None
        if isinstance(e, ErreurSonde):
            raise
        if isinstance(e, ConnectionError):
            raise ErreurSonde("sonde.fermee", f"connexion coupée : {e}") from None
        raise
    finally:
        minuterie.cancel()
        try:
            brut.close()
        except OSError:
            pass


def _sni(hote: str) -> str:
    """Pas de SNI pour une adresse IP (RFC 6066 § 3)."""
    import ipaddress
    try:
        ipaddress.ip_address(hote.strip("[]"))
        return ""
    except ValueError:
        return hote


def _chaine(s: ssl.SSLSocket) -> list[bytes]:
    f = getattr(s, "get_unverified_chain", None)
    if f is not None:
        try:
            c = f()
            if c:
                return [bytes(x) for x in c][:20]
        except (ssl.SSLError, ValueError):
            pass
    der = s.getpeercert(binary_form=True)
    return [der] if der else []
