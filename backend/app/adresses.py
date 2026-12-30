# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adresses que kertivo refuse de contacter : la machine elle-même, le lien local (dont le service de métadonnées des
clouds, 169.254.169.254), la multidiffusion et les plages réservées. Une cible, un annuaire ACME ou un serveur DNS
qui y mène ferait de kertivo un relais vers des services internes à la machine (SSRF, revue 0.0.1 A-04). Les réseaux
privés restent permis : c'est là que sont les équipements. Exceptions : réglage `adresses_admises`.

Le contrôle porte sur l'adresse réellement jointe, pas sur le nom saisi : avant la connexion (toutes les adresses du
nom), puis sur le socket ouvert, avant le premier octet TLS (un nom peut changer d'adresse entre les deux)."""
from __future__ import annotations

import ipaddress
import socket

REFUSES = tuple(ipaddress.ip_network(x) for x in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fe80::/10", "ff00::/8", "fd00:ec2::/32"))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
MAX_EXCEPTIONS = 32
_admises: tuple = ()


class AdresseRefusee(OSError):
    def __init__(self, adresse: str):
        self.detail = f"adresse {adresse} refusée (machine locale, lien local ou plage réservée) ; exception possible " \
                      "dans les réglages"
        super().__init__(self.detail)


def lire_exceptions(v) -> list[str]:
    """Liste de réseaux ou d'adresses → forme normalisée ; ValueError sinon."""
    if not isinstance(v, list) or len(v) > MAX_EXCEPTIONS or not all(isinstance(x, str) for x in v):
        raise ValueError(f"adresses_admises : {MAX_EXCEPTIONS} réseaux au plus")
    try:
        return sorted({str(ipaddress.ip_network(x.strip(), strict=False)) for x in v if x.strip()})
    except ValueError:
        raise ValueError("adresses_admises : adresse ou réseau (CIDR) invalide") from None


def regler(exceptions: list[str]) -> None:
    global _admises
    _admises = tuple(ipaddress.ip_network(x) for x in exceptions)


def _reelle(texte: str):
    ip = ipaddress.ip_address(texte.split("%", 1)[0])
    if ip.version == 6:
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def verifier(adresse: str) -> None:
    ip = _reelle(adresse)
    if any(ip in r for r in REFUSES) and not any(ip in r for r in _admises):
        raise AdresseRefusee(str(ip))


def resoudre(hote: str, port: int) -> list[tuple]:
    """Adresses du nom, toutes permises ; une seule refusée suffit à refuser le nom."""
    infos = socket.getaddrinfo(hote.strip("[]"), port, type=socket.SOCK_STREAM)
    for i in infos:
        verifier(i[4][0])
    return infos


def verifier_socket(s) -> None:
    """Adresse au bout d'un socket connecté ; fermé avant tout octet si elle est refusée."""
    try:
        pair = s.getpeername()
        if isinstance(pair, tuple):
            verifier(pair[0])
    except AdresseRefusee:
        s.close()
        raise


def avant_requete(requete) -> None:
    """Crochet httpx « request » : chaque requête, y compris vers une URL donnée par un serveur ACME."""
    u = requete.url
    try:
        resoudre(u.host, u.port or (443 if u.scheme == "https" else 80))
    except socket.gaierror:
        pass                                             # httpx rendra lui-même l'erreur de résolution
