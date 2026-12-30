# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteurs d'API : lire les certificats d'un équipement par son API d'administration et, quand l'API le permet,
y installer un certificat renouvelé.

Contrat commun (chaque module de ce paquet fournit une classe dérivée de `Connecteur`, enregistrée dans TYPES) :

    c = TYPES[type](cible, secret)
    c.inventaire() -> list[Trouve]                       # lecture seule
    c.deployer(emplacement, cert_pem, cle_pem, chaine_pem) -> str  # message lisible ; ErreurConnecteur sinon

`cible` : dict de la table des cibles (hote, port, verification, empreinte, autorites_pem, options…) ;
`secret` : dict déchiffré des identifiants (utilisateur, mot_de_passe, jeton…), jamais journalisé.
Toute connexion passe par `transport.client(cible, …)` (empreinte épinglée ou autorité vérifiée)."""
from __future__ import annotations

from dataclasses import dataclass, field


class ErreurConnecteur(Exception):
    """Erreur lisible (affichée telle quelle) : `cle` = identifiant stable pour l'interface (FR/EN)."""

    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


@dataclass
class Trouve:
    """Un certificat lu sur un équipement."""
    emplacement: str                 # identifiant stable sur la cible (ex. "vcenter:tls", "pve:node1:pveproxy")
    libelle: str                     # texte court lisible (ex. « vCenter — certificat TLS de l'interface »)
    chaine_pem: list[str]            # feuille d'abord, puis intermédiaires connus
    deployable: bool = False         # deployer() sait le remplacer
    service: str = ""                # « https », « pveproxy », « bmc »… (classement)
    extra: dict = field(default_factory=dict)


class Connecteur:
    type = ""
    libelle = ""
    port_defaut = 443
    deploiement = False              # le type sait installer un certificat

    def __init__(self, cible: dict, secret: dict | None = None):
        self.cible = cible
        self.secret = secret or {}

    @property
    def base(self) -> str:
        port = int(self.cible.get("port") or self.port_defaut)
        hote = self.cible["hote"]
        if ":" in hote and not hote.startswith("["):
            hote = f"[{hote}]"
        return f"https://{hote}:{port}"

    def inventaire(self) -> list[Trouve]:
        raise NotImplementedError

    def deployer(self, emplacement: str, cert_pem: str, cle_pem: str, chaine_pem: list[str]) -> str:
        raise ErreurConnecteur("connecteur.deploiement_absent",
                               f"le type {self.type} ne sait pas installer de certificat par son API")


TYPES: dict[str, type[Connecteur]] = {}


def enregistrer(cls: type[Connecteur]) -> type[Connecteur]:
    TYPES[cls.type] = cls
    return cls


def charger() -> dict[str, type[Connecteur]]:
    """Importe les modules connus (chacun s'enregistre)."""
    from . import proxmox, redfish, vcenter, xapi  # noqa: F401
    return TYPES
