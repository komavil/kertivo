# SPDX-License-Identifier: AGPL-3.0-or-later
"""Messages d'erreur FR/EN propres à kertivo, ajoutés à la table du socle (ksocle.admin.messages.MESSAGES) : l'API
répond `{"detail": <message dans la langue de la requête>, "key": <clé stable>}`, jamais une trace brute.

Les erreurs des moteurs (sonde, connecteur, ACME, DNS) portent une clé précise (`sonde.delai`,
`connecteur.proxmox.auth_refusee`…) et un détail technique ; la clé est rattachée ici à sa famille, le détail est
ajouté au message."""
from __future__ import annotations

from ksocle.admin.messages import MESSAGES, Refus

from .textes import traduire

PROPRES: dict[str, tuple[str, str]] = {
    "kv.introuvable": ("{quoi} introuvable", "{quoi} not found"),
    "kv.invalide": ("Valeur invalide : {detail}", "Invalid value: {detail}"),
    "kv.existe": ("{quoi} existe déjà", "{quoi} already exists"),
    "kv.trop_gros": ("Contenu trop gros ({max})", "Content too large ({max})"),
    "kv.en_cours": ("Opération déjà en cours : {detail}", "Operation already in progress: {detail}"),
    "kv.cle_absente": ("Clé privée non détenue par kertivo pour ce certificat",
                       "kertivo does not hold the private key of this certificate"),
    "kv.confirmation": ("Confirmation requise : retaper « {attendu} »", "Confirmation required: type “{attendu}”"),
    "kv.empreinte_requise": ("Cible sans certificat approuvé : relever puis approuver le certificat du port d'API",
                             "Target without an approved certificate: read then approve the API port certificate"),
    # familles des moteurs
    "sonde": ("Relevé TLS impossible : {detail}", "TLS read failed: {detail}"),
    "connecteur": ("API de l'équipement : {detail}", "Device API: {detail}"),
    "acme": ("ACME : {detail}", "ACME: {detail}"),
    "defi": ("Défi ACME : {detail}", "ACME challenge: {detail}"),
    "autorite": ("Autorité interne : {detail}", "Internal authority: {detail}"),
    "regle": ("Règle de renouvellement : {detail}", "Renewal rule: {detail}"),
    "renouvellement": ("Renouvellement : {detail}", "Renewal: {detail}"),
    "certificat": ("Certificat illisible : {detail}", "Unreadable certificate: {detail}"),
    "reglages": ("Réglages : {detail}", "Settings: {detail}"),
    "coffre": ("Coffre des secrets : {detail}", "Secret store: {detail}"),
}

QUOI = {
    "cible": ("Cible", "Target"), "certificat": ("Certificat", "Certificate"),
    "emplacement": ("Certificat", "Certificate"), "autorite": ("Autorité", "Authority"),
    "compte": ("Compte ACME", "ACME account"), "regle": ("Règle", "Rule"),
    "renouvellement": ("Renouvellement", "Renewal"),
}


def installer() -> None:
    MESSAGES.update(PROPRES)


# champs des réponses écrits en français par les moteurs, traduits selon la langue de la requête (textes.py)
CHAMPS_MOTEUR = frozenset({"erreur", "detail", "libelle"})


def texte_saisi(d: dict) -> bool:
    """Libellé donné à un certificat importé : jamais traduit."""
    return str(d.get("emplacement") or "").startswith("fichier:")


class RefusMoteur(Refus):
    """Refus dont le détail vient d'un moteur, en français : traduit avec le message (textes.py)."""

    def corps(self, langue: str) -> dict:
        r = Refus(self.code, self.cle, **{k: traduire(v, langue) for k, v in self.params.items()})
        r.extra = self.extra
        return r.corps(langue)


def refus(code: int, cle: str, detail: str = "", **params) -> Refus:
    """Refus lisible : clé exacte si elle a un message, sinon sa famille (préfixe avant le premier point)."""
    famille = cle if cle in MESSAGES else cle.split(".", 1)[0]
    if famille not in MESSAGES:
        famille = "kv.invalide"
    r = RefusMoteur(code, famille, detail=detail, **params)
    r.extra = {"key": cle}
    return r


def introuvable(quoi: str) -> Refus:
    fr, en = QUOI.get(quoi, (quoi, quoi))
    from ksocle.admin.routes import LANGUE
    return Refus(404, "kv.introuvable", quoi=en if LANGUE.get() == "en" else fr)
