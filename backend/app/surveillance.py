# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réglages de kertivo (section `settings` du fichier de configuration) et problèmes remontés à la page Alertes du
socle (e-mail à chaque nouveau problème, rapport du jour).

Les problèmes sont groupés (un par palier d'échéance, un pour les expirés, un pour les cibles en erreur…) : cent
certificats qui arrivent à échéance le même mois font une alerte, pas cent e-mails."""
from __future__ import annotations

import datetime as dt

from . import adresses, certs
from .db import Base, dj

REGLAGES_DEFAUT = {
    "seuils_jours": [30, 14, 7],         # paliers d'alerte ; le plus petit est « danger »
    "intervalle_collecte_h": 24,         # collecte automatique de chaque cible active
    "delai_sonde_s": 10,
    "renouvellement_auto": True,         # exécuter les règles échues sans intervention
    "alerte_nom": True,                  # nom présenté ≠ certificat
    "alerte_auto_signe": False,          # certificat auto-signé
    "adresses_admises": [],              # exceptions aux adresses refusées (adresses.py)
}

SCHEMA_REGLAGES = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "seuils_jours": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 365},
                         "minItems": 1, "maxItems": 6},
        "intervalle_collecte_h": {"type": "integer", "minimum": 1, "maximum": 168},
        "delai_sonde_s": {"type": "integer", "minimum": 2, "maximum": 60},
        "renouvellement_auto": {"type": "boolean"},
        "alerte_nom": {"type": "boolean"},
        "alerte_auto_signe": {"type": "boolean"},
        "adresses_admises": {"type": "array", "items": {"type": "string", "maxLength": 50},
                             "maxItems": adresses.MAX_EXCEPTIONS},
    },
}

TITRES = {
    "expire": ("{n} certificat(s) expiré(s) : {liste}", "{n} expired certificate(s): {liste}"),
    "echeance": ("{n} certificat(s) expirent dans {jours} jours ou moins : {liste}",
                 "{n} certificate(s) expire within {jours} days: {liste}"),
    "faible": ("{n} certificat(s) à clé ou signature faible : {liste}",
               "{n} certificate(s) with a weak key or signature: {liste}"),
    "nom": ("{n} certificat(s) ne portent pas le nom du service : {liste}",
            "{n} certificate(s) do not match the service name: {liste}"),
    "auto_signe": ("{n} certificat(s) auto-signé(s) : {liste}", "{n} self-signed certificate(s): {liste}"),
    "cibles_erreur": ("{n} cible(s) non relevée(s) : {liste}", "{n} target(s) could not be read: {liste}"),
    "empreinte": ("{n} cible(s) présentent un certificat non approuvé (connexion d'API refusée) : {liste}",
                  "{n} target(s) present an unapproved certificate (API connection refused): {liste}"),
    "renouvellement": ("{n} renouvellement(s) en échec : {liste}", "{n} failed renewal(s): {liste}"),
}


def valider_reglages(d: dict) -> dict:
    """Contrôle côté serveur (types et bornes du schéma) ; ValueError avec un message lisible."""
    if not isinstance(d, dict):
        raise ValueError("réglages : objet attendu")
    r = dict(REGLAGES_DEFAUT)
    for k, v in d.items():
        if k not in REGLAGES_DEFAUT:
            raise ValueError(f"réglage inconnu : {k}")
        p = SCHEMA_REGLAGES["properties"][k]
        if p["type"] == "boolean":
            if not isinstance(v, bool):
                raise ValueError(f"{k} : vrai ou faux")
        elif p["type"] == "integer":
            if not isinstance(v, int) or isinstance(v, bool) or not p["minimum"] <= v <= p["maximum"]:
                raise ValueError(f"{k} : entier de {p['minimum']} à {p['maximum']}")
        elif k == "adresses_admises":
            v = adresses.lire_exceptions(v)
        else:
            if (not isinstance(v, list) or not 1 <= len(v) <= 6
                    or any(not isinstance(x, int) or isinstance(x, bool) or not 1 <= x <= 365 for x in v)):
                raise ValueError(f"{k} : 1 à 6 entiers de 1 à 365")
            v = sorted(set(v), reverse=True)
        r[k] = v
    return r


def _liste(noms: list[str], n: int = 5) -> str:
    return ", ".join(noms[:n]) + (f" (+{len(noms) - n})" if len(noms) > n else "")


def etat_emplacements(base: Base) -> list[dict]:
    return base.lire(
        "SELECT e.id, e.libelle, e.constats, e.present, c.fin, ci.nom AS cible, ci.id AS cible_id "
        "FROM emplacements e JOIN certificats c ON c.empreinte=e.empreinte JOIN cibles ci ON ci.id=e.cible_id "
        "WHERE e.present=1 AND ci.actif=1 AND e.service NOT IN ('racine')")


def problemes(base: Base, reglages: dict, maintenant: dt.datetime | None = None) -> list[dict]:
    t = maintenant or dt.datetime.now(dt.timezone.utc)
    seuils = sorted(reglages.get("seuils_jours") or REGLAGES_DEFAUT["seuils_jours"])
    expires, paliers = [], {s: [] for s in seuils}
    faibles, noms, auto = [], [], []
    for e in etat_emplacements(base):
        nom = f"{e['cible']} — {e['libelle']}"
        reste = certs.jours_restants(e["fin"], t)
        if reste < 0:
            expires.append(nom)
        else:
            for s in seuils:
                if reste <= s:
                    paliers[s].append(nom)
                    break
        codes = {c["code"] for c in dj(e["constats"], [])}
        if codes & {"cle_faible", "signature_faible", "intermediaire_expire"}:
            faibles.append(nom)
        if "nom_different" in codes:
            noms.append(nom)
        if "auto_signe" in codes:
            auto.append(nom)
    p = []
    if expires:
        p.append({"cle": "expire", "niveau": "danger", "code": "expire",
                  "params": {"n": len(expires), "liste": _liste(expires)}})
    for s in seuils:
        if paliers[s]:
            p.append({"cle": f"echeance_{s}", "niveau": "danger" if s == seuils[0] else "warn", "code": "echeance",
                      "params": {"n": len(paliers[s]), "jours": s, "liste": _liste(paliers[s])}})
    if faibles:
        p.append({"cle": "faible", "niveau": "warn", "code": "faible",
                  "params": {"n": len(faibles), "liste": _liste(faibles)}})
    if noms and reglages.get("alerte_nom", True):
        p.append({"cle": "nom", "niveau": "warn", "code": "nom", "params": {"n": len(noms), "liste": _liste(noms)}})
    if auto and reglages.get("alerte_auto_signe", False):
        p.append({"cle": "auto_signe", "niveau": "warn", "code": "auto_signe",
                  "params": {"n": len(auto), "liste": _liste(auto)}})
    err = base.lire("SELECT nom, erreur_cle FROM cibles WHERE actif=1 AND etat='erreur' ORDER BY nom")
    emp = [c["nom"] for c in err if (c["erreur_cle"] or "").endswith("empreinte")]
    autres = [c["nom"] for c in err if c["nom"] not in emp]
    if emp:
        p.append({"cle": "empreinte", "niveau": "danger", "code": "empreinte",
                  "params": {"n": len(emp), "liste": _liste(emp)}})
    if autres:
        p.append({"cle": "cibles_erreur", "niveau": "warn", "code": "cibles_erreur",
                  "params": {"n": len(autres), "liste": _liste(autres)}})
    echecs = base.lire(
        "SELECT ci.nom || ' — ' || e.libelle AS nom FROM regles g JOIN emplacements e ON e.id=g.emplacement_id "
        "JOIN cibles ci ON ci.id=e.cible_id WHERE g.actif=1 AND (SELECT etat FROM renouvellements r WHERE "
        "r.regle_id=g.id ORDER BY r.id DESC LIMIT 1)='echec'")
    if echecs:
        p.append({"cle": "renouvellement", "niveau": "danger", "code": "renouvellement",
                  "params": {"n": len(echecs), "liste": _liste([x["nom"] for x in echecs])}})
    return p


def rapport(base: Base, reglages: dict, langue: str) -> tuple[str, str]:
    ps = problemes(base, reglages)
    total = base.un("SELECT count(*) AS n FROM emplacements WHERE present=1")["n"]
    if langue == "en":
        titre = f"kertivo — daily report: {total} certificate(s) watched, {len(ps)} problem(s)"
        lignes = [TITRES[p["code"]][1].format(**p["params"]) for p in ps] or ["Nothing to report."]
    else:
        titre = f"kertivo — rapport du jour : {total} certificat(s) suivis, {len(ps)} problème(s)"
        lignes = [TITRES[p["code"]][0].format(**p["params"]) for p in ps] or ["Rien à signaler."]
    return titre, "\n".join(f"- {x}" for x in lignes) + "\n"
