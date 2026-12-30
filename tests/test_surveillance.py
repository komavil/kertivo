# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alertes groupées (paliers, expirés, faibles, cibles en erreur, empreinte non approuvée) et réglages ; import d'un
fichier PEM ; marque « absent » d'un certificat qui n'est plus présenté."""
import os

import pytest

from app import surveillance
from app.coffre import Coffre
from app.db import Base, maintenant
from app.inventaire import Inventaire
from app.connecteurs import Trouve
from outils import cle, feuille, pem


@pytest.fixture()
def inv(tmp_path):
    base = Base(tmp_path / "k.sqlite")
    i = Inventaire(base, Coffre(os.urandom(32)))
    t = maintenant()
    cid = base.ecrire("INSERT INTO cibles (nom, type, plateforme, hote, cree, modifie) VALUES (?,?,?,?,?,?)",
                      ("srv", "sonde", "appli", "srv.exemple.org", t, t))
    return base, i, base.un("SELECT * FROM cibles WHERE id=?", (cid,))


def _tr(emp, c):
    return Trouve(emp, emp, [pem(c)])


def test_paliers_et_groupes(inv):
    base, i, cible = inv
    trouves = [_tr("a", feuille("srv.exemple.org", ("srv.exemple.org",), debut_jours=-40, fin_jours=-1)[0]),
               _tr("b", feuille("srv.exemple.org", ("srv.exemple.org",), fin_jours=5)[0]),
               _tr("c", feuille("srv.exemple.org", ("srv.exemple.org",), fin_jours=12)[0]),
               _tr("d", feuille("srv.exemple.org", ("srv.exemple.org",), fin_jours=25)[0]),
               _tr("e", feuille("autre.exemple.org", ("autre.exemple.org",), fin_jours=200, cle_=cle("rsa", 1024))[0])]
    i.enregistrer(cible, trouves)
    p = {x["cle"]: x for x in surveillance.problemes(base, surveillance.REGLAGES_DEFAUT)}
    assert p["expire"]["params"]["n"] == 1 and p["expire"]["niveau"] == "danger"
    assert p["echeance_7"]["niveau"] == "danger" and p["echeance_14"]["params"]["n"] == 1
    assert p["echeance_30"]["niveau"] == "warn" and p["faible"]["params"]["n"] == 1 and p["nom"]["params"]["n"] == 1
    base.ecrire("UPDATE cibles SET etat='erreur', erreur_cle='connecteur.proxmox.empreinte'")
    p = {x["cle"]: x for x in surveillance.problemes(base, surveillance.REGLAGES_DEFAUT)}
    assert p["empreinte"]["niveau"] == "danger"
    titre, texte = surveillance.rapport(base, surveillance.REGLAGES_DEFAUT, "en")
    assert "5 certificate(s)" in titre and "expired" in texte
    # le certificat « e » n'est plus présenté : absent, plus d'alerte « faible »
    i.enregistrer(cible, trouves[:4])
    assert base.un("SELECT present FROM emplacements WHERE emplacement='e'")["present"] == 0
    assert "faible" not in {x["cle"] for x in surveillance.problemes(base, surveillance.REGLAGES_DEFAUT)}


def test_import_pem(inv):
    base, i, cible = inv
    c, _ = feuille("srv.exemple.org", ("srv.exemple.org",))
    r = i.importer(cible, pem(c))
    assert r["nouveaux"] == 1
    i.enregistrer(cible, [])                    # une collecte ne marque jamais « absent » un certificat importé
    assert base.un("SELECT present FROM emplacements")["present"] == 1
    assert base.un("SELECT origine FROM historique")["origine"] == "import"


def test_reglages():
    assert surveillance.valider_reglages({})["seuils_jours"] == [30, 14, 7]
    for mauvais in ({"seuils_jours": []}, {"seuils_jours": [0]}, {"intervalle_collecte_h": 0},
                    {"renouvellement_auto": "oui"}, {"x": 1}, {"delai_sonde_s": True}):
        with pytest.raises(ValueError):
            surveillance.valider_reglages(mauvais)
