# SPDX-License-Identifier: AGPL-3.0-or-later
"""Renouvellement de bout en bout avec un connecteur de test : installation, relecture, réépinglage de l'empreinte
quand le port d'API présente le certificat installé ; échéance, pause après échec, ACME contre Pebble (http-01)."""
import os
import time

import pytest
from cryptography import x509

from app import certs
from app.autorite import Autorite
from app.coffre import Coffre
from app.connecteurs import TYPES, Connecteur, ErreurConnecteur, Trouve
from app.db import Base, j, maintenant
from app.inventaire import Inventaire
from app.renouvellement import ErreurRenouvellement, Renouvellement
from outils import ServeurTLSBrut, empreinte, feuille, pem

INSTALLES = []


class Essai(Connecteur):
    """Connecteur de test : l'« équipement » est un serveur TLS local dont on remplace le certificat."""
    type = "essai"
    deploiement = True
    serveur = None
    actuel: list = []

    def inventaire(self):
        return [Trouve("essai:tls", "Essai — TLS", [pem(c) for c in Essai.actuel], True, "https")]

    def deployer(self, emplacement, cert_pem, cle_pem, chaine_pem):
        if emplacement != "essai:tls":
            raise ErreurConnecteur("connecteur.essai.emplacement_inconnu", "emplacement inconnu")
        from cryptography.hazmat.primitives import serialization
        c = x509.load_pem_x509_certificate(cert_pem.encode())
        k = serialization.load_pem_private_key(cle_pem.encode(), None)
        from outils import contexte_serveur
        Essai.serveur.ctx = contexte_serveur([c], k)
        Essai.actuel = [c]
        INSTALLES.append(certs.empreinte(c))
        return "installé"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    TYPES["essai"] = Essai
    import app.connecteurs as cmod
    monkeypatch.setattr(cmod, "charger", lambda: TYPES)
    import app.inventaire as inv
    monkeypatch.setattr(inv, "charger", lambda: TYPES)
    base = Base(tmp_path / "k.sqlite")
    coffre = Coffre(os.urandom(32))
    i = Inventaire(base, coffre, 3)
    a = Autorite(base, coffre)
    r = Renouvellement(base, coffre, i, a, None, attente_api=10)
    yield base, i, a, r
    TYPES.pop("essai", None)


def _cible(base, port, fp, type_="essai"):
    t = maintenant()
    return base.ecrire("INSERT INTO cibles (nom, type, plateforme, hote, port, verification, empreinte, cree, modifie)"
                       " VALUES (?,?,?,?,?,?,?,?,?)", ("eq", type_, "autre", "127.0.0.1", port, "epingle", fp, t, t))


def test_installation_et_reepinglage(env):
    base, inv, ca, ren = env
    f, k = feuille("eq.exemple.org", ("eq.exemple.org",), fin_jours=4)
    with ServeurTLSBrut([f], k) as s:
        Essai.serveur, Essai.actuel = s, [f]
        cid = _cible(base, s.port, empreinte(f))
        assert inv.collecter(cid)["etat"] == "ok"
        eid = base.un("SELECT id FROM emplacements")["id"]
        aid = ca.creer("Interne", "AC")
        v = ren.valider_regle({"methode": "autorite", "autorite_id": aid, "noms": ["eq.exemple.org"],
                               "duree_jours": 60, "seuil_jours": 10})
        gid = base.ecrire("INSERT INTO regles (emplacement_id, methode, autorite_id, defi, dns, noms, type_cle, "
                          "duree_jours, seuil_jours, deployer, actif, cree, modifie) VALUES (?,?,?,?,?,?,?,?,?,1,1,?,?)",
                          (eid, v["methode"], aid, v["defi"], j({}), j(v["noms"]), v["type_cle"], 60, 10,
                           maintenant(), maintenant()))
        assert [g["id"] for g in ren.regles_dues()] == [gid]
        r = ren.executer(gid, "manuel", "essai")
        assert r["etat"] == "ok" and r["installe"], r
        assert INSTALLES[-1] == r["nouvelle"]
        assert base.un("SELECT empreinte FROM cibles WHERE id=?", (cid,))["empreinte"] == r["nouvelle"]
        e = base.un("SELECT empreinte, change_le FROM emplacements WHERE id=?", (eid,))
        assert e["empreinte"] == r["nouvelle"] and e["change_le"]
        assert base.un("SELECT 1 FROM cles WHERE empreinte=?", (r["nouvelle"],))
        assert [x["cle"] for x in r["etapes"]][:3] == ["cle", "emission", "installation"]
        assert "epinglage" in [x["cle"] for x in r["etapes"]]
        assert ren.regles_dues() == []                       # 60 jours restants > seuil 10


def test_echec_lisible_et_pause(env):
    base, inv, ca, ren = env
    f, k = feuille(fin_jours=2)
    with ServeurTLSBrut([f], k) as s:
        Essai.serveur, Essai.actuel = s, [f]
        cid = _cible(base, s.port, empreinte(f))
        inv.collecter(cid)
    eid = base.un("SELECT id FROM emplacements")["id"]
    aid = ca.creer("Interne", "AC")
    gid = base.ecrire("INSERT INTO regles (emplacement_id, methode, autorite_id, defi, dns, noms, type_cle, "
                      "duree_jours, seuil_jours, deployer, actif, cree, modifie) VALUES (?,?,?,?,?,?,?,?,?,1,1,?,?)",
                      (eid, "autorite", aid, "http-01", "{}", j(["eq.exemple.org"]), "ec256", 60, 10, 0, 0))
    base.ecrire("UPDATE autorites SET active=0")
    r = ren.executer(gid)
    assert r["etat"] == "echec" and r["cle"] == "autorite.inactive"
    assert ren.regles_dues() == []                           # pause de 6 h après un échec
    ok, raison = ren.a_renouveler(base.un("SELECT * FROM regles"))
    assert not ok and raison == "pause après échec"


def test_validation_regle(env):
    base, inv, ca, ren = env
    with pytest.raises(ErreurRenouvellement):
        ren.valider_regle({"methode": "autre"})
    aid = ca.creer("Interne", "AC")
    with pytest.raises(ErreurRenouvellement):
        ren.valider_regle({"methode": "autorite", "autorite_id": aid, "noms": ["a b"]})
    with pytest.raises(ErreurRenouvellement):
        ren.valider_regle({"methode": "autorite", "autorite_id": aid, "noms": ["a.org"], "duree_jours": 30,
                           "seuil_jours": 30})
    with pytest.raises(ErreurRenouvellement):
        ren.valider_regle({"methode": "acme", "compte_acme_id": 1, "noms": ["a.org"]})


PEBBLE = os.environ.get("KERTIVO_PEBBLE", "")


@pytest.mark.skipif(not PEBBLE, reason="Pebble absent (KERTIVO_PEBBLE)")
def test_acme_http01_par_regle(env, tmp_path):
    """Règle ACME exécutée par le moteur de renouvellement contre Pebble (répondeur http-01 de kertivo)."""
    import test_acme
    from app import acme
    from app.defis import RepondeurHttp
    gen = test_acme.pebble.__wrapped__() if hasattr(test_acme.pebble, "__wrapped__") else None
    if gen is None:
        pytest.skip("fixture Pebble non réutilisable ici")
    p = next(gen)
    try:
        base, inv, ca, ren = env
        ren.repondeur = RepondeurHttp("127.0.0.1", p["port_http"])
        f, k = feuille("web.exemple.org", ("web.exemple.org",), fin_jours=3)
        with ServeurTLSBrut([f], k) as s:
            t = maintenant()
            cid = base.ecrire("INSERT INTO cibles (nom, type, plateforme, hote, port, cree, modifie) VALUES "
                              "(?,?,?,?,?,?,?)", ("web", "sonde", "appli", "127.0.0.1", s.port, t, t))
            inv.collecter(cid)
        eid = base.un("SELECT id FROM emplacements")["id"]
        cle = acme.nouvelle_cle_compte()
        from cryptography.hazmat.primitives import serialization
        pem_ = cle.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()
        compte = base.ecrire("INSERT INTO comptes_acme (nom, annuaire, cle, autorites_pem, cree) VALUES "
                             "(?,?,?,?,?)", ("pebble", p["url"], b"", p["ca"], t))
        base.ecrire("UPDATE comptes_acme SET cle=? WHERE id=?",
                    (ren.coffre.chiffrer(pem_, f"comptes_acme:cle:{compte}"), compte))
        gid = base.ecrire("INSERT INTO regles (emplacement_id, methode, compte_acme_id, defi, dns, noms, type_cle, "
                          "duree_jours, seuil_jours, deployer, actif, cree, modifie) VALUES (?,?,?,?,?,?,?,?,?,1,1,?,?)",
                          (eid, "acme", compte, "http-01", "{}", j(["web.exemple.org"]), "ec256", 90, 30, t, t))
        r = ren.executer(gid)
        assert r["etat"] == "ok", r
        assert base.un("SELECT kid FROM comptes_acme")["kid"].startswith("https://")
        assert base.un("SELECT 1 FROM certificats WHERE empreinte=?", (r["nouvelle"],))
        assert not r["installe"]
    finally:
        ren.repondeur.arreter()
        try:
            next(gen)
        except StopIteration:
            pass


class FauxBmc:
    """generer_csr asynchrone (iLO) : deux « en cours » puis le CSR."""
    def __init__(self, csr):
        self.csr, self.n, self.sujet = csr, 0, None

    def generer_csr(self, emplacement, cn, sans, **sujet):
        self.sujet = sujet
        raise ErreurConnecteur("connecteur.redfish.csr_en_cours", "en cours")

    def lire_csr(self, emplacement):
        self.n += 1
        if self.n < 3:
            raise ErreurConnecteur("connecteur.redfish.csr_en_cours", "en cours")
        return self.csr


def test_csr_bmc_asynchrone(env):
    base, inv, ca, ren = env
    ren.pause_csr = 0.01
    b = FauxBmc("CSR")
    assert ren._csr_bmc(b, "redfish:/x", ["bmc.exemple.org"], {"pays": "FR"}, lambda *a, **k: None) == "CSR"
    assert b.n == 3 and b.sujet == {"pays": "FR"}
    ren.attente_csr = 0.0
    b2 = FauxBmc("CSR")
    b2.lire_csr = lambda e: (_ for _ in ()).throw(ErreurConnecteur("connecteur.redfish.csr_en_cours", "x"))
    with pytest.raises(ErreurConnecteur):
        ren._csr_bmc(b2, "redfish:/x", ["bmc.exemple.org"], {}, lambda *a, **k: None)
    aid = ca.creer("Interne", "AC")
    with pytest.raises(ErreurRenouvellement):
        ren.valider_regle({"methode": "autorite", "autorite_id": aid, "noms": ["a.org"], "sujet": {"pays": "France"}})
    assert ren.valider_regle({"methode": "autorite", "autorite_id": aid, "noms": ["a.org"],
                              "sujet": {"pays": "FR", "ville": "Paris"}})["sujet"]["pays"] == "FR"


def test_a15_certificat_obtenu_controle(env):
    """Serveur ACME hostile simulé : certificat d'une autre clé, d'autres noms, ou déjà connu → refusé, aucune clé
    écrasée (revue 0.0.1 A-15)."""
    from app.autorite import generer_cle
    from app.renouvellement import _controler_obtenu
    k = generer_cle("ec256")
    bon, _ = feuille("a.exemple.org", ("a.exemple.org",), cle_=k)
    _controler_obtenu(bon, [], ["a.exemple.org"], k, None)
    autre, _ = feuille("a.exemple.org", ("a.exemple.org",))
    with pytest.raises(ErreurRenouvellement) as e:
        _controler_obtenu(autre, [], ["a.exemple.org"], k, None)
    assert e.value.cle == "renouvellement.cle_differente"
    noms_, _ = feuille("a.exemple.org", ("a.exemple.org", "b.exemple.org"), cle_=k)
    with pytest.raises(ErreurRenouvellement) as e:
        _controler_obtenu(noms_, [], ["a.exemple.org"], k, None)
    assert e.value.cle == "renouvellement.noms_differents"
    with pytest.raises(ErreurRenouvellement) as e:
        _controler_obtenu(bon, [pem(autre)], ["a.exemple.org"], k, None)
    assert e.value.cle == "renouvellement.chaine"
