# SPDX-License-Identifier: AGPL-3.0-or-later
"""Non-régression des corrections de la revue de sécurité 0.0.1 (docs/securite/0.0.1.md)."""
import os

import pytest
from fastapi.testclient import TestClient

from test_api import H, client  # noqa: F401  (fixture)


def _cible_api(client, **k):  # noqa: F811
    d = {"nom": "pve", "type": "proxmox", "plateforme": "proxmox", "hote": "pve.exemple.org", "empreinte": "ab" * 32,
         "identifiants": {"jeton_id": "a@pve!k", "jeton": "s3cret"}}
    d.update(k)
    r = client.post("/api/v1/targets", json=d)
    assert r.status_code == 200, r.text
    return r.json()


def test_a01_cible_redirigee_perd_ses_identifiants(client):  # noqa: F811
    c = _cible_api(client)
    r = client.put(f"/api/v1/targets/{c['id']}", json={"hote": "autre.exemple.org", "empreinte": "cd" * 32}).json()
    assert r["identifiants"] is False
    c2 = _cible_api(client, nom="pve2")
    r = client.put(f"/api/v1/targets/{c2['id']}", json={"nom": "pve2-renomme"}).json()
    assert r["identifiants"] is True                           # simple renommage : identifiants gardés
    r = client.put(f"/api/v1/targets/{c2['id']}", json={"hote": "x.exemple.org", "empreinte": "ef" * 32,
                                                        "identifiants": {"jeton_id": "b@pve!k", "jeton": "t"}}).json()
    assert r["identifiants"] is True                           # redonnés dans la même requête


def test_a16_identifiants_refuses_rien_ecrit(client):  # noqa: F811
    c = _cible_api(client)
    # modification : nouvel hôte approuvé mais identifiants refusés → cible inchangée (hôte, empreinte, secret)
    for mauvais in ("pas-un-objet", {"jeton_id": "a@pve!k", "jeton": "x" * 2000}):
        r = client.put(f"/api/v1/targets/{c['id']}", json={"hote": "autre.exemple.org", "empreinte": "cd" * 32,
                                                           "identifiants": mauvais})
        assert r.status_code == 400 and r.json()["key"] == "kv.invalide", r.text
        apres = client.get(f"/api/v1/targets/{c['id']}").json()
        assert apres["hote"] == "pve.exemple.org" and apres["empreinte"] == "ab" * 32, apres
        assert apres["identifiants"] is True
    # création : identifiants refusés → aucune cible créée
    r = client.post("/api/v1/targets", json={"nom": "pve-b", "type": "proxmox", "plateforme": "proxmox",
                                             "hote": "b.exemple.org", "empreinte": "ab" * 32,
                                             "identifiants": "pas-un-objet"})
    assert r.status_code == 400 and r.json()["key"] == "kv.invalide"
    assert [x["nom"] for x in client.get("/api/v1/targets").json()] == ["pve"]


def test_a02_cle_privee_exige_la_reauthentification(client, monkeypatch):  # noqa: F811
    a = client.post("/api/v1/authorities", json={"nom": "I", "cn": "AC"}).json()
    e = client.post(f"/api/v1/authorities/{a['id']}/issue", json={"noms": "app.exemple.org"}).json()["empreinte"]
    from app import main
    from ksocle.admin.acces import Identite

    class Faux:
        utilisateur, methode, role = "adm", "local", "admin"
    monkeypatch.setattr(main, "ident", lambda request: Faux())
    vrai = main.socle.stock.lire
    monkeypatch.setattr(main.socle.stock, "lire", lambda sql, *a, **k: [{"hash": "x", "totp_secret": None,
                                                                          "totp_etat": "off"}]
                        if sql.startswith("SELECT hash") else vrai(sql, *a, **k))
    monkeypatch.setattr(main, "verifier_mdp", lambda v, h: v == "bon-mot-de-passe")
    r = client.post(f"/api/v1/download/{e}", json={"format": "pem_cle", "confirmation": "app.exemple.org"})
    assert r.status_code == 401 and r.json()["key"] == "auth.reauth"
    r = client.post(f"/api/v1/download/{e}", json={"format": "pem_cle", "confirmation": "app.exemple.org",
                                                   "reauth": "bon-mot-de-passe"})
    assert r.status_code == 200
    assert Identite                                            # importée : le socle l'expose bien


def test_a03_crl_publique_en_cache(client):  # noqa: F811
    a = client.post("/api/v1/authorities", json={"nom": "I", "cn": "AC"}).json()
    nu = TestClient(client.main.app)
    for _ in range(5):
        r = nu.get(f"/pki/{a['id']}/crl")
        assert r.status_code == 200 and "max-age" in r.headers["cache-control"]
    assert client.main.base.un("SELECT crl_numero FROM autorites")["crl_numero"] == 1
    client.post(f"/api/v1/authorities/{a['id']}/issue", json={"noms": "x.exemple.org"})
    serie = client.get(f"/api/v1/authorities/{a['id']}/issued").json()[0]["serie"]
    client.post(f"/api/v1/authorities/{a['id']}/revoke", json={"serie": serie})
    nu.get(f"/pki/{a['id']}/crl")
    assert client.main.base.un("SELECT crl_numero FROM autorites")["crl_numero"] == 2   # refaite après révocation


def test_a05_a06_entrees_mal_typees_refusees(client):  # noqa: F811
    a = client.post("/api/v1/authorities", json={"nom": "I", "cn": "AC"}).json()
    for noms in ({"a": 1}, [1], 3):
        r = client.post(f"/api/v1/authorities/{a['id']}/issue", json={"noms": noms})
        assert r.status_code == 400, noms
    assert client.main.base.un("SELECT count(*) AS n FROM emis")["n"] == 0
    r = client.post("/api/v1/targets", json={"nom": "x", "type": "sonde", "hote": "h.exemple.org",
                                             "autorites_pem": ["x"]})
    assert r.status_code == 400
    ren = client.main.renouv
    from app.renouvellement import ErreurRenouvellement
    base = {"methode": "autorite", "autorite_id": a["id"], "noms": ["a.exemple.org"]}
    for mauvais in ({"duree_jours": "x"}, {"seuil_jours": 1.5}, {"noms": "a.org"}, {"dns": ["x"]}):
        with pytest.raises(ErreurRenouvellement):
            ren.valider_regle({**base, **mauvais})
    client.main.base.ecrire("INSERT INTO comptes_acme (nom, annuaire, cle, cree) VALUES ('c','https://a/',x'00',0)")
    acme = {"methode": "acme", "compte_acme_id": 1, "defi": "dns-01", "noms": ["a.exemple.org"]}
    for dns in ({"serveur": ["x"], "zone": "exemple.org", "cle_nom": "k"},
                {"serveur": "ns.exemple.org", "zone": "exemple.org", "cle_nom": "k"},
                {"serveur": "192.0.2.53", "zone": {"a": 1}, "cle_nom": "k"},
                {"serveur": "192.0.2.53", "zone": "exemple.org", "cle_nom": "k", "port": 70000},
                {"serveur": "192.0.2.53", "zone": "exemple.org", "cle_nom": "k", "algorithme": "hmac-md5"}):
        with pytest.raises(ErreurRenouvellement):
            ren.valider_regle({**acme, "dns": dns})
    ok = ren.valider_regle({**acme, "dns": {"serveur": "192.0.2.53", "zone": "exemple.org", "cle_nom": "kertivo"}})
    assert ok["dns"]["port"] == 53 and ok["dns"]["algorithme"] == "hmac-sha256"


def test_a07_operateur_collecte_une_cible(client):  # noqa: F811
    s = client.main.socle
    assert s.role_requis("POST", "/api/v1/collect/3") == "operator"
    assert s.role_requis("POST", "/api/v1/targets/3/collect") == "admin"
    assert any(getattr(r, "path", "") == "/api/v1/collect/{cid}" for r in client.main.app.routes)


def test_s08_cle_maitresse_differente_refusee(tmp_path, monkeypatch):
    from app.coffre import Coffre, ErreurCoffre, verifier_temoin
    from app.db import Base
    b = Base(tmp_path / "k.sqlite")
    verifier_temoin(Coffre(b"\x01" * 32), b)
    verifier_temoin(Coffre(b"\x01" * 32), b)                   # même clé : accepté
    with pytest.raises(ErreurCoffre):
        verifier_temoin(Coffre(os.urandom(32)), b)


def test_a10_corps_coupe_pendant_la_reception():
    """Corps en morceaux sans longueur annoncée : la lecture s'arrête à la limite, le reste n'est jamais demandé."""
    import asyncio

    from ksocle.admin.messages import Refus

    from app import main
    lus = []

    class Requete:
        headers: dict = {}

        async def stream(self):
            for _ in range(100):
                lus.append(1)
                yield b" " * (1 << 20)

        async def body(self):
            return b"".join([m async for m in self.stream()])
    with pytest.raises(Refus) as e:
        asyncio.run(main.corps(Requete()))
    assert e.value.code == 413 and len(lus) == 3


def _chaine_racine_inconnue():
    from outils import autorite, feuille
    ca, kca = autorite("Racine du service")
    f, _ = feuille("srv.exemple.org", ("srv.exemple.org",), emetteur=ca, cle_emetteur=kca)
    return ca, f


def _constats(client, cible_id: int, f) -> set:  # noqa: F811
    from app import certs
    from app.connecteurs import Trouve
    inv = client.main.inventaire
    inv.enregistrer(inv.base.un("SELECT * FROM cibles WHERE id=?", (cible_id,)),
                    [Trouve("tls:1", "x", [certs.pem(f)], False, "tls")], origine="essai")
    import json
    return {c["code"] for c in json.loads(inv.base.un("SELECT constats FROM emplacements WHERE cible_id=? AND "
                                                      "emplacement='tls:1'", (cible_id,))["constats"])}


@pytest.mark.parametrize("comment", ["presentee", "importee", "racine_equipement", "racine_sonde", "donnee"])
def test_r07_seules_les_autorites_approuvees_comptent(client, comment):  # noqa: F811
    from app import certs
    from app.connecteurs import Trouve
    ca, f = _chaine_racine_inconnue()
    inv = client.main.inventaire
    s = client.post("/api/v1/targets", json={"nom": "s", "type": "sonde", "plateforme": "appli",
                                             "hote": "srv.exemple.org", "port": 443, "protocole": "tls"}).json()
    ligne = inv.base.un("SELECT * FROM cibles WHERE id=?", (s["id"],))
    if comment == "presentee":                   # un service présente sa propre racine : ne prouve rien
        inv.enregistrer(ligne, [Trouve("tls:2", "x", [certs.pem(f), certs.pem(ca)], False, "tls")])
    elif comment == "racine_sonde":
        inv.enregistrer(ligne, [Trouve("racine:1", "x", [certs.pem(ca)], False, "racine")])
    elif comment == "importee":
        inv.importer(ligne, certs.pem(ca))
    elif comment == "racine_equipement":
        c = _cible_api(client)
        inv.enregistrer(inv.base.un("SELECT * FROM cibles WHERE id=?", (c["id"],)),
                        [Trouve("racine:1", "x", [certs.pem(ca)], False, "racine")])
    else:
        _cible_api(client, verification="autorite", autorites_pem=certs.pem(ca))
    connue = "chaine_incomplete" not in _constats(client, s["id"], f)
    assert connue is (comment in ("importee", "racine_equipement", "donnee"))


def _openssl_accepte(tmp_path, racine: str, cert: str) -> bool:
    import subprocess
    (tmp_path / "ca.pem").write_text(racine)
    (tmp_path / "c.pem").write_text(cert)
    return subprocess.run(["openssl", "verify", "-x509_strict", "-CAfile", str(tmp_path / "ca.pem"),
                           str(tmp_path / "c.pem")], capture_output=True).returncode == 0


def test_r09_racine_limitee_a_des_noms(client, tmp_path, monkeypatch):  # noqa: F811
    from app import autorite as A
    a = client.post("/api/v1/authorities", json={"nom": "L", "cn": "AC limitée",
                                                 "noms_permis": ["exemple.org", "192.0.2.0/24"]}).json()
    assert a["noms_permis"] == ["exemple.org", "192.0.2.0/24"], a
    pem = client.main.base.un("SELECT pem FROM autorites")["pem"]
    moteur = client.main.autorite
    for bon in (["app.exemple.org"], ["exemple.org"], ["*.exemple.org"], ["192.0.2.9"], ["192.0.2.9", "a.exemple.org"]):
        assert _openssl_accepte(tmp_path, pem, moteur.emettre(a["id"], bon)["cert_pem"]), bon
    mauvais = (["app.autre.org"], ["pasexemple.org"], ["198.51.100.1"], ["2001:db8::1"], ["a.exemple.org", "b.autre.org"])
    for m in mauvais:
        r = client.post(f"/api/v1/authorities/{a['id']}/issue", json={"noms": m})
        assert r.status_code == 400 and r.json()["key"] == "autorite.nom_hors_limites", (m, r.text)
    monkeypatch.setattr(A, "_permis", lambda g, limites: True)        # clé de la racine volée : les clients refusent
    for m in mauvais:
        assert not _openssl_accepte(tmp_path, pem, moteur.emettre(a["id"], m)["cert_pem"]), m


@pytest.mark.parametrize("permis, bon, mauvais", [(["192.0.2.0/24"], "192.0.2.1", "a.exemple.org"),
                                                  (["exemple.org"], "a.exemple.org", "192.0.2.1")])
def test_r09_famille_non_citee_exclue(client, tmp_path, monkeypatch, permis, bon, mauvais):  # noqa: F811
    from app import autorite as A
    a = client.post("/api/v1/authorities", json={"nom": "L", "cn": "AC", "noms_permis": permis}).json()
    pem = client.main.base.un("SELECT pem FROM autorites")["pem"]
    monkeypatch.setattr(A, "_permis", lambda g, limites: True)
    assert _openssl_accepte(tmp_path, pem, client.main.autorite.emettre(a["id"], [bon])["cert_pem"])
    assert not _openssl_accepte(tmp_path, pem, client.main.autorite.emettre(a["id"], [mauvais])["cert_pem"])


def test_r09_sans_limite_par_defaut_et_saisies_refusees(client):  # noqa: F811
    assert client.post("/api/v1/authorities", json={"nom": "S", "cn": "AC"}).json()["noms_permis"] is None
    for faux in (["*.exemple.org"], ["10.0.0.1/8"], ["a b"], "exemple.org", [3]):
        r = client.post("/api/v1/authorities", json={"nom": "M", "cn": "AC", "noms_permis": faux})
        assert r.status_code == 400, (faux, r.text)
