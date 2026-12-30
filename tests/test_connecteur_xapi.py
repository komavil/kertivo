# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur XenAPI contre un faux pool XCP-ng local (JSON-RPC 2.0 du protocole XenAPI)."""
import json

import pytest

from app.connecteurs import ErreurConnecteur
from app.connecteurs.xapi import XenAPI
from outils import ServeurTLS, autorite, feuille, pem, pem_cle
from outils_connecteurs import cible, cible_autre_empreinte

SECRET = {"utilisateur": "root", "mot_de_passe": "Mdp-xcp-secret"}
SESSION = "OpaqueRef:11111111-2222-3333-4444-555555555555"
H1, H2 = "OpaqueRef:aaaaaaaa-0000-0000-0000-000000000001", "OpaqueRef:aaaaaaaa-0000-0000-0000-000000000002"
U1, U2 = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0", "1b1c2d3e-4f50-6172-8394-a5b6c7d8e9f1"
CERT_REF = "OpaqueRef:cccccccc-0000-0000-0000-000000000001"


def faux_pool(c1, c2, *, surcharges=None, version1=False):
    installes = []

    def rpc(r):
        j = json.loads(r["corps"])
        m, p = j["method"], j["params"]

        def ok(v):
            return 200, ({"result": v, "error": None, "id": j["id"]} if version1 else
                         {"jsonrpc": "2.0", "result": v, "id": j["id"]})

        def ko(code, *data):
            return 200, ({"result": None, "error": [code, *data], "id": j["id"]} if version1 else
                         {"jsonrpc": "2.0", "error": {"code": 1, "message": code, "data": list(data)}, "id": j["id"]})

        if surcharges and m in surcharges:
            return surcharges[m](j, ok, ko)
        if m == "session.login_with_password":
            return ok(SESSION) if p[:2] == [SECRET["utilisateur"], SECRET["mot_de_passe"]] else \
                ko("SESSION_AUTHENTICATION_FAILED", p[0], "Authentication failure")
        if p[:1] != [SESSION]:
            return ko("SESSION_INVALID", p[0] if p else "")
        if m == "session.logout":
            return ok(None)
        if m == "host.get_all":
            return ok([H1, H2])
        if m == "host.get_record":
            return ok({H1: {"uuid": U1, "name_label": "xcp-a", "certificates": [CERT_REF]},
                       H2: {"uuid": U2, "name_label": "xcp-b", "certificates": []}}[p[1]])
        if m == "host.get_server_certificate":
            return ok(pem({H1: c1, H2: c2}[p[1]]))
        if m == "Certificate.get_record":
            return ok({"uuid": "x", "type": "host", "not_after": "20300101T00:00:00Z", "fingerprint_sha256": "AB:CD"})
        if m == "host.install_server_certificate":
            installes.append(p)
            return ok(None)
        return ko("MESSAGE_METHOD_UNKNOWN", m)

    return {("POST", "/jsonrpc"): rpc}, installes


@pytest.mark.parametrize("version1", [False, True])
def test_inventaire(version1):
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    routes, _ = faux_pool(c1, c2, version1=version1)
    with ServeurTLS([c1], k1, routes) as s:
        t = {x.emplacement: x for x in XenAPI(cible(s, c1), SECRET).inventaire()}
        assert set(t) == {f"xapi:{U1}", f"xapi:{U2}"}
        assert t[f"xapi:{U1}"].chaine_pem == [pem(c1)] and t[f"xapi:{U2}"].chaine_pem == [pem(c2)]
        assert t[f"xapi:{U1}"].deployable and t[f"xapi:{U1}"].extra["not_after"].startswith("2030")
        dernier = json.loads(s.recues[-1]["corps"])
        assert dernier["method"] == "session.logout" and dernier["params"] == [SESSION]


def test_deploiement_corps_envoye():
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    ca = autorite("CA")
    nouveau, kn = feuille("xcp-b.exemple.test", emetteur=ca[0], cle_emetteur=ca[1], cle_=None)
    routes, installes = faux_pool(c1, c2)
    with ServeurTLS([c1], k1, routes) as s:
        assert "xcp-b" in XenAPI(cible(s, c1), SECRET).deployer(f"xapi:{U2}", pem(nouveau), pem_cle(kn), [pem(ca[0])])
    assert installes == [[SESSION, H2, pem(nouveau), pem_cle(kn), pem(ca[0])]]


def test_deploiement_exige_la_cle():
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    routes, installes = faux_pool(c1, c2)
    with ServeurTLS([c1], k1, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible(s, c1), SECRET).deployer(f"xapi:{U1}", pem(c1), "", [])
        assert e.value.cle == "connecteur.xapi.cle_invalide" and s.recues == []


def test_emplacement_inconnu():
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    nouveau, kn = feuille()
    routes, installes = faux_pool(c1, c2)
    with ServeurTLS([c1], k1, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible(s, c1), SECRET).deployer("xapi:00000000-0000-0000-0000-000000000000", pem(nouveau),
                                                  pem_cle(kn), [])
        assert e.value.cle == "connecteur.xapi.emplacement_inconnu"
    assert installes == []


def test_deploiement_refuse_sans_cle_dans_le_message():
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    nouveau, kn = feuille()
    routes, _ = faux_pool(c1, c2, surcharges={"host.install_server_certificate": lambda j, ok, ko: ko(
        "SERVER_CERTIFICATE_KEY_INVALID", j["params"][3])})
    with ServeurTLS([c1], k1, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible(s, c1), SECRET).deployer(f"xapi:{U1}", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.xapi.deploiement_refuse"
        assert "SERVER_CERTIFICATE_KEY_INVALID" in e.value.detail and "PRIVATE" not in e.value.detail


def test_auth_refusee_et_esclave():
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    routes, _ = faux_pool(c1, c2)
    with ServeurTLS([c1], k1, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible(s, c1), {"utilisateur": "root", "mot_de_passe": "faux-mdp"}).inventaire()
        assert e.value.cle == "connecteur.xapi.auth_refusee" and "faux-mdp" not in e.value.detail
    routes, _ = faux_pool(c1, c2, surcharges={"session.login_with_password": lambda j, ok, ko: ko(
        "HOST_IS_SLAVE", "maitre.exemple.test")})
    with ServeurTLS([c1], k1, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible(s, c1), SECRET).inventaire()
        assert e.value.cle == "connecteur.xapi.hote_esclave" and "maitre.exemple.test" in e.value.detail


@pytest.mark.parametrize("methode,valeur", [
    ("host.get_all", "pas une liste"),
    ("host.get_all", ["pas-une-ref"]),
    ("host.get_all", [H1] * 1001),
    ("host.get_record", {"uuid": "../../x"}),
    ("host.get_server_certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"),
    ("session.login_with_password", 42),
])
def test_reponses_malformees(methode, valeur):
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    routes, _ = faux_pool(c1, c2, surcharges={methode: lambda j, ok, ko: ok(valeur)})
    with ServeurTLS([c1], k1, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible(s, c1), SECRET).inventaire()
        assert e.value.cle == "connecteur.xapi.reponse_invalide"


def test_enveloppe_illisible():
    c1, k1 = feuille("xcp-a")
    with ServeurTLS([c1], k1, {("POST", "/jsonrpc"): lambda r: (200, b"<html>")}) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible(s, c1), SECRET).inventaire()
        assert e.value.cle == "connecteur.xapi.reponse_invalide"


def test_empreinte_non_approuvee_aucune_requete():
    c1, k1 = feuille("xcp-a")
    c2, _ = feuille("xcp-b")
    routes, _ = faux_pool(c1, c2)
    with ServeurTLS([c1], k1, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            XenAPI(cible_autre_empreinte(s), SECRET).inventaire()
        assert e.value.cle == "connecteur.xapi.empreinte_differente"
        assert s.recues == []
