# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur vCenter contre un faux vCenter local (réponses conformes à la doc vSphere Automation API)."""
import base64

import pytest
from cryptography.hazmat.primitives import serialization

from app.connecteurs import ErreurConnecteur
from app.connecteurs.vcenter import VCenter
from outils import ServeurTLS, autorite, feuille, pem, pem_cle
from outils_connecteurs import cible, cible_autre_empreinte, corps_json

SECRET = {"utilisateur": "administrator@vsphere.local", "mot_de_passe": "Mdp-tres-secret-42"}
JETON = "b00a9f0e2fd1c7a0c1d4e5f6a7b8c9d0"
BASIC = "Basic " + base64.b64encode(f"{SECRET['utilisateur']}:{SECRET['mot_de_passe']}".encode()).decode()
CERT = "/api/vcenter/certificate-management/vcenter"


def faux_vcenter(c_tls, ca, *, tls_corps=None, put_code=204, avec_signature=True):
    sts, _ = feuille("ssoserverSign", emetteur=ca[0], cle_emetteur=ca[1])
    der_ca = base64.b64encode(ca[0].public_bytes(serialization.Encoding.DER)).decode()

    def session(r):
        if r["entetes"].get("Authorization") != BASIC:
            return 401, {"error_type": "UNAUTHENTICATED", "messages": []}
        return 201, JETON

    def authentifie(f):
        def g(r):
            if r["entetes"].get("vmware-api-session-id") != JETON:
                return 401, {"error_type": "UNAUTHENTICATED", "messages": []}
            return f(r)
        return g

    routes = {
        ("POST", "/api/session"): session,
        ("DELETE", "/api/session"): authentifie(lambda r: (204, b"")),
        ("GET", f"{CERT}/tls"): authentifie(lambda r: (200, tls_corps if tls_corps is not None else {
            "cert": pem(c_tls), "subject_dn": "CN=vc", "valid_to": "2030-01-01T00:00:00.000Z", "is_ca": False})),
        ("PUT", f"{CERT}/tls"): authentifie(lambda r: (put_code, b"" if put_code == 204 else {
            "error_type": "ALREADY_EXISTS", "messages": [{"id": "x", "default_message": "Certificat identique"}]})),
        ("GET", f"{CERT}/trusted-root-chains"): authentifie(lambda r: (200, [{"chain": "1ABC23"}, {"chain": "B64"}])),
        ("GET", f"{CERT}/trusted-root-chains/1ABC23"): authentifie(lambda r: (200, {
            "cert_chain": {"cert_chain": [pem(ca[0])]}})),
        ("GET", f"{CERT}/trusted-root-chains/B64"): authentifie(lambda r: (200, {
            "cert_chain": {"cert_chain": [der_ca]}})),
    }
    if avec_signature:
        routes[("GET", f"{CERT}/signing-certificate")] = authentifie(lambda r: (200, {
            "active_cert_chain": {"cert_chain": [pem(sts), pem(ca[0])]},
            "signing_cert_chains": [{"cert_chain": [pem(sts), pem(ca[0])]}]}))
    return routes


@pytest.fixture
def ca():
    return autorite("CA vmca")


def test_inventaire(ca):
    c, k = feuille("vc.exemple.test", emetteur=ca[0], cle_emetteur=ca[1])
    with ServeurTLS([c], k, faux_vcenter(c, ca)) as s:
        t = VCenter(cible(s, c), SECRET).inventaire()
        par = {x.emplacement: x for x in t}
        assert set(par) == {"vcenter:tls", "vcenter:racine:1ABC23", "vcenter:racine:B64", "vcenter:signature"}
        assert par["vcenter:tls"].deployable and par["vcenter:tls"].chaine_pem == [pem(c)]
        assert not par["vcenter:racine:1ABC23"].deployable
        assert par["vcenter:racine:B64"].chaine_pem == [pem(ca[0])]          # base64 DER nu accepté
        assert len(par["vcenter:signature"].chaine_pem) == 2
        assert s.recues[-1]["methode"] == "DELETE" and s.recues[-1]["chemin"] == "/api/session"


def test_signature_absente_ignoree(ca):
    c, k = feuille()
    with ServeurTLS([c], k, faux_vcenter(c, ca, avec_signature=False)) as s:
        assert "vcenter:signature" not in {x.emplacement for x in VCenter(cible(s, c), SECRET).inventaire()}


def test_deploiement_corps_envoye(ca):
    c, k = feuille()
    nouveau, kn = feuille("vc.exemple.test", emetteur=ca[0], cle_emetteur=ca[1])
    with ServeurTLS([c], k, faux_vcenter(c, ca)) as s:
        msg = VCenter(cible(s, c), SECRET).deployer("vcenter:tls", pem(nouveau), pem_cle(kn), [pem(ca[0])])
        assert "remplacé" in msg
        put = [r for r in s.recues if r["methode"] == "PUT"]
        assert len(put) == 1
        assert corps_json(put[0]) == {"cert": pem(nouveau), "key": pem_cle(kn), "root_cert": pem(ca[0])}
        assert s.recues[-1]["methode"] == "DELETE"


def test_deploiement_refuse_message_lisible(ca):
    c, k = feuille()
    nouveau, kn = feuille()
    with ServeurTLS([c], k, faux_vcenter(c, ca, put_code=400)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            VCenter(cible(s, c), SECRET).deployer("vcenter:tls", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.vcenter.deploiement_refuse"
        assert "Certificat identique" in e.value.detail
        assert "PRIVATE KEY" not in e.value.detail


def test_emplacement_inconnu_ou_non_deployable(ca):
    c, k = feuille()
    nouveau, kn = feuille()
    with ServeurTLS([c], k, faux_vcenter(c, ca)) as s:
        v = VCenter(cible(s, c), SECRET)
        with pytest.raises(ErreurConnecteur) as e:
            v.deployer("vcenter:esxi", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.vcenter.emplacement_inconnu"
        with pytest.raises(ErreurConnecteur) as e:
            v.deployer("vcenter:racine:1ABC23", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.vcenter.emplacement_non_deployable"
        assert not [r for r in s.recues if r["methode"] == "PUT"]


def test_cle_qui_ne_correspond_pas_refusee_sans_connexion(ca):
    c, k = feuille()
    nouveau, _ = feuille()
    _, autre_cle = feuille()
    with ServeurTLS([c], k, faux_vcenter(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            VCenter(cible(s, c), SECRET).deployer("vcenter:tls", pem(nouveau), pem_cle(autre_cle), [])
        assert e.value.cle == "connecteur.vcenter.cle_invalide"
        assert s.recues == []


def test_auth_refusee(ca):
    c, k = feuille()
    with ServeurTLS([c], k, faux_vcenter(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            VCenter(cible(s, c), {"utilisateur": "x", "mot_de_passe": "mauvais-mdp"}).inventaire()
        assert e.value.cle == "connecteur.vcenter.auth_refusee"
        assert "mauvais-mdp" not in e.value.detail


@pytest.mark.parametrize("corps", [{"cert": "pas un certificat"}, {"cert": 42}, ["liste"], {}])
def test_reponse_malformee(ca, corps):
    c, k = feuille()
    with ServeurTLS([c], k, faux_vcenter(c, ca, tls_corps=corps)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            VCenter(cible(s, c), SECRET).inventaire()
        assert e.value.cle == "connecteur.vcenter.reponse_invalide"


def test_reponse_trop_volumineuse(ca):
    c, k = feuille()
    routes = faux_vcenter(c, ca)
    routes[("GET", f"{CERT}/tls")] = lambda r: (200, b"x" * (4 * 1024 * 1024 + 10))
    with ServeurTLS([c], k, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            VCenter(cible(s, c), SECRET).inventaire()
        assert e.value.cle == "connecteur.vcenter.reponse_invalide" and "volumineuse" in e.value.detail


def test_empreinte_non_approuvee_aucune_requete(ca):
    c, k = feuille()
    with ServeurTLS([c], k, faux_vcenter(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            VCenter(cible_autre_empreinte(s), SECRET).inventaire()
        assert e.value.cle == "connecteur.vcenter.empreinte_differente"
        assert s.recues == []


def test_redirection_refusee(ca):
    c, k = feuille()
    routes = {("POST", "/api/session"): lambda r: (302, b"", {"Location": "https://ailleurs.exemple/api/session"})}
    with ServeurTLS([c], k, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            VCenter(cible(s, c), SECRET).inventaire()
        assert e.value.cle == "connecteur.vcenter.reponse_invalide"
        assert len(s.recues) == 1


def test_injoignable():
    c, _ = feuille()
    from outils import empreinte
    with pytest.raises(ErreurConnecteur) as e:
        VCenter({"hote": "127.0.0.1", "port": 1, "empreinte": empreinte(c)}, SECRET).inventaire()
    assert e.value.cle == "connecteur.vcenter.injoignable"
