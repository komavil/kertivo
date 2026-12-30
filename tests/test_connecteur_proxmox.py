# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteurs Proxmox VE et Proxmox Backup Server contre de faux serveurs locaux (schéma officiel de l'API)."""
from urllib.parse import parse_qs

import pytest

from app.connecteurs import ErreurConnecteur
from app.connecteurs.proxmox import ProxmoxBackup, ProxmoxVE
from outils import ServeurTLS, autorite, empreinte, feuille, pem, pem_cle
from outils_connecteurs import cible, cible_autre_empreinte, toutes_les_entetes

JETON_ID = "kertivo@pve!inventaire"
JETON = "aaaaaaaa-bbbb-cccc-dddd-ef0123456789"
TICKET = "PVE:kertivo@pve:65A0B1C2::signature"
CSRF = "65A0B1C2:csrfjeton"


def fp_deux_points(c) -> str:
    h = empreinte(c).upper()
    return ":".join(h[i:i + 2] for i in range(0, 64, 2))


def info(nom, c):
    return {"filename": nom, "pem": pem(c), "fingerprint": fp_deux_points(c), "subject": "/CN=x",
            "issuer": "/CN=x", "notbefore": 1, "notafter": 2, "san": ["x"], "public-key-type": "ec"}


def faux_pve(c_ui, ca, *, avec_custom=True, nodes=None, info_corps=None, post_code=200, installe=None,
             auth="PVEAPIToken=" + JETON_ID + "=" + JETON):
    pve_ssl, _ = feuille("pve1", emetteur=ca[0], cle_emetteur=ca[1])

    def autorise(f, ecriture=False):
        def g(r):
            e = r["entetes"]
            ok = e.get("Authorization") == auth or (
                e.get("Cookie") == f"PVEAuthCookie={TICKET}" and (not ecriture or e.get("CSRFPreventionToken") == CSRF))
            return f(r) if ok else (401, {"data": None})
        return g

    def infos(r):
        if info_corps is not None:
            return 200, info_corps
        lst = [info("pve-root-ca.pem", ca[0]), info("pve-ssl.pem", pve_ssl)]
        if avec_custom:
            lst.append(info("pveproxy-ssl.pem", c_ui))
        return 200, {"data": lst}

    def ticket(r):
        f = parse_qs(r["corps"].decode())
        if f.get("username") == ["kertivo@pve"] and f.get("password") == ["Mdp-secret-pve"]:
            return 200, {"data": {"ticket": TICKET, "CSRFPreventionToken": CSRF, "username": "kertivo@pve"}}
        return 401, {"data": None}

    def custom(r):
        if post_code != 200:
            return post_code, {"data": None, "errors": {"certificates": "chaîne invalide"}}
        f = parse_qs(r["corps"].decode())
        cert = installe if installe is not None else f["certificates"][0].split("-----END CERTIFICATE-----")[0] + \
            "-----END CERTIFICATE-----\n"
        from cryptography import x509
        c = x509.load_pem_x509_certificate(cert.encode())
        return 200, {"data": info("pveproxy-ssl.pem", c)}

    return {
        ("POST", "/api2/json/access/ticket"): ticket,
        ("GET", "/api2/json/nodes"): autorise(lambda r: (200, {"data": nodes if nodes is not None else [
            {"node": "pve1", "status": "online"}, {"node": "pve2", "status": "offline"}]})),
        ("GET", "/api2/json/nodes/pve1/certificates/info"): autorise(infos),
        ("POST", "/api2/json/nodes/pve1/certificates/custom"): autorise(custom, ecriture=True),
    }


@pytest.fixture
def ca():
    return autorite("Proxmox Virtual Environment")


def test_inventaire_jeton(ca):
    c, k = feuille("pve1")
    with ServeurTLS([c], k, faux_pve(c, ca)) as s:
        t = {x.emplacement: x for x in ProxmoxVE(cible(s, c), {"jeton_id": JETON_ID, "jeton": JETON}).inventaire()}
        assert set(t) == {"pve:pve1:pve-root-ca.pem", "pve:pve1:pve-ssl.pem", "pve:pve1:pveproxy-ssl.pem"}
        assert t["pve:pve1:pveproxy-ssl.pem"].deployable and t["pve:pve1:pveproxy-ssl.pem"].chaine_pem == [pem(c)]
        assert not t["pve:pve1:pve-ssl.pem"].deployable and not t["pve:pve1:pve-root-ca.pem"].deployable
        assert not any("pve2" in r["chemin"] for r in s.recues)          # nœud hors ligne ignoré


def test_sans_certificat_personnalise_pve_ssl_deployable(ca):
    c, k = feuille("pve1")
    with ServeurTLS([c], k, faux_pve(c, ca, avec_custom=False)) as s:
        t = {x.emplacement: x for x in ProxmoxVE(cible(s, c), {"jeton": f"{JETON_ID}={JETON}"}).inventaire()}
        assert t["pve:pve1:pve-ssl.pem"].deployable
        assert "pveproxy-ssl.pem" in t["pve:pve1:pve-ssl.pem"].extra["note"]


def test_deploiement_par_ticket_avec_csrf(ca):
    c, k = feuille("pve1")
    nouveau, kn = feuille("pve1.exemple.test", emetteur=ca[0], cle_emetteur=ca[1])
    with ServeurTLS([c], k, faux_pve(c, ca)) as s:
        msg = ProxmoxVE(cible(s, c), {"utilisateur": "kertivo@pve", "mot_de_passe": "Mdp-secret-pve"}).deployer(
            "pve:pve1:pveproxy-ssl.pem", pem(nouveau), pem_cle(kn), [pem(ca[0])])
        assert "pve1" in msg
        post = [r for r in s.recues if r["chemin"].endswith("/certificates/custom")][0]
        f = parse_qs(post["corps"].decode())
        assert f["certificates"] == [pem(nouveau) + pem(ca[0])]
        assert f["key"] == [pem_cle(kn)] and f["force"] == ["1"] and f["restart"] == ["1"]
        assert post["entetes"]["CSRFPreventionToken"] == CSRF


def test_deploiement_empreinte_annoncee_differente(ca):
    c, k = feuille("pve1")
    nouveau, kn = feuille()
    with ServeurTLS([c], k, faux_pve(c, ca, installe=pem(c))) as s:
        with pytest.raises(ErreurConnecteur) as e:
            ProxmoxVE(cible(s, c), {"jeton_id": JETON_ID, "jeton": JETON}).deployer(
                "pve:pve1:pveproxy-ssl.pem", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.proxmox.reponse_invalide"


def test_deploiement_refuse(ca):
    c, k = feuille("pve1")
    nouveau, kn = feuille()
    with ServeurTLS([c], k, faux_pve(c, ca, post_code=400)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            ProxmoxVE(cible(s, c), {"jeton_id": JETON_ID, "jeton": JETON}).deployer(
                "pve:pve1:pveproxy-ssl.pem", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.proxmox.deploiement_refuse"
        assert "chaîne invalide" in e.value.detail and JETON not in e.value.detail


def test_emplacements_refuses(ca):
    c, k = feuille("pve1")
    nouveau, kn = feuille()
    with ServeurTLS([c], k, faux_pve(c, ca)) as s:
        p = ProxmoxVE(cible(s, c), {"jeton_id": JETON_ID, "jeton": JETON})
        for emp, cle in (("pve:pve9:pveproxy-ssl.pem", "emplacement_inconnu"),
                         ("pve:pve1:pve-root-ca.pem", "emplacement_non_deployable")):
            with pytest.raises(ErreurConnecteur) as e:
                p.deployer(emp, pem(nouveau), pem_cle(kn), [])
            assert e.value.cle == f"connecteur.proxmox.{cle}"
        assert not [r for r in s.recues if r["methode"] == "POST"]


def test_auth_refusee(ca):
    c, k = feuille("pve1")
    with ServeurTLS([c], k, faux_pve(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            ProxmoxVE(cible(s, c), {"utilisateur": "kertivo@pve", "mot_de_passe": "faux-mdp"}).inventaire()
        assert e.value.cle == "connecteur.proxmox.auth_refusee" and "faux-mdp" not in e.value.detail
        with pytest.raises(ErreurConnecteur) as e:
            ProxmoxVE(cible(s, c), {"jeton_id": JETON_ID, "jeton": "bbbbbbbb-0000-0000-0000-000000000000"}).inventaire()
        assert e.value.cle == "connecteur.proxmox.auth_refusee"
    with pytest.raises(ErreurConnecteur) as e:
        ProxmoxVE({"hote": "127.0.0.1", "empreinte": "0" * 64}, {"jeton": "pas un jeton"}).inventaire()
    assert e.value.cle == "connecteur.proxmox.auth_refusee"


@pytest.mark.parametrize("nodes,corps", [
    ([{"node": "../etc"}], None),
    ([{"node": "pve1"}], {"data": [{"filename": "a.pem", "pem": "illisible"}]}),
    ([{"node": "pve1"}], {"data": [{"filename": "../a", "pem": "x"}]}),
    ([{"node": "pve1"}], {"pas": "data"}),
    ([{"node": "pve1"}], {"data": [{"filename": "a.pem"}] * 1001}),
])
def test_reponses_malformees(ca, nodes, corps):
    c, k = feuille("pve1")
    with ServeurTLS([c], k, faux_pve(c, ca, nodes=nodes, info_corps=corps)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            ProxmoxVE(cible(s, c), {"jeton_id": JETON_ID, "jeton": JETON}).inventaire()
        assert e.value.cle == "connecteur.proxmox.reponse_invalide"


def test_empreinte_non_approuvee_aucune_requete(ca):
    c, k = feuille("pve1")
    with ServeurTLS([c], k, faux_pve(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            ProxmoxVE(cible_autre_empreinte(s), {"jeton_id": JETON_ID, "jeton": JETON}).inventaire()
        assert e.value.cle == "connecteur.proxmox.empreinte_differente"
        assert s.recues == []


def test_pbs_localhost_et_jeton(ca):
    c, k = feuille("pbs")
    nouveau, kn = feuille("pbs.exemple.test")
    auth = f"PBSAPIToken={JETON_ID}:{JETON}"

    def autorise(f):
        return lambda r: f(r) if r["entetes"].get("Authorization") == auth else (401, {"data": None})

    routes = {
        ("GET", "/api2/json/nodes/localhost/certificates/info"): autorise(
            lambda r: (200, {"data": [info("proxy.pem", c)]})),
        ("POST", "/api2/json/nodes/localhost/certificates/custom"): autorise(
            lambda r: (200, {"data": [info("proxy.pem", nouveau)]})),
    }
    with ServeurTLS([c], k, routes) as s:
        p = ProxmoxBackup(cible(s, c), {"jeton_id": JETON_ID, "jeton": JETON})
        t = p.inventaire()
        assert [(x.emplacement, x.deployable) for x in t] == [("pbs:localhost:proxy.pem", True)]
        assert "Proxmox Backup Server" in p.deployer("pbs:localhost:proxy.pem", pem(nouveau), pem_cle(kn), [])
        assert "CSRFPreventionToken" not in toutes_les_entetes(s)
    routes[("POST", "/api2/json/nodes/localhost/certificates/custom")] = autorise(
        lambda r: (200, {"data": [info("proxy.pem", c)]}))
    with ServeurTLS([c], k, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            ProxmoxBackup(cible(s, c), {"jeton": f"{JETON_ID}:{JETON}"}).deployer(
                "pbs:localhost:proxy.pem", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.pbs.reponse_invalide"
