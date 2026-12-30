# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adresses refusées par défaut (revue 0.0.1 A-04) : sonde, connecteur, ACME et DNS ne joignent ni la machine, ni le
lien local, ni une plage réservée, sauf exception réglée."""
import ipaddress
import socket

import httpx
import pytest

from app import acme, adresses, defis, sondes, surveillance, transport
from outils import ServeurTLSBrut, autorite, empreinte, feuille
from test_api import client  # noqa: F401 - fixture réutilisée


@pytest.mark.parametrize("ip", ["127.0.0.1", "127.8.9.1", "0.0.0.0", "169.254.169.254", "224.0.0.1", "255.255.255.255",
                                "::1", "::", "fe80::1%eth0", "ff02::1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe",
                                "fd00:ec2::254"])
def test_refusees(ip):
    with pytest.raises(adresses.AdresseRefusee):
        adresses.verifier(ip)


# première adresse des deux autres réseaux privés de la RFC 1918 (/12 et /16)
PRIVEES = [str(ipaddress.ip_address(n)) for n in (0xAC100001, 0xC0A80001)]


@pytest.mark.parametrize("ip", ["10.0.0.1", *PRIVEES, "100.64.0.1", "192.0.2.1", "fd12::1",
                                "2001:db8::1"])
def test_reseaux_prives_et_publics_permis(ip):
    adresses.verifier(ip)


def test_exceptions_reglables():
    v = surveillance.valider_reglages({"adresses_admises": ["127.0.0.5/8", " ::1 "]})["adresses_admises"]
    assert v == ["127.0.0.0/8", "::1/128"]
    adresses.regler(v)
    adresses.verifier("127.0.0.1")
    with pytest.raises(adresses.AdresseRefusee):
        adresses.verifier("169.254.169.254")
    for mauvais in ("127.0.0.1", ["pas-une-ip"], [1], ["10.0.0.0/8"] * 33):
        with pytest.raises(ValueError):
            surveillance.valider_reglages({"adresses_admises": mauvais})


def test_nom_dont_une_adresse_est_refusee(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (2, 1, 6, "", ("192.0.2.1", 443)), (2, 1, 6, "", ("169.254.169.254", 443))])
    with pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("piege.exemple.org", 443)
    assert e.value.cle == "sonde.adresse_refusee"


@pytest.mark.parametrize("mode", ["epingle", "autorite"])
def test_nom_qui_change_d_adresse_apres_le_controle(monkeypatch, mode):
    """Contrôle d'avant connexion trompé : le socket est fermé avant tout octet TLS."""
    monkeypatch.setattr(adresses, "avant_requete", lambda r: None)
    ca, kca = autorite()
    c, k = feuille(emetteur=ca, cle_emetteur=kca)
    from outils import pem
    with ServeurTLSBrut([c, ca], k) as s:
        cible = {"hote": "127.0.0.1", "verification": mode, "empreinte": empreinte(c), "autorites_pem": pem(ca)}
        with transport.client(cible, f"https://127.0.0.1:{s.port}") as h, pytest.raises(httpx.ConnectError, match="refusée"):
            h.get("/")


def test_connecteur_acme_et_dns():
    from app.connecteurs import ErreurConnecteur
    from app.connecteurs.proxmox import ProxmoxVE
    with pytest.raises(ErreurConnecteur) as e:
        ProxmoxVE({"hote": "127.0.0.1", "port": 1, "empreinte": "0" * 64},
                  {"jeton": "a@pam!b=00000000-0000-0000-0000-000000000000"}).inventaire()
    assert e.value.cle.endswith("adresse_refusee"), e.value.detail
    with acme.ClientAcme("https://127.0.0.1:1/dir", acme.nouvelle_cle_compte()) as cl, \
            pytest.raises(acme.ErreurAcme) as e:
        cl.annuaire()
    assert e.value.cle == "acme.adresse_refusee"
    with pytest.raises(defis.ErreurDefi) as e:
        defis.Dns01("127.0.0.1", "exemple.org", "k", "a2V5", port=1).preparer(None, "a.exemple.org", "t", "t.k")
    assert e.value.cle == "defi.adresse_refusee"


def test_api_releve_puis_exception(client):  # noqa: F811
    ca, kca = autorite()
    c, k = feuille(emetteur=ca, cle_emetteur=kca)
    with ServeurTLSBrut([c, ca], k) as s:
        d = {"type": "vcenter", "plateforme": "vmware", "hote": "127.0.0.1", "port": s.port}
        r = client.post("/api/v1/targets/read-certificate", json=d)
        assert r.status_code == 502 and r.json()["key"] == "sonde.adresse_refusee", r.text
        v = client.get("/api/v1/settings").json()
        v.pop("port_acme", None)
        r = client.put("/api/v1/settings", json=v | {"adresses_admises": ["127.0.0.1"]})
        assert r.status_code == 200 and r.json()["adresses_admises"] == ["127.0.0.1/32"], r.text
        assert client.post("/api/v1/targets/read-certificate", json=d).status_code == 200
