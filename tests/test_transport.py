# SPDX-License-Identifier: AGPL-3.0-or-later
"""Épinglage : identifiants jamais envoyés à un certificat non approuvé ; certificat expiré épinglé accepté."""
import pytest

from app import transport
from outils import ServeurTLS, autorite, empreinte, feuille, pem


def _route(r):
    return 200, {"ok": True}


def test_empreinte_approuvee_acceptee_meme_expiree():
    c, k = feuille(debut_jours=-100, fin_jours=-10)
    with ServeurTLS([c], k, {("GET", "/x"): _route}) as s:
        cible = {"hote": "127.0.0.1", "verification": "epingle", "empreinte": empreinte(c)}
        with transport.client(cible, f"https://127.0.0.1:{s.port}") as h:
            assert h.get("/x").json() == {"ok": True}


def test_autre_certificat_refuse_avant_tout_octet_http():
    c, k = feuille()
    autre, _ = feuille()
    with ServeurTLS([c], k, {("GET", "/x"): _route}) as s:
        cible = {"hote": "127.0.0.1", "verification": "epingle", "empreinte": empreinte(autre)}
        with transport.client(cible, f"https://127.0.0.1:{s.port}") as h:
            with pytest.raises(Exception) as e:
                h.get("/x", headers={"Authorization": "Basic c2VjcmV0"})
        assert "empreinte" in str(e.value)
        assert s.recues == []                      # rien n'a été envoyé au serveur


def test_mode_autorite():
    ca, kca = autorite()
    c, k = feuille(emetteur=ca, cle_emetteur=kca)
    with ServeurTLS([c, ca], k, {("GET", "/x"): _route}) as s:
        cible = {"hote": "127.0.0.1", "verification": "autorite", "autorites_pem": pem(ca)}
        with transport.client(cible, f"https://127.0.0.1:{s.port}") as h:
            assert h.get("/x").status_code == 200
        autre_ca, _ = autorite("Autre")
        cible["autorites_pem"] = pem(autre_ca)
        with transport.client(cible, f"https://127.0.0.1:{s.port}") as h, pytest.raises(Exception):
            h.get("/x")


def test_sans_empreinte_refuse():
    with pytest.raises(ValueError):
        transport.contexte({"hote": "x", "verification": "epingle"})
    with pytest.raises(ValueError):
        transport.normaliser_empreinte("zz")
    assert transport.normaliser_empreinte("AB:" * 31 + "AB") == "ab" * 32
