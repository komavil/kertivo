# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analyse X.509 : lecture PEM / DER / PKCS#7, fiche, contrôles (expiration, nom, chaîne, clé et signature faibles)."""
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7

from app import certs
from outils import autorite, cle, feuille, pem, pem_cle


def _codes(constats):
    return {c["code"] for c in constats}


def test_lire_pem_multiple_der_pkcs7():
    ca, kca = autorite()
    f, _ = feuille(emetteur=ca, cle_emetteur=kca)
    assert len(certs.lire(pem(f) + "\n" + pem(ca))) == 2
    assert len(certs.lire(f.public_bytes(serialization.Encoding.DER))) == 1
    p7 = pkcs7.serialize_certificates([f, ca], serialization.Encoding.PEM)
    assert len(certs.lire(p7)) == 2
    with pytest.raises(certs.ErreurCertificat):
        certs.lire("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
    with pytest.raises(certs.ErreurCertificat):
        certs.lire(b"n'importe quoi")
    with pytest.raises(certs.ErreurCertificat):
        certs.lire(b"x" * (certs.MAX_PEM + 1))


def test_fiche():
    f, _ = feuille("srv.exemple.org", ("srv.exemple.org", "10.0.0.1"))
    d = certs.fiche(f)
    assert d["cn"] == "srv.exemple.org" and d["noms"] == ["srv.exemple.org", "10.0.0.1"]
    assert d["cle"] == "EC secp256r1" and d["taille_cle"] == 256 and d["auto_signe"] is True
    assert d["usages"] == ["serverAuth"] and len(d["empreinte"]) == 64
    assert certs.jours_restants(d["fin"]) == pytest.approx(90, abs=0.01)


def test_nom_correspond_rfc6125():
    f, _ = feuille("ignore", ("*.exemple.org", "10.0.0.1"))
    assert certs.nom_correspond(f, "a.exemple.org")
    assert not certs.nom_correspond(f, "a.b.exemple.org")      # joker sur un seul label
    assert not certs.nom_correspond(f, "exemple.org")
    assert certs.nom_correspond(f, "10.0.0.1") and not certs.nom_correspond(f, "10.0.0.2")
    assert not certs.nom_correspond(f, "ignore")                # CN ignoré quand un SAN existe
    g, _ = feuille("*.org", ("*.org",))
    assert not certs.nom_correspond(g, "exemple.org")           # joker trop large


def test_controles():
    ca, kca = autorite()
    expire, _ = feuille(debut_jours=-100, fin_jours=-1, emetteur=ca, cle_emetteur=kca)
    assert "expire" in _codes(certs.controler([expire, ca]))
    futur, _ = feuille(debut_jours=5, fin_jours=50)
    assert "pas_encore_valide" in _codes(certs.controler([futur]))
    f, _ = feuille("a.exemple.org", ("a.exemple.org",), emetteur=ca, cle_emetteur=kca)
    assert _codes(certs.controler([f, ca], "a.exemple.org")) == set()
    assert "nom_different" in _codes(certs.controler([f, ca], "b.exemple.org"))
    assert "chaine_incomplete" in _codes(certs.controler([f]))
    assert "chaine_incomplete" not in _codes(certs.controler([f], autorites=[ca]))
    autre, _ = autorite("Autre")
    assert "chaine_desordre" in _codes(certs.controler([f, autre]))
    faible, _ = feuille(cle_=cle("rsa", 1024))
    assert "cle_faible" in _codes(certs.controler([faible]))
    auto, _ = feuille()
    assert "auto_signe" in _codes(certs.controler([auto]))


def test_signature_sha1():
    try:
        f, _ = feuille(cle_=cle("rsa", 2048), algo=hashes.SHA1())
    except Exception:
        pytest.skip("SHA-1 refusé par la bibliothèque à la signature")
    assert "signature_faible" in _codes(certs.controler([f]))


def test_chaine_triee_et_cle():
    ca, kca = autorite()
    f, k = feuille(emetteur=ca, cle_emetteur=kca)
    assert certs.chaine_triee([ca, f]) == [f, ca]
    assert certs.cle_privee_correspond(f, pem_cle(k))
    assert not certs.cle_privee_correspond(f, pem_cle(kca))
