# SPDX-License-Identifier: AGPL-3.0-or-later
"""Coffre (chiffrement lié à la ligne, clé maîtresse) et autorité interne (profil des certificats émis, CSR, CRL)."""
import os

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from app import acme, certs
from app.autorite import Autorite, ErreurAutorite, generer_cle, noms_valides
from app.coffre import Coffre, ErreurCoffre, cle_maitresse
from app.db import Base


def test_coffre(tmp_path, monkeypatch):
    monkeypatch.delenv("KERTIVO_CLE_MAITRE_FILE", raising=False)
    k = cle_maitresse(tmp_path)
    assert len(k) == 32 and oct(os.stat(tmp_path / "secrets" / "cle-maitre").st_mode)[-3:] == "600"
    assert cle_maitresse(tmp_path) == k                      # relue, pas recréée
    c = Coffre(k)
    b = c.chiffrer({"mot_de_passe": "x"}, "cibles:secret:1")
    assert c.dechiffrer(b, "cibles:secret:1") == {"mot_de_passe": "x"}
    with pytest.raises(ErreurCoffre):
        c.dechiffrer(b, "cibles:secret:2")                    # recopiée dans une autre ligne : refusée
    with pytest.raises(ErreurCoffre):
        Coffre(os.urandom(32)).dechiffrer(b, "cibles:secret:1")
    assert c.dechiffrer(c.chiffrer("abc", "l"), "l") == "abc" and c.dechiffrer(c.chiffrer(b"\x00", "l"), "l") == b"\x00"
    f = tmp_path / "fournie"
    f.write_text("ab" * 32)
    monkeypatch.setenv("KERTIVO_CLE_MAITRE_FILE", str(f))
    assert cle_maitresse(tmp_path) == bytes.fromhex("ab" * 32)
    f.write_text("court")
    with pytest.raises(ErreurCoffre):
        cle_maitresse(tmp_path)


@pytest.fixture()
def ca(tmp_path):
    base = Base(tmp_path / "k.sqlite")
    return Autorite(base, Coffre(os.urandom(32))), base


def test_racine_et_emission(ca):
    a, base = ca
    aid = a.creer("Interne", "AC interne", "Exemple", "ec384", 10)
    with pytest.raises(ErreurAutorite):
        a.creer("Interne", "AC", "", "ec384", 10)
    racine = x509.load_pem_x509_certificate(base.un("SELECT pem FROM autorites")["pem"].encode())
    bc = racine.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca and bc.path_length == 0
    r = a.emettre(aid, ["srv.exemple.org", "*.app.exemple.org", "192.0.2.10"], 90, "rsa2048", client=True)
    c = x509.load_pem_x509_certificate(r["cert_pem"].encode())
    assert certs.emis_par(c, racine) and r["cle_pem"] and certs.cle_privee_correspond(c, r["cle_pem"])
    eku = list(c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku and ExtendedKeyUsageOID.CLIENT_AUTH in eku
    assert not c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert c.serial_number.bit_length() > 100
    assert certs.controler([c, racine], "srv.exemple.org") == []
    with pytest.raises(ErreurAutorite):
        a.emettre(aid, ["x.exemple.org"], 398)


def test_emission_csr_et_refus(ca):
    a, base = ca
    aid = a.creer("Interne", "AC")
    k = generer_cle("ec256")
    from cryptography.hazmat.primitives import serialization
    csr = x509.load_der_x509_csr(acme.csr(["bmc.exemple.org"], k)).public_bytes(serialization.Encoding.PEM).decode()
    r = a.emettre(aid, ["bmc.exemple.org"], 30, csr_pem=csr)
    assert r["cle_pem"] is None
    assert certs.cle_privee_correspond(x509.load_pem_x509_certificate(r["cert_pem"].encode()),
                                       __import__("app.autorite", fromlist=["pem_cle"]).pem_cle(k))
    with pytest.raises(ErreurAutorite):
        a.emettre(aid, ["x"], 30, csr_pem="pas un csr")
    for n in (["a b"], ["*.org"], ["-a.org"], [], ["a" * 64 + ".org"]):
        with pytest.raises(ErreurAutorite):
            noms_valides(n)
    base.ecrire("UPDATE autorites SET active=0")
    with pytest.raises(ErreurAutorite) as e:
        a.emettre(aid, ["x.org"], 30)
    assert e.value.cle == "autorite.inactive"


def test_crl(ca):
    a, base = ca
    aid = a.creer("Interne", "AC")
    r = a.emettre(aid, ["a.exemple.org"], 30)
    serie = base.un("SELECT serie FROM emis")["serie"]
    a.revoquer(aid, serie, "superseded")
    with pytest.raises(ErreurAutorite):
        a.revoquer(aid, serie)
    crl1 = x509.load_der_x509_crl(a.crl(aid))
    crl2 = x509.load_der_x509_crl(a.crl(aid))
    racine = x509.load_pem_x509_certificate(base.un("SELECT pem FROM autorites")["pem"].encode())
    assert crl2.is_signature_valid(racine.public_key())
    n1 = crl1.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    n2 = crl2.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    assert n2 == n1 + 1
    rc = crl2.get_revoked_certificate_by_serial_number(int(serie, 16))
    assert rc.extensions.get_extension_for_class(x509.CRLReason).value.reason == x509.ReasonFlags.superseded
    assert r["empreinte"]
