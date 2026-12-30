# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sondes TLS contre des serveurs locaux jetables : TLS direct, STARTTLS (LDAP, SMTP, IMAP, POP3, FTP, PostgreSQL),
RDP (X.224 + RDP_NEG_REQ), erreurs lisibles."""
import socket

import pytest

from app import sondes
from outils import ServeurTLSBrut, autorite, feuille


def _chaine():
    ca, kca = autorite()
    f, k = feuille(emetteur=ca, cle_emetteur=kca)
    return [f, ca], k


def _verifier(r, chaine):
    from cryptography.hazmat.primitives import serialization
    assert r.chaine_der[0] == chaine[0].public_bytes(serialization.Encoding.DER)
    assert len(r.chaine_der) == 2 and r.version_tls.startswith("TLSv1.")


def test_tls_direct():
    chaine, k = _chaine()
    with ServeurTLSBrut(chaine, k) as s:
        r = sondes.sonder("127.0.0.1", s.port, "tls")
    _verifier(r, chaine)
    assert r.nom_sni == ""                       # pas de SNI vers une adresse IP


def _lignes(c, *echanges):
    """Dialogue en clair : (texte à envoyer, préfixe de commande attendue) …"""
    f = c.makefile("rb")
    for envoi, attendu in echanges:
        if envoi:
            c.sendall(envoi)
        if attendu:
            ligne = f.readline().decode()
            assert ligne.upper().startswith(attendu), ligne


def test_starttls_smtp():
    chaine, k = _chaine()
    def avant(c):
        _lignes(c, (b"220 mx ESMTP\r\n", "EHLO"), (b"250-mx\r\n250 STARTTLS\r\n", "STARTTLS"), (b"220 go\r\n", None))
    with ServeurTLSBrut(chaine, k, avant) as s:
        _verifier(sondes.sonder("127.0.0.1", s.port, "smtp"), chaine)


def test_starttls_smtp_absent():
    chaine, k = _chaine()
    def avant(c):
        _lignes(c, (b"220 mx\r\n", "EHLO"), (b"250 mx\r\n", None))
        return False
    with ServeurTLSBrut(chaine, k, avant) as s, pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("127.0.0.1", s.port, "smtp")
    assert e.value.cle == "sonde.starttls_absent"


def test_starttls_imap_pop3_ftp():
    chaine, k = _chaine()
    cas = {
        "imap": lambda c: _lignes(c, (b"* OK IMAP\r\n", "K1 STARTTLS"), (b"k1 OK go\r\n", None)),
        "pop3": lambda c: _lignes(c, (b"+OK POP3\r\n", "STLS"), (b"+OK go\r\n", None)),
        "ftp": lambda c: _lignes(c, (b"220 ftp\r\n", "AUTH TLS"), (b"234 go\r\n", None)),
    }
    for proto, avant in cas.items():
        with ServeurTLSBrut(chaine, k, avant) as s:
            _verifier(sondes.sonder("127.0.0.1", s.port, proto), chaine)


def test_starttls_ldap():
    chaine, k = _chaine()
    def avant(c):
        assert c.recv(64) == sondes._LDAP_STARTTLS
        # ExtendedResponse : messageID 1, resultCode success
        c.sendall(bytes.fromhex("300c02010178070a010004000400"))
    with ServeurTLSBrut(chaine, k, avant) as s:
        _verifier(sondes.sonder("127.0.0.1", s.port, "ldap"), chaine)


def test_starttls_ldap_refuse():
    chaine, k = _chaine()
    def avant(c):
        c.recv(64)
        c.sendall(bytes.fromhex("300c02010178070a010204000400"))   # protocolError
        return False
    with ServeurTLSBrut(chaine, k, avant) as s, pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("127.0.0.1", s.port, "ldap")
    assert e.value.cle == "sonde.starttls_refuse"


def test_postgres():
    chaine, k = _chaine()
    def avant(c):
        assert c.recv(8) == sondes._PG_SSLREQUEST
        c.sendall(b"S")
    with ServeurTLSBrut(chaine, k, avant) as s:
        _verifier(sondes.sonder("127.0.0.1", s.port, "postgres"), chaine)


def _rdp(reponse_neg: bytes):
    def avant(c):
        assert c.recv(19) == sondes._RDP_CR
        corps = bytes.fromhex("0ed000001234" "00") + reponse_neg
        c.sendall(b"\x03\x00" + (4 + len(corps)).to_bytes(2, "big") + corps)
        return None if reponse_neg[0] == 2 and reponse_neg[4] else False
    return avant


def test_rdp():
    chaine, k = _chaine()
    with ServeurTLSBrut(chaine, k, _rdp(bytes.fromhex("0200080001000000"))) as s:
        r = sondes.sonder("127.0.0.1", s.port, "rdp")
    _verifier(r, chaine)
    assert r.infos["protocole_rdp"] == 1


def test_rdp_refuse():
    chaine, k = _chaine()
    with ServeurTLSBrut(chaine, k, _rdp(bytes.fromhex("0300080002000000"))) as s, \
            pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("127.0.0.1", s.port, "rdp")
    assert e.value.cle == "sonde.rdp_refuse"


def test_erreurs_lisibles():
    l = socket.socket()
    l.bind(("127.0.0.1", 0))
    port = l.getsockname()[1]
    l.close()
    with pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("127.0.0.1", port, "tls", delai=2)
    assert e.value.cle == "sonde.refuse"
    with pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("127.0.0.1", 1, "gopher")
    assert e.value.cle == "sonde.protocole_inconnu"
    with pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("nom-qui-n-existe-pas.invalid.", 443, "tls", delai=2)
    assert e.value.cle == "sonde.nom_inconnu"


def test_service_muet():
    l = socket.socket()
    l.bind(("127.0.0.1", 0))
    l.listen(1)
    try:
        with pytest.raises(sondes.ErreurSonde) as e:
            sondes.sonder("127.0.0.1", l.getsockname()[1], "smtp", delai=0.5)
        assert e.value.cle == "sonde.delai"
    finally:
        l.close()


def test_r02_service_au_compte_gouttes_coupe():
    """Un service SMTP qui envoie un octet toutes les 0,3 s (délai de lecture 1 s jamais atteint) est coupé par
    l'échéance de l'échange complet (revue 0.0.1 R-02)."""
    import socket
    import threading
    import time

    from app import sondes
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    fini = threading.Event()

    def goutte():
        c, _ = srv.accept()
        try:
            while not fini.is_set():
                c.sendall(b"2")
                time.sleep(0.3)
        except OSError:
            pass
        finally:
            c.close()
    threading.Thread(target=goutte, daemon=True).start()
    t0 = time.monotonic()
    with pytest.raises(sondes.ErreurSonde) as e:
        sondes.sonder("127.0.0.1", srv.getsockname()[1], "smtp", delai=1.0)
    fini.set()
    srv.close()
    assert e.value.cle == "sonde.delai" and time.monotonic() - t0 < 6
