# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réponses aux défis : répondeur http-01 (chemin seul, jetons validés) et mise à jour DNS RFC 2136 signée TSIG."""
import base64
import http.client

import pytest

from app import defis
from faux_dns import FauxDns

SECRET = base64.b64encode(b"k" * 32).decode()


def _get(port, chemin):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", chemin)
    r = c.getresponse()
    return r.status, r.read()


def test_repondeur_http():
    r = defis.RepondeurHttp("127.0.0.1", 0)
    r.demarrer()
    try:
        r.preparer("http-01", "a.exemple.org", "jeton_1-A", "jeton_1-A.empreinte")
        assert _get(r.port, "/.well-known/acme-challenge/jeton_1-A") == (200, b"jeton_1-A.empreinte")
        assert _get(r.port, "/.well-known/acme-challenge/autre")[0] == 404
        assert _get(r.port, "/.well-known/acme-challenge/../../etc/passwd")[0] == 404
        assert _get(r.port, "/")[0] == 404
        r.preparer("http-01", "b.exemple.org", "jeton_2", "jeton_2.empreinte")
        r.nettoyer("http-01", "a.exemple.org", "jeton_1-A", "")
        assert _get(r.port, "/.well-known/acme-challenge/jeton_1-A")[0] == 404
        r.nettoyer("http-01", "b.exemple.org", "jeton_2", "")
        with pytest.raises(ConnectionRefusedError):                  # plus aucun défi : port fermé
            _get(r.port, "/.well-known/acme-challenge/jeton_2")
    finally:
        r.arreter()


def test_dns01_tsig():
    with FauxDns("kertivo-cle.", SECRET) as d:
        dd = defis.Dns01("127.0.0.1", "exemple.org", "kertivo-cle", SECRET, port=d.port)
        dd.preparer("dns-01", "srv.exemple.org", "t", "t.x")
        from app.acme import valeur_dns01
        assert d.txt["_acme-challenge.srv.exemple.org."] == {valeur_dns01("t.x")}
        dd.nettoyer("dns-01", "srv.exemple.org", "t", "t.x")
        assert d.txt["_acme-challenge.srv.exemple.org."] == set()
        # joker : même enregistrement que le nom de base (RFC 8555 § 8.4)
        dd.preparer("dns-01", "*.exemple.org", "t", "t.y")
        assert "_acme-challenge.exemple.org." in d.txt


def test_dns01_mauvaise_cle_et_hors_zone():
    with FauxDns("kertivo-cle.", SECRET) as d:
        faux = defis.Dns01("127.0.0.1", "exemple.org", "kertivo-cle", base64.b64encode(b"z" * 32).decode(),
                           port=d.port)
        with pytest.raises(defis.ErreurDefi) as e:
            faux.preparer("dns-01", "srv.exemple.org", "t", "t.x")
        assert e.value.cle in ("defi.dns_refuse", "defi.dns_injoignable")
        assert d.mises_a_jour == 0
        bon = defis.Dns01("127.0.0.1", "exemple.org", "kertivo-cle", SECRET, port=d.port)
        with pytest.raises(defis.ErreurDefi) as e:
            bon.preparer("dns-01", "srv.autre.org", "t", "t.x")
        assert e.value.cle == "defi.hors_zone"
    with pytest.raises(defis.ErreurDefi):
        defis.Dns01("127.0.0.1", "exemple.org", "k", SECRET, algorithme="hmac-md5")


def test_repondeur_borne_connexions_muettes(monkeypatch):
    """Connexions ouvertes sans rien envoyer : jamais plus de MAX_CONNEXIONS fils, coupées après le délai, et le
    répondeur sert encore les défis ensuite (revue 0.0.1 S-01)."""
    import socket
    import threading
    import time
    import urllib.request

    from app import defis
    monkeypatch.setattr(defis, "DELAI_CONNEXION", 1.0)
    monkeypatch.setattr(defis, "MAX_CONNEXIONS", 8)
    r = defis.RepondeurHttp("127.0.0.1", 0)
    r.preparer("http-01", "a.exemple.org", "jeton0", "ka0")      # démarre le répondeur à la demande
    try:
        avant = threading.active_count()
        muets = [socket.create_connection(("127.0.0.1", r.port)) for _ in range(40)]
        time.sleep(0.5)
        assert threading.active_count() - avant <= 8
        time.sleep(1.5)                                    # délai dépassé : connexions coupées, places rendues
        r.preparer("http-01", "a.exemple.org", "jeton1", "ka1")
        rep = urllib.request.urlopen(f"http://127.0.0.1:{r.port}/.well-known/acme-challenge/jeton1", timeout=5)
        assert rep.read() == b"ka1"
        for m in muets:
            m.close()
    finally:
        r.arreter()


def test_repondeur_ouvert_seulement_pendant_un_defi():
    import socket

    from app import defis
    r = defis.RepondeurHttp("127.0.0.1", 0)
    assert r._srv is None                                   # rien n'écoute avant le premier défi
    r.preparer("http-01", "a.exemple.org", "j1", "k1")
    r.preparer("http-01", "b.exemple.org", "j2", "k2")
    port = r.port
    socket.create_connection(("127.0.0.1", port), timeout=2).close()
    r.nettoyer("http-01", "a.exemple.org", "j1", "k1")
    assert r._srv is not None                               # un défi encore en cours
    r.nettoyer("http-01", "b.exemple.org", "j2", "k2")
    assert r._srv is None
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=2)
