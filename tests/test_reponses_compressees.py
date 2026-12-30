# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réponses compressées refusées avant toute décompression (CVE-2026-142228 : httpx décode gzip, brotli et zstd sans
borne ; moins d'un Kio reçu peut devenir des Gio en mémoire). Serveur local jetable, aucun accès au réseau."""
import gzip
import http.server
import threading
from types import SimpleNamespace

import httpx
import pytest

from app import acme, transport
from app.connecteurs import _commun


class Serveur:
    """Serveur HTTP local jetable (127.0.0.1) : `reponses[chemin] = (code, en-têtes, corps)` ; corps envoyé tel quel."""

    def __init__(self):
        self.reponses, self.recues = {}, []
        moi = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def _rep(self):
                n = int(self.headers.get('Content-Length') or 0)
                self.rfile.read(n)
                moi.recues.append((self.command, self.path, dict(self.headers)))
                code, entetes, corps = moi.reponses.get(self.path.split('?')[0], (404, {}, b''))
                self.send_response(code)
                for k, v in {'Content-Length': str(len(corps)), **entetes}.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != 'HEAD':
                    try:
                        self.wfile.write(corps)
                    except OSError:         # le client a fermé sans lire : c'est ce qu'on attend d'un refus
                        pass
            do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _rep

            def log_message(self, *a):
                pass
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
        self.http.handle_error = lambda *a: None        # connexion coupée par le client : attendu
        self.url = f'http://127.0.0.1:{self.http.server_port}'
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def bombe(self, chemin, code=200, **entetes):
        """32 Mio d'espaces compressés deux fois : moins d'un Kio sur le réseau."""
        corps = gzip.compress(gzip.compress(b' ' * (32 << 20)))
        self.reponses[chemin] = (code, {'Content-Encoding': 'gzip, gzip', **entetes}, corps)


@pytest.fixture
def serveur():
    s = Serveur()
    yield s
    s.http.shutdown()
    s.http.server_close()


@pytest.fixture(autouse=True)
def aucun_decodage(monkeypatch):
    """Aucun décodeur de httpx ne doit être appelé : la réponse est refusée avant."""
    appels = []
    for nom, cls in list(httpx._decoders.SUPPORTED_DECODERS.items()):
        if nom == 'identity':
            continue

        class Espion(cls):
            def decode(self, data):
                appels.append(len(data))
                return super().decode(data)
        monkeypatch.setitem(httpx._decoders.SUPPORTED_DECODERS, nom, Espion)
    yield
    assert appels == [], 'httpx a décompressé la réponse'


def test_acme_compresse_refuse(serveur):
    c = acme.ClientAcme('https://acme.exemple.org/dir', acme.nouvelle_cle_compte())
    assert c.http.headers['accept-encoding'] == 'identity'
    c.annuaire_url = serveur.url + '/dir'
    serveur.bombe('/dir')
    with pytest.raises(acme.ErreurAcme) as e:
        c.annuaire()
    assert e.value.cle == 'acme.reponse_compressee' and 'compressée refusée' in str(e.value)
    serveur.reponses['/dir'] = (200, {}, b' ' * (acme.MAX_REPONSE + 1))
    with pytest.raises(acme.ErreurAcme) as e:
        c.annuaire()
    assert e.value.cle == 'acme.reponse_trop_grosse'


def test_connecteur_compresse_refuse(serveur):
    s = _commun.Session.__new__(_commun.Session)
    s.connecteur, s.secrets, s.t, s.entetes = SimpleNamespace(type='proxmox'), (), 'proxmox', {}
    s.h = httpx.Client(base_url=serveur.url)
    serveur.bombe('/x')
    with pytest.raises(_commun.ErreurConnecteur) as e:
        s.requete('GET', '/x')
    assert 'réponse compressée refusée' in str(e.value.detail)
    serveur.reponses['/y'] = (200, {}, b'ok')
    assert s.requete('GET', '/y').corps == b'ok'


def test_client_des_cibles_sans_compression():
    c = transport.client({'verification': 'epingle', 'empreinte': 'a' * 64}, 'https://x.test')
    assert c.headers['accept-encoding'] == 'identity'
    c.close()
