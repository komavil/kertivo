# SPDX-License-Identifier: AGPL-3.0-or-later
"""Réponses aux défis ACME.

http-01 : petit serveur HTTP (sans TLS, RFC 8555 § 8.3) qui ne sert QUE /.well-known/acme-challenge/<token> pour les
jetons en cours ; tout le reste = 404. Port KERTIVO_PORT_ACME (défaut 8081 ; le port public 80 y est redirigé par le
pare-feu de l'appliance ou par le docker-compose). Le nom du certificat doit pointer (DNS) vers kertivo, ou un
reverse-proxy doit lui renvoyer ce chemin : c'est le cas des applis publiées derrière un proxy.

dns-01 : mise à jour DNS dynamique RFC 2136 signée TSIG (RFC 8945) sur le serveur primaire de la zone (BIND, Knot,
PowerDNS, et tout serveur qui accepte les mises à jour TSIG). L'enregistrement TXT `_acme-challenge.<nom>` est ajouté
avant la validation, puis retiré. Les noms des équipements d'infrastructure ne pointent pas vers kertivo : dns-01 est
le défi naturel de ce cas. Sources : https://www.rfc-editor.org/rfc/rfc2136, https://www.rfc-editor.org/rfc/rfc8945,
https://dnspython.readthedocs.io/en/stable/message-update.html (consultées le 2026-12-28)."""
from __future__ import annotations

import http.server
import re
import threading
import time

from . import adresses

JETON_RE = re.compile(r"^/\.well-known/acme-challenge/([A-Za-z0-9_-]{1,256})$")
ALGOS_TSIG = ("hmac-sha256", "hmac-sha384", "hmac-sha512")


class ErreurDefi(Exception):
    def __init__(self, cle: str, detail: str):
        super().__init__(detail)
        self.cle, self.detail = cle, detail


DELAI_CONNEXION = 10.0                    # secondes d'inactivité avant de couper une connexion
MAX_CONNEXIONS = 32                       # connexions traitées à la fois ; au-delà, fermées tout de suite


class _ServeurBorne(http.server.ThreadingHTTPServer):
    """Port 80 public : au plus MAX_CONNEXIONS fils à la fois (un fil par connexion sinon, sans limite : déni de
    service par connexions ouvertes et muettes, revue 0.0.1 S-01)."""
    daemon_threads = True

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._places = threading.BoundedSemaphore(MAX_CONNEXIONS)

    def process_request(self, request, client_address):
        if not self._places.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._places.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._places.release()


class RepondeurHttp:
    """Jetons http-01 en mémoire ; serveur lancé à la demande (thread)."""

    def __init__(self, hote: str = "0.0.0.0", port: int | None = 8081):
        """port None : répondeur désactivé ; 0 : port libre (tests)."""
        self.hote, self.port = hote, port
        self.jetons: dict[str, str] = {}
        self._verrou = threading.Lock()
        self._verrou_srv = threading.Lock()
        self._srv = None

    def demarrer(self) -> None:
        with self._verrou_srv:
            self._demarrer()

    def _demarrer(self) -> None:
        if self._srv is not None or self.port is None:
            return
        parent = self

        class H(http.server.BaseHTTPRequestHandler):
            server_version = "kertivo"
            sys_version = ""
            timeout = DELAI_CONNEXION            # connexion muette coupée (revue 0.0.1 S-01)

            def log_message(self, *a):
                pass

            def do_GET(self):
                m = JETON_RE.match(self.path.split("?", 1)[0])
                with parent._verrou:
                    ka = parent.jetons.get(m.group(1)) if m else None
                corps = (ka or "").encode()
                self.send_response(200 if ka else 404)
                self.send_header("Content-Type", "application/octet-stream" if ka else "text/plain")
                self.send_header("Content-Length", str(len(corps)))
                self.end_headers()
                self.wfile.write(corps)

            def do_HEAD(self):
                self.send_response(404)
                self.end_headers()

        self._srv = _ServeurBorne((self.hote, self.port), H)
        self._srv.timeout = 5
        self.port = self._srv.server_address[1]
        threading.Thread(target=self._srv.serve_forever, daemon=True, name="acme-http-01").start()

    def arreter(self) -> None:
        with self._verrou_srv:
            if self._srv is not None:
                self._srv.shutdown()
                self._srv.server_close()
                self._srv = None

    # le répondeur n'écoute que pendant une commande http-01 : du premier jeton publié au dernier retiré (port 80
    # fermé le reste du temps ; revue 0.0.1 R-01)
    def preparer(self, defi, nom, token, ka) -> None:
        with self._verrou:
            if len(self.jetons) >= 1000:
                raise ErreurDefi("defi.trop_de_jetons", "trop de défis http-01 en cours")
            self.jetons[token] = ka
        try:
            self.demarrer()
        except OSError as e:
            with self._verrou:
                self.jetons.pop(token, None)
            raise ErreurDefi("defi.repondeur", f"répondeur http-01 non démarré (port {self.port}) : {e}") from None

    def nettoyer(self, defi, nom, token, ka) -> None:
        with self._verrou:
            self.jetons.pop(token, None)
            vide = not self.jetons
        if vide:
            self.arreter()


class Dns01:
    """Publie / retire le TXT d'un défi par mise à jour RFC 2136 signée TSIG."""

    def __init__(self, serveur: str, zone: str, nom_cle: str, secret_b64: str, algorithme: str = "hmac-sha256",
                 port: int = 53, ttl: int = 60, attente: float = 0.0, delai: float = 10.0):
        if algorithme not in ALGOS_TSIG:
            raise ErreurDefi("defi.tsig_algo", f"algorithme TSIG non pris en charge : {algorithme}")
        if not serveur or not zone or not nom_cle or not secret_b64:
            raise ErreurDefi("defi.dns_incomplet", "serveur, zone, nom et secret TSIG requis")
        self.serveur, self.zone, self.port, self.ttl = serveur, zone.rstrip(".") + ".", int(port), int(ttl)
        self.nom_cle, self.secret, self.algo = nom_cle.rstrip(".") + ".", secret_b64, algorithme
        self.attente, self.delai = float(attente), float(delai)

    def _maj(self, nom: str, valeur: str, ajout: bool) -> None:
        import dns.exception
        import dns.name
        import dns.query
        import dns.rcode
        import dns.tsigkeyring
        import dns.update
        fqdn = dns.name.from_text(f"_acme-challenge.{nom.lstrip('*.').rstrip('.')}.")
        zone = dns.name.from_text(self.zone)
        if not fqdn.is_subdomain(zone):
            raise ErreurDefi("defi.hors_zone", f"{nom} n'est pas dans la zone {self.zone}")
        try:
            anneau = dns.tsigkeyring.from_text({self.nom_cle: self.secret})
        except Exception:
            raise ErreurDefi("defi.tsig_secret", "secret TSIG invalide (base64 attendu)") from None
        u = dns.update.UpdateMessage(zone, keyring=anneau, keyname=dns.name.from_text(self.nom_cle),
                                     keyalgorithm=dns.name.from_text(self.algo))
        rel = fqdn.relativize(zone)
        if ajout:
            u.add(rel, self.ttl, "TXT", f'"{valeur}"')
        else:
            u.delete(rel, "TXT", f'"{valeur}"')
        try:
            adresses.verifier(self.serveur)
        except adresses.AdresseRefusee as e:
            raise ErreurDefi("defi.adresse_refusee", e.detail) from None
        try:
            r = dns.query.tcp(u, self.serveur, port=self.port, timeout=self.delai)
        except (dns.exception.DNSException, OSError) as e:
            raise ErreurDefi("defi.dns_injoignable", f"serveur DNS {self.serveur} : {type(e).__name__}") from None
        if r.rcode() != dns.rcode.NOERROR:
            raise ErreurDefi("defi.dns_refuse", f"mise à jour DNS refusée : {dns.rcode.to_text(r.rcode())}")

    def preparer(self, defi, nom, token, ka) -> None:
        from .acme import valeur_dns01
        self._maj(nom, valeur_dns01(ka), True)
        if self.attente:
            time.sleep(min(self.attente, 600))

    def nettoyer(self, defi, nom, token, ka) -> None:
        from .acme import valeur_dns01
        self._maj(nom, valeur_dns01(ka), False)
