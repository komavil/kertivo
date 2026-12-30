# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serveur DNS jetable pour les tests (127.0.0.1, UDP + TCP) : répond A 127.0.0.1 à tout nom, sert les TXT ajoutés
par mise à jour RFC 2136, et n'accepte une mise à jour que signée TSIG par la clé connue."""
from __future__ import annotations

import socket
import socketserver
import threading

import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.tsig
import dns.tsigkeyring


class FauxDns:
    def __init__(self, nom_cle: str, secret_b64: str):
        self.anneau = dns.tsigkeyring.from_text({nom_cle: secret_b64})
        self.txt: dict[str, set[str]] = {}
        self.mises_a_jour = 0
        self.refus = 0
        parent = self

        def traiter(donnees: bytes) -> bytes | None:
            try:
                q = dns.message.from_wire(donnees, keyring=parent.anneau)
            except (dns.tsig.BadSignature, dns.tsig.PeerBadKey, dns.message.UnknownTSIGKey, dns.exception.DNSException):
                parent.refus += 1
                if len(donnees) < 12:
                    return None
                # réponse NOTAUTH sans TSIG : en-tête de la requête, QR posé, compteurs à zéro
                return donnees[:2] + bytes([0x80 | (donnees[2] & 0x78), dns.rcode.NOTAUTH]) + b"\x00" * 8
            r = dns.message.make_response(q)
            if q.opcode() == dns.opcode.UPDATE:
                if not q.had_tsig:
                    parent.refus += 1
                    r.set_rcode(dns.rcode.REFUSED)
                    return r.to_wire()
                parent.mises_a_jour += 1
                zone = q.zone[0].name
                for rr in q.update:
                    nom = rr.name.derelativize(zone).to_text().lower()
                    for d in rr:
                        v = b"".join(d.strings).decode() if hasattr(d, "strings") else ""
                        if rr.deleting is not None or rr.rdclass == dns.rdataclass.NONE:
                            parent.txt.get(nom, set()).discard(v)
                        else:
                            parent.txt.setdefault(nom, set()).add(v)
                return r.to_wire()
            for question in q.question:
                nom = question.name.to_text().lower()
                if question.rdtype == dns.rdatatype.A:
                    r.answer.append(dns.rrset.from_text(question.name, 5, "IN", "A", "127.0.0.1"))
                elif question.rdtype == dns.rdatatype.TXT:
                    for v in sorted(parent.txt.get(nom, ())):
                        r.answer.append(dns.rrset.from_text(question.name, 5, "IN", "TXT", f'"{v}"'))
            r.flags |= dns.flags.AA
            return r.to_wire()

        class U(socketserver.BaseRequestHandler):
            def handle(self):
                donnees, s = self.request
                rep = traiter(donnees)
                if rep:
                    s.sendto(rep, self.client_address)

        class T(socketserver.BaseRequestHandler):
            def handle(self):
                n = self.request.recv(2)
                if len(n) < 2:
                    return
                lg = int.from_bytes(n, "big")
                d = b""
                while len(d) < lg:
                    x = self.request.recv(lg - len(d))
                    if not x:
                        return
                    d += x
                rep = traiter(d)
                if rep:
                    self.request.sendall(len(rep).to_bytes(2, "big") + rep)


        self.udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), U)
        port = self.udp.server_address[1]
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.tcp = socketserver.ThreadingTCPServer(("127.0.0.1", port), T)
        self.port = port

    def __enter__(self):
        for s in (self.udp, self.tcp):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        for s in (self.udp, self.tcp):
            s.shutdown()
            s.server_close()


def port_libre() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
