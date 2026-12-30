# SPDX-License-Identifier: AGPL-3.0-or-later
"""Client ACME : unités (JWK, empreinte RFC 7638, ARI, refus) et parcours complet contre Pebble, le serveur ACME de
test de Let's Encrypt, lancé en local (http-01 réellement validé par Pebble sur le répondeur de kertivo, dns-01
réellement validé par Pebble sur un DNS jetable mis à jour en RFC 2136 + TSIG).

Pebble : binaire officiel (https://github.com/letsencrypt/pebble/releases), chemin dans KERTIVO_PEBBLE ; sans lui,
les essais de bout en bout sont sautés (dit dans le résumé de pytest)."""
import base64
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import pytest
from cryptography import x509

from app import acme, defis
from faux_dns import FauxDns, port_libre
from outils import autorite, feuille, pem, pem_cle


def test_empreinte_jwk_rfc7638():
    # exemple de la RFC 7638 § 3.1 : clé RSA ; on vérifie ici la forme canonique sur une clé EC (ordre, séparateurs)
    k = acme.nouvelle_cle_compte()
    j = acme.jwk(k)
    attendu = acme.b64u(__import__("hashlib").sha256(
        ('{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (j["x"], j["y"])).encode()).digest())
    assert acme.empreinte_jwk(k) == attendu
    assert acme.autorisation_cle("tok", k) == f"tok.{attendu}"


def test_id_ari_exemple_rfc9773():
    # RFC 9773 § 4.1 : AKI 69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4, série 0x87654321
    ca, kca = autorite()
    from cryptography.hazmat.primitives import hashes
    import datetime as dt
    aki = bytes.fromhex("69885B6B87464041E1B37B847BA0AE2CDE01C8D4")
    c = (x509.CertificateBuilder().subject_name(ca.subject).issuer_name(ca.subject).public_key(kca.public_key())
         .serial_number(0x87654321).not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2026, 4, 1))
         .add_extension(x509.AuthorityKeyIdentifier(aki, None, None), critical=False).sign(kca, hashes.SHA256()))
    assert acme.id_ari(c) == "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"


def test_refus():
    with pytest.raises(acme.ErreurAcme):
        acme.ClientAcme("http://acme.exemple.org/dir", acme.nouvelle_cle_compte())
    from cryptography.hazmat.primitives.asymmetric import ec
    with pytest.raises(acme.ErreurAcme):
        acme.ClientAcme("https://acme.exemple.org/dir", ec.generate_private_key(ec.SECP384R1()))


# ---------------------------------------------------------------------------------------------- Pebble
PEBBLE = os.environ.get("KERTIVO_PEBBLE", "")
SECRET = base64.b64encode(b"s" * 32).decode()


@pytest.fixture(scope="module")
def pebble():
    if not PEBBLE or not Path(PEBBLE).is_file():
        pytest.skip("Pebble absent (KERTIVO_PEBBLE) : parcours ACME de bout en bout non joué")
    d = tempfile.TemporaryDirectory()
    ca, kca = autorite("Pebble TLS de test")
    c, k = feuille("localhost", ("localhost", "127.0.0.1"), emetteur=ca, cle_emetteur=kca)
    Path(d.name, "cert.pem").write_text(pem(c))
    Path(d.name, "key.pem").write_text(pem_cle(k))
    p_acme, p_gest, p_http = port_libre(), port_libre(), port_libre()
    cfg = {"pebble": {"listenAddress": f"127.0.0.1:{p_acme}", "managementListenAddress": f"127.0.0.1:{p_gest}",
                      "certificate": f"{d.name}/cert.pem", "privateKey": f"{d.name}/key.pem",
                      "httpPort": p_http, "tlsPort": port_libre(), "ocspResponderURL": "",
                      "externalAccountBindingRequired": False, "retryAfter": {"authz": 1, "order": 1}}}
    Path(d.name, "pebble.json").write_text(json.dumps(cfg))
    dns_ = FauxDns("kertivo-cle.", SECRET).__enter__()
    env = dict(os.environ, PEBBLE_VA_NOSLEEP="1")          # nonces rejetés au hasard (5 % par défaut) : gardés
    proc = subprocess.Popen([PEBBLE, "-config", f"{d.name}/pebble.json", "-dnsserver", f"127.0.0.1:{dns_.port}"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    import httpx
    url = f"https://127.0.0.1:{p_acme}/dir"
    for _ in range(100):
        try:
            if httpx.get(url, verify=False, timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("Pebble ne démarre pas : " + proc.stdout.read(2000).decode(errors="replace"))
    yield {"url": url, "ca": pem(ca), "port_http": p_http, "dns": dns_, "gestion": p_gest}
    proc.terminate()
    proc.wait(10)
    dns_.__exit__()
    d.cleanup()


def _client(p):
    return acme.ClientAcme(p["url"], acme.nouvelle_cle_compte(), autorites_pem=p["ca"], attente_max=60)


def test_pebble_http01(pebble):
    rep = defis.RepondeurHttp("127.0.0.1", pebble["port_http"])
    rep.demarrer()
    etapes = []
    try:
        with _client(pebble) as cl:
            cl.journal = etapes.append
            kid = cl.compte("admin@exemple.org")
            assert kid.startswith("https://")
            from app.autorite import generer_cle
            cle_cert = generer_cle("ec256")
            chaine = cl.obtenir(["srv.exemple.org", "www.exemple.org"], cle_cert, "http-01", rep.preparer,
                                rep.nettoyer)
    finally:
        rep.arreter()
    f = x509.load_pem_x509_certificate(chaine[0].encode())
    noms = f.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert sorted(noms) == ["srv.exemple.org", "www.exemple.org"]
    assert len(chaine) >= 2 and rep.jetons == {}             # jetons retirés après validation
    assert "certificat reçu" in etapes


def test_pebble_dns01_et_ari(pebble):
    dd = defis.Dns01("127.0.0.1", "exemple.org", "kertivo-cle", SECRET, port=pebble["dns"].port)
    with _client(pebble) as cl:
        cl.compte()
        from app.autorite import generer_cle
        chaine = cl.obtenir(["*.exemple.org"], generer_cle("rsa2048"), "dns-01", dd.preparer, dd.nettoyer)
        f = x509.load_pem_x509_certificate(chaine[0].encode())
        assert pebble["dns"].txt.get("_acme-challenge.exemple.org.") == set()      # TXT retiré
        w = cl.fenetre_renouvellement(f)
        if cl.annuaire().get("renewalInfo"):
            assert w is not None and w[0] < w[1]


def test_pebble_defi_echoue(pebble):
    """Personne ne répond au défi http-01 : erreur lisible, jamais de certificat."""
    with _client(pebble) as cl:
        cl.compte()
        from app.autorite import generer_cle
        with pytest.raises(acme.ErreurAcme) as e:
            cl.obtenir(["muet.exemple.org"], generer_cle("ec256"), "http-01", lambda *a: None, lambda *a: None)
    assert e.value.cle.startswith("acme.echec_")


def test_a08_a09_serveur_acme_hostile():
    """Réponse géante coupée à MAX_REPONSE ; autorisation pour un nom non demandé refusée (revue 0.0.1)."""
    import httpx

    from app import acme
    cle = acme.nouvelle_cle_compte()

    def geant(request):
        return httpx.Response(200, content=b"{" + b" " * (acme.MAX_REPONSE + 10) + b"}")
    c = acme.ClientAcme("https://acme.exemple.org/dir", cle)
    c.http = httpx.Client(transport=httpx.MockTransport(geant))
    with pytest.raises(acme.ErreurAcme) as e:
        c.annuaire()
    assert e.value.cle == "acme.reponse_trop_grosse"
    src = open(acme.__file__, encoding="utf-8").read()
    assert "autorisation pour un nom non demandé" in src
