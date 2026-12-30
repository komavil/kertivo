# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance kertivo, partie propre (appliance/kertivo_socle/__init__.py) : ports publics 443 (interface) et 80 (défi ACME http-01, répondeur 8081 du service). Le moteur commun est essayé par appliance/tests/commun.

Lancer : python3 -m pytest appliance/tests -q (depuis la racine du dépôt)."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'commun'))
from test_appliance import APPLIANCE, D, app_conf, env  # noqa: E402,F401  (fixture env)


def test_declaration():
    assert (D.nom, D.uid, D.var_donnees, app_conf()['SOCLE_LABEL']) == ('kertivo', 973, 'KERTIVO_DONNEES', 'KERTIVO')


def test_cle_de_publication_figee(tmp_path):
    r = subprocess.run(['gpg', '--homedir', str(tmp_path), '--batch', '--show-keys', '--with-colons',
                        str(APPLIANCE / 'socle/kertivo-publication.gpg')], capture_output=True, text=True)
    assert 'C4F5566DC9873282BBF200A177D89294B33C5475' in r.stdout


def test_ports_443_et_80():
    assert D.redirections == {('tcp', 443): 8443, ('tcp', 80): 8081}
    t = (APPLIANCE / 'nftables.conf').read_text()
    assert 'udp dport' not in t.replace('udp sport 67 udp dport 68', '')
    assert 'ct status dnat tcp dport { 8443, 8081 } accept' in t


def test_image_sans_scanner_avec_dnspython():
    b = (APPLIANCE / 'build-appli.sh').read_text()
    assert 'scanner' not in b and 'segno' not in b
    # dnspython (défi ACME dns-01) vient du socle
    assert 'python3-dnspython' not in b and 'KERTIVO_DONNEES=$d' in b and 'backend/app/main.py' in b


def test_port_80_borne_par_source():
    """Port 80 public : au plus 16 connexions ouvertes par adresse source, IPv4 et IPv6 (revue 0.0.1 S-01), règles
    placées avant l'acceptation des ports redirigés."""
    t = (APPLIANCE / 'nftables.conf').read_text()
    r4 = 'ct status dnat tcp dport 8081 meter acme4 { ip saddr ct count over 16 } reject with tcp reset'
    r6 = 'ct status dnat tcp dport 8081 meter acme6 { ip6 saddr ct count over 16 } reject with tcp reset'
    assert r4 in t and r6 in t
    assert t.index(r4) < t.index('ct status dnat tcp dport { 8443, 8081 } accept')


def test_port_acme_dans_l_environnement_du_service(env):  # noqa: F811
    m, _, _ = env
    m.ecrire_json(m.ETAT, {'adresse': '192.0.2.30'})
    assert m.env_service(m.FORMAT.valider({}))['KERTIVO_PORT_ACME'] == '8081'


def test_racines_et_crl_servies_pendant_une_coupure():
    """Sans CRL, les certificats émis par l'autorité interne seraient refusés partout : seule l'administration est coupée."""
    assert D.coupure_garder == ('/pki/',)
    src = (APPLIANCE.parent / 'backend/app/main.py').read_text()
    assert '@route("GET", "/pki/{aid}/crl")' in src and '@route("GET", "/pki/{aid}/ca.crt")' in src
    assert not re.search(r'@route\("(?!GET)[A-Z]+", "/pki/', src)
