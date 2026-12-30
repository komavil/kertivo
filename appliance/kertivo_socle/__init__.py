# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable kertivo : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, socket de la page
« Système immuable », mises en service, console) est commun : ksocle.appliance, jamais recopié ici.

Deux ports publics : 443 (interface, API, racine et CRL des autorités internes) et 80 (défi ACME http-01, répondeur intégré au
service sur 8081, qui ne sert que /.well-known/acme-challenge/) ; aucune action ni commande de console propre. Pendant une
coupure sur faille, racines et CRL restent servies : sans elles, les certificats émis seraient refusés partout. La clé maîtresse
du coffre (identifiants des équipements, clés des autorités) est créée par le service dans son dossier de données (secrets/,
0600) et suit la sauvegarde .kbak."""
from ksocle.appliance import Travail, declarer

PORT_ACME = 8081                      # répondeur ACME http-01 (HTTP) ; 80 redirigé ici par le pare-feu


def env(adresse: str, langue: str, secret) -> dict:
    return {'KERTIVO_PORT_ACME': str(PORT_ACME)}


declarer(
    nom='kertivo', uid=973, depot='komavil/kertivo', redirections={('tcp', 443): 8443, ('tcp', 80): PORT_ACME}, env=env,
    coupure_garder=('/pki/',),
    travaux={'renouvellement': Travail("renouvellement d'un certificat en cours", 'certificate renewal in progress', 2 * 3600),
             'sauvegarde': Travail('sauvegarde en cours', 'backup in progress', 6 * 3600)})
