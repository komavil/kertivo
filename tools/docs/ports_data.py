# SPDX-License-Identifier: AGPL-3.0-or-later
"""Flux réseau de kertivo (source unique de la page Ports : schémas, tableau, docs, écran Infrastructure › Ports).

Relevé dans le code (2026-12-28) : Dockerfile (uvicorn 8080, répondeur ACME http-01 8081), deploiement/docker-compose.yml
(KERTIVO_PORT_HTTP=8098 → 8080, KERTIVO_PORT_ACME_HOTE=80 → 8081), docs/systeme-immuable.md (appliance : 443 → 8443,
80 → 8081 par nftables), backend/app/main.py (/pki/<id>/ca.crt et /pki/<id>/crl publics), backend/app/types.py et
connecteurs/ (vCenter, Proxmox VE 8006, PBS 8007, Redfish, XenAPI sur 443), backend/app/sondes.py (TLS direct, STARTTLS
LDAP / SMTP / IMAP / POP3 / FTP / PostgreSQL, RDP), backend/app/acme.py (annuaire ACME en https), backend/app/defis.py
(mise à jour DNS RFC 2136 signée TSIG, 53/TCP), backend/app/_vendor/ksocle (OIDC, AD, alertes SMTP, sauvegarde SMB /
NFS / SFTP, mises à jour GitHub, suivi Debian + OSV). Adresses : exemples RFC 5737 uniquement.
"""

NAV = {'fr': 'Navigateur', 'en': 'Browser'}
CONT = {'fr': 'Conteneur kertivo', 'en': 'kertivo container'}
APP = {'fr': 'kertivo', 'en': 'kertivo'}
PROXY = {'fr': 'Reverse proxy', 'en': 'Reverse proxy'}
CIBLES = {'fr': 'Cibles surveillées', 'en': 'Watched targets'}
ACME = {'fr': 'Serveur ACME', 'en': 'ACME server'}
DNS = {'fr': 'DNS primaire de la zone', 'en': 'Primary DNS of the zone'}
AD = {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'}
IDP = {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'}
SMTP = {'fr': 'Serveur SMTP', 'en': 'SMTP server'}
NAS = {'fr': 'NAS / serveur de sauvegarde', 'en': 'NAS / backup server'}
CLIENTS = {'fr': 'Postes et serveurs clients', 'en': 'Client computers and servers'}
# Logo kertivo ramené en trait 24×24 : le sceau (disque) et l'anneau de validité ouvert sur son dernier tiers.
ICONE_KERTIVO = 'M7 12a5 5 0 1 0 10 0a5 5 0 1 0 -10 0 M12 2a10 10 0 1 1 -8.66 15 M2.6 13.6a10 10 0 0 1 7.6 -11.4'


def _note(fr, en):
    return {'fr': fr, 'en': en}


DONNEES = {
    'id': 'kertivo',
    'name': 'kertivo',
    'icon_app': ICONE_KERTIVO,
    'intro': {
        'fr': "kertivo relève les certificats en se connectant aux ports des cibles (TLS seul, sans identifiant) ou à "
              "leur API (identifiants chiffrés, envoyés seulement à un équipement dont le certificat est approuvé). "
              "Appliance : 443 et 80 seulement ; conteneur : HTTP sur 8080 derrière un reverse proxy TLS.",
        'en': 'kertivo reads certificates by connecting to the targets\' ports (TLS only, no credential) or to their '
              'API (encrypted credentials, sent only to a device whose certificate is approved). Appliance: 443 and 80 '
              'only; container: HTTP on 8080 behind a TLS reverse proxy.',
    },
    'flows': [
        {'id': 'acces-ssh', 'src': {'fr': "Poste de l'administrateur", 'en': "Administrator's computer"}, 'dst': {'fr': 'kertivo', 'en': 'kertivo'},
         'port': '22', 'proto': 'TCP', 'required': False,
         'note': {'fr': "appliance : accès système, fermé d'usine, ouvert pour une durée",
                  'en': 'appliance: system access, closed by default, opened for a set time'}},
        # entrants
        {'id': 'ui', 'src': NAV, 'dst': APP, 'port': '443', 'proto': 'TCP', 'required': True,
         'note': _note('interface et API en HTTPS', 'UI and API over HTTPS')},
        {'id': 'pki', 'src': CLIENTS, 'dst': APP, 'port': '443', 'proto': 'TCP', 'required': False,
         'note': _note('racine et liste de révocation publiques : /pki/<id>/ca.crt, /pki/<id>/crl',
                       'public root and revocation list: /pki/<id>/ca.crt, /pki/<id>/crl')},
        {'id': 'http01', 'src': ACME, 'dst': APP, 'port': '80', 'proto': 'TCP', 'required': False,
         'note': _note('seulement pendant un défi http-01 (appliance : vers 8081 ; conteneur : désactivé)',
                       'only during an http-01 challenge (appliance: to 8081; container: off)')},
        {'id': 'ui-http', 'src': {'fr': 'Reverse proxy (conteneur)', 'en': 'Reverse proxy (container)'},
         'dst': CONT, 'port': '8098 → 8080', 'proto': 'TCP', 'required': True,
         'note': _note('conteneur : interface et API en HTTP', 'container: UI and API over HTTP')},
        # sortants vers les cibles
        {'id': 't-443', 'src': APP, 'dst': {'fr': 'vCenter, ESXi, BMC, XCP-ng, switchs, applis', 'en': 'vCenter, ESXi, BMC, XCP-ng, switches, apps'},
         'port': '443', 'proto': 'TCP', 'required': True,
         'note': _note('relevé TLS ; API vCenter, Redfish (iDRAC, iLO, XCC), XenAPI', 'TLS read; vCenter, Redfish (iDRAC, iLO, XCC), XenAPI APIs')},
        {'id': 't-pve', 'src': APP, 'dst': 'Proxmox VE', 'port': '8006', 'proto': 'TCP', 'required': False,
         'note': _note('API Proxmox VE (jeton)', 'Proxmox VE API (token)')},
        {'id': 't-pbs', 'src': APP, 'dst': 'Proxmox Backup Server', 'port': '8007', 'proto': 'TCP', 'required': False},
        {'id': 't-winrm', 'src': APP, 'dst': {'fr': 'Windows, Hyper-V', 'en': 'Windows, Hyper-V'}, 'port': '5986', 'proto': 'TCP',
         'required': False, 'note': 'WinRM HTTPS'},
        {'id': 't-rdp', 'src': APP, 'dst': {'fr': 'Windows, Hyper-V', 'en': 'Windows, Hyper-V'}, 'port': '3389', 'proto': 'TCP',
         'required': False, 'note': _note('certificat RDP', 'RDP certificate')},
        {'id': 't-ldap', 'src': APP, 'dst': {'fr': 'Annuaires', 'en': 'Directories'}, 'port': '636 / 389', 'proto': 'TCP',
         'required': False, 'note': 'LDAPS / LDAP StartTLS'},
        {'id': 't-libvirt', 'src': APP, 'dst': 'KVM / libvirt', 'port': '16514', 'proto': 'TCP', 'required': False,
         'note': 'libvirt TLS'},
        {'id': 't-cockpit', 'src': APP, 'dst': 'Cockpit', 'port': '9090', 'proto': 'TCP', 'required': False},
        {'id': 't-smtp', 'src': APP, 'dst': {'fr': 'Serveurs de messagerie', 'en': 'Mail servers'}, 'port': '25 / 587', 'proto': 'TCP',
         'required': False, 'note': 'SMTP STARTTLS'},
        {'id': 't-autre', 'src': APP, 'dst': CIBLES, 'port': '1-65535', 'proto': 'TCP',
         'required': False, 'hors_schema': True,
         'note': _note('cible « autre service TLS » (IMAP, POP3, FTP, PostgreSQL…)', '"other TLS service" target (IMAP, POP3, FTP, PostgreSQL…)')},
        # renouvellement
        {'id': 'acme', 'src': APP, 'dst': ACME, 'port': '443', 'proto': 'TCP', 'required': False,
         'note': _note('Let\'s Encrypt ou serveur ACME interne', 'Let\'s Encrypt or internal ACME server')},
        {'id': 'dns01', 'src': APP, 'dst': DNS, 'port': '53', 'proto': 'TCP', 'required': False,
         'note': _note('défi dns-01 : mise à jour RFC 2136 signée TSIG', 'dns-01 challenge: TSIG-signed RFC 2136 update')},
        # communs du socle
        {'id': 'smtp', 'src': APP, 'dst': SMTP, 'port': '587 / 465 / 25', 'proto': 'TCP', 'required': False,
         'note': _note('alertes par e-mail', 'e-mail alerts')},
        {'id': 'oidc-nav', 'src': NAV, 'dst': IDP, 'port': '443', 'proto': 'TCP', 'required': False},
        {'id': 'oidc-srv', 'src': APP, 'dst': IDP, 'port': '443', 'proto': 'TCP', 'required': False},
        {'id': 'ad', 'src': APP, 'dst': AD, 'port': '636 / 389', 'proto': 'TCP', 'required': False,
         'note': _note('connexion par l\'AD : LDAPS, ou LDAP + StartTLS', 'AD sign-in: LDAPS, or LDAP + StartTLS')},
        {'id': 'appbackup-smb', 'src': APP, 'dst': NAS, 'port': '445', 'proto': 'TCP', 'required': False,
         'note': _note('sauvegarde de l\'application vers un partage SMB 2/3', 'application backup to an SMB 2/3 share')},
        {'id': 'appbackup-nfs', 'src': APP, 'dst': NAS, 'port': '111 / 2049 + mountd', 'proto': 'TCP', 'required': False,
         'note': _note('sauvegarde vers un export NFS v3', 'backup to an NFS v3 export')},
        {'id': 'appbackup-sftp', 'src': APP, 'dst': NAS, 'port': '22', 'proto': 'TCP', 'required': False,
         'note': _note('sauvegarde vers un serveur SFTP (clé d\'hôte épinglée)', 'backup to an SFTP server (pinned host key)')},
        {'id': 'github', 'src': APP, 'dst': 'github.com / api.github.com', 'port': '443', 'proto': 'TCP', 'required': False,
         'note': _note('mises à jour (images signées de l\'appliance)', 'updates (signed appliance images)')},
        {'id': 'securite', 'src': APP, 'dst': 'security-tracker.debian.org, api.osv.dev', 'port': '443', 'proto': 'TCP',
         'required': False, 'note': _note('suivi des vulnérabilités', 'vulnerability tracking')},
        {'id': 'ntp', 'src': APP, 'dst': {'fr': 'Serveurs NTP', 'en': 'NTP servers'}, 'port': '123', 'proto': 'UDP',
         'required': False, 'note': _note('appliance', 'appliance')},
        {'id': 'dns', 'src': APP, 'dst': {'fr': 'Serveurs DNS', 'en': 'DNS servers'}, 'port': '53', 'proto': 'UDP',
         'required': True, 'note': _note('résolution des noms des cibles', 'target name resolution')},
        {'id': 'syslog', 'src': APP, 'dst': {'fr': 'Serveur syslog', 'en': 'Syslog server'}, 'port': '514', 'proto': 'UDP',
         'required': False, 'note': _note('renvoi des journaux (option)', 'log forwarding (option)')},
    ],
    'notes': [
        {'fr': "Aucun agent sur les cibles : kertivo se connecte à elles. Le port 80 n'est utile qu'au défi ACME http-01 "
               "(le serveur ACME doit joindre http://<nom>/.well-known/acme-challenge/ du nom à certifier, redirigé vers "
               "kertivo) ; avec dns-01 il peut rester fermé.",
         'en': 'No agent on the targets: kertivo connects to them. Port 80 is only used by the ACME http-01 challenge '
               '(the ACME server must reach http://<name>/.well-known/acme-challenge/ of the name to certify, forwarded '
               'to kertivo); with dns-01 it can stay closed.'},
        {'fr': "Derrière un portail SSO, laissez passer sans SSO /pki/* (racine et CRL publiques), "
               "/.well-known/acme-challenge/* et /api/v1/health.",
         'en': 'Behind an SSO portal, let /pki/* (public root and CRL), /.well-known/acme-challenge/* and '
               '/api/v1/health through without SSO.'},
        {'fr': "Appliance immuable : seuls 443/TCP et 80/TCP sont ouverts (ping et réponse DHCP en plus) ; SSH fermé d'usine (accès système). "
               "Le service écoute sur 8443 et 8081, joignables seulement au travers de la redirection du pare-feu.",
         'en': 'Immutable appliance: only 443/TCP and 80/TCP are open (plus ping and DHCP replies); SSH closed by default (system access). The service '
               'listens on 8443 and 8081, reachable only through the firewall redirection.'},
    ],
    'deployments': [
        {'id': 'appliance', 'title': {'fr': 'Appliance immuable (.ova ou .iso)', 'en': 'Immutable appliance (.ova or .iso)'},
         'desc': {'fr': 'VM sur VMware, Proxmox, Hyper-V, XCP-ng ou KVM, ou serveur physique : interface en HTTPS sur 443, '
                        'défi http-01 sur 80, connexions sortantes vers les cibles et les services.',
                  'en': 'VM on VMware, Proxmox, Hyper-V, XCP-ng or KVM, or physical server: UI over HTTPS on 443, '
                        'http-01 challenge on 80, outbound connections to targets and services.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur', 'label': NAV, 'sub': ['192.0.2.50']},
             {'id': 'clients', 'col': 0, 'row': 2, 'rows': 2, 'icon': 'poste', 'label': {'fr': 'Clients', 'en': 'Clients'},
              'sub': [{'fr': 'racine, CRL', 'en': 'root, CRL'}]},
             {'id': 'acme', 'col': 0, 'row': 4, 'rows': 2, 'icon': 'internet', 'label': 'ACME',
              'sub': [{'fr': 'http-01, commandes', 'en': 'http-01, orders'}]},
             {'id': 'dnsp', 'col': 0, 'row': 6, 'rows': 2, 'icon': 'dns', 'label': {'fr': 'DNS primaire', 'en': 'Primary DNS'}, 'sub': ['RFC 2136']},
             {'id': 'dns', 'col': 0, 'row': 8, 'rows': 2, 'icon': 'dns', 'label': 'DNS', 'sub': ['192.0.2.53']},
             {'id': 'ntp', 'col': 0, 'row': 10, 'rows': 2, 'icon': 'horloge', 'label': 'NTP', 'sub': ['ntp.example.com']},
             {'id': 'smtp', 'col': 0, 'row': 12, 'rows': 2, 'icon': 'mail', 'label': 'SMTP', 'sub': [{'fr': 'alertes', 'en': 'alerts'}]},
             {'id': 'idp', 'col': 0, 'row': 14, 'rows': 2, 'icon': 'annuaire', 'label': 'OIDC, AD', 'sub': [{'fr': 'connexion', 'en': 'sign-in'}]},
             {'id': 'nas', 'col': 0, 'row': 16, 'rows': 2, 'icon': 'stockage', 'label': 'NAS', 'sub': ['SMB, NFS, SFTP']},
             {'id': 'gh', 'col': 0, 'row': 18, 'rows': 2, 'icon': 'github', 'label': 'GitHub', 'sub': [{'fr': 'mises à jour', 'en': 'updates'}]},
             {'id': 'sec', 'col': 0, 'row': 20, 'rows': 2, 'icon': 'internet', 'label': 'Debian, OSV', 'sub': [{'fr': 'vulnérabilités', 'en': 'vulnerabilities'}]},
             {'id': 'slog', 'col': 0, 'row': 22, 'rows': 2, 'icon': 'journal', 'label': 'Syslog', 'sub': [{'fr': 'option', 'en': 'optional'}]},
             {'id': 'k', 'col': 1, 'row': 0, 'rows': 24, 'icon': 'self', 'label': 'kertivo',
              'sub': [{'fr': 'appliance immuable', 'en': 'immutable appliance'}, '198.51.100.30']},
             {'id': 'vmw', 'col': 2, 'row': 0, 'rows': 3, 'icon': 'vmware', 'label': 'vCenter / ESXi', 'sub': ['443']},
             {'id': 'bmc', 'col': 2, 'row': 3, 'rows': 3, 'icon': 'bmc', 'label': 'BMC', 'sub': ['iDRAC, iLO, XCC']},
             {'id': 'pve', 'col': 2, 'row': 6, 'rows': 3, 'icon': 'proxmox', 'label': 'Proxmox', 'sub': ['VE, Backup Server']},
             {'id': 'win', 'col': 2, 'row': 9, 'rows': 3, 'icon': 'serveur', 'label': 'Windows', 'sub': ['WinRM, RDP']},
             {'id': 'kvm', 'col': 2, 'row': 12, 'rows': 3, 'icon': 'hyperviseur', 'label': 'KVM, XCP-ng', 'sub': ['libvirt, Cockpit, XAPI']},
             {'id': 'net', 'col': 2, 'row': 15, 'rows': 3, 'icon': 'reseau', 'label': {'fr': 'Switchs, applis', 'en': 'Switches, apps'}, 'sub': ['HTTPS']},
             {'id': 'ldap', 'col': 2, 'row': 18, 'rows': 3, 'icon': 'annuaire', 'label': {'fr': 'Annuaires', 'en': 'Directories'}, 'sub': ['LDAPS, StartTLS']},
             {'id': 'mx', 'col': 2, 'row': 21, 'rows': 3, 'icon': 'mail', 'label': {'fr': 'Messagerie', 'en': 'Mail'}, 'sub': ['STARTTLS']},
         ],
         'links': [
             {'from': 'nav', 'to': 'k', 'port': '443', 'proto': 'tcp', 'flow': 'ui'},
             {'from': 'nav', 'to': 'k', 'port': '22', 'proto': 'tcp', 'flow': 'acces-ssh'},
             {'from': 'clients', 'to': 'k', 'port': '443', 'proto': 'tcp', 'flow': 'pki'},
             {'from': 'acme', 'to': 'k', 'port': '80', 'proto': 'tcp', 'flow': 'http01'},
             {'from': 'k', 'to': 'vmw', 'port': '443', 'proto': 'tcp', 'flow': 't-443'},
             {'from': 'k', 'to': 'bmc', 'port': '443', 'proto': 'tcp', 'flow': 't-443'},
             {'from': 'k', 'to': 'pve', 'port': '8006', 'proto': 'tcp', 'flow': 't-pve'},
             {'from': 'k', 'to': 'pve', 'port': '8007', 'proto': 'tcp', 'flow': 't-pbs'},
             {'from': 'k', 'to': 'win', 'port': '5986', 'proto': 'tcp', 'flow': 't-winrm'},
             {'from': 'k', 'to': 'win', 'port': '3389', 'proto': 'tcp', 'flow': 't-rdp'},
             {'from': 'k', 'to': 'kvm', 'port': '16514', 'proto': 'tcp', 'flow': 't-libvirt'},
             {'from': 'k', 'to': 'kvm', 'port': '9090', 'proto': 'tcp', 'flow': 't-cockpit'},
             {'from': 'k', 'to': 'net', 'port': '443', 'proto': 'tcp', 'flow': 't-443'},
             {'from': 'k', 'to': 'ldap', 'port': '636', 'proto': 'tcp', 'flow': 't-ldap'},
             {'from': 'k', 'to': 'mx', 'port': '587', 'proto': 'tcp', 'flow': 't-smtp'},
             {'from': 'k', 'to': 'acme', 'port': '443', 'proto': 'tcp', 'flow': 'acme'},
             {'from': 'k', 'to': 'dnsp', 'port': '53', 'proto': 'tcp', 'flow': 'dns01'},
             {'from': 'k', 'to': 'dns', 'port': '53', 'proto': 'udp', 'flow': 'dns'},
             {'from': 'k', 'to': 'ntp', 'port': '123', 'proto': 'udp', 'flow': 'ntp'},
             {'from': 'k', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
             {'from': 'k', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-srv'},
             {'from': 'k', 'to': 'idp', 'port': '636', 'proto': 'tcp', 'flow': 'ad'},
             {'from': 'k', 'to': 'nas', 'port': '445', 'proto': 'tcp', 'flow': 'appbackup-smb'},
             {'from': 'k', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'flow': 'github'},
             {'from': 'k', 'to': 'sec', 'port': '443', 'proto': 'tcp', 'flow': 'securite'},
             {'from': 'k', 'to': 'slog', 'port': '514', 'proto': 'udp', 'flow': 'syslog'},
         ]},
        {'id': 'conteneur', 'title': {'fr': 'Conteneur Docker derrière un reverse proxy TLS', 'en': 'Docker container behind a TLS reverse proxy'},
         'desc': {'fr': 'Interface par le proxy (SSO possible) ; port 80 publié vers 8081 pour le défi http-01 ; mêmes '
                        'connexions sortantes que l\'appliance.',
                  'en': 'UI through the proxy (SSO possible); port 80 published to 8081 for the http-01 challenge; '
                        'same outbound connections as the appliance.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 8, 'icon': 'navigateur', 'label': NAV},
             {'id': 'idp', 'col': 1, 'row': 6, 'rows': 2, 'icon': 'keycloak', 'label': 'OIDC', 'sub': ['Keycloak…']},
             {'id': 'acme', 'col': 0, 'row': 9, 'rows': 2, 'icon': 'internet', 'label': 'ACME', 'sub': ['http-01']},
             {'id': 'proxy', 'col': 1, 'row': 0, 'rows': 5, 'icon': 'reseau', 'label': 'Proxy', 'sub': ['TLS, SSO']},
             {'id': 'k', 'col': 2, 'row': 0, 'rows': 12, 'icon': 'self', 'label': 'kertivo',
              'sub': ['8080, 8081', {'fr': 'hôte : 8098, 80', 'en': 'host: 8098, 80'}]},
             {'id': 'cibles', 'col': 3, 'row': 0, 'rows': 3, 'icon': 'serveur', 'label': CIBLES,
              'sub': ['443, 8006, 5986…']},
             {'id': 'acme2', 'col': 3, 'row': 3, 'rows': 2, 'icon': 'internet', 'label': 'ACME', 'sub': [{'fr': 'annuaire', 'en': 'directory'}]},
             {'id': 'dnsp', 'col': 3, 'row': 5, 'rows': 2, 'icon': 'dns', 'label': {'fr': 'DNS primaire', 'en': 'Primary DNS'}, 'sub': ['RFC 2136']},
             {'id': 'smtp', 'col': 3, 'row': 7, 'rows': 2, 'icon': 'mail', 'label': 'SMTP', 'sub': [{'fr': 'alertes', 'en': 'alerts'}]},
             {'id': 'nas', 'col': 3, 'row': 9, 'rows': 2, 'icon': 'stockage', 'label': 'NAS', 'sub': ['SMB, NFS, SFTP']},
         ],
         'zones': [{'label': {'fr': 'Hôte Docker', 'en': 'Docker host'}, 'nodes': ['k']}],
         'links': [
             {'from': 'nav', 'to': 'proxy', 'port': '443', 'proto': 'tcp', 'flow': 'ui'},
             {'from': 'nav', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-nav'},
             {'from': 'proxy', 'to': 'k', 'port': '8098', 'proto': 'tcp', 'flow': 'ui-http'},
             {'from': 'acme', 'to': 'k', 'port': '80', 'proto': 'tcp', 'flow': 'http01'},
             {'from': 'k', 'to': 'cibles', 'port': '443', 'proto': 'tcp', 'flow': 't-443'},
             {'from': 'k', 'to': 'acme2', 'port': '443', 'proto': 'tcp', 'flow': 'acme'},
             {'from': 'k', 'to': 'dnsp', 'port': '53', 'proto': 'tcp', 'flow': 'dns01'},
             {'from': 'k', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
             {'from': 'k', 'to': 'nas', 'port': '2049', 'proto': 'tcp', 'flow': 'appbackup-nfs'},
             {'from': 'k', 'to': 'nas', 'port': '22', 'proto': 'tcp', 'flow': 'appbackup-sftp'},
         ]},
    ],
}
