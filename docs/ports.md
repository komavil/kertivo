# kertivo — Ports et flux réseau

kertivo relève les certificats en se connectant aux ports des cibles (TLS seul, sans identifiant) ou à leur API (identifiants chiffrés, envoyés seulement à un équipement dont le certificat est approuvé). Appliance : 443 et 80 seulement ; conteneur : HTTP sur 8080 derrière un reverse proxy TLS.

### Appliance immuable (.ova ou .iso)

VM sur VMware, Proxmox, Hyper-V, XCP-ng ou KVM, ou serveur physique : interface en HTTPS sur 443, défi http-01 sur 80, connexions sortantes vers les cibles et les services.

![Appliance immuable (.ova ou .iso)](images/ports-appliance-fr.svg)

### Conteneur Docker derrière un reverse proxy TLS

Interface par le proxy (SSO possible) ; port 80 publié vers 8081 pour le défi http-01 ; mêmes connexions sortantes que l'appliance.

![Conteneur Docker derrière un reverse proxy TLS](images/ports-conteneur-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste de l'administrateur → kertivo _(optionnel)_ — appliance : accès système, fermé d'usine, ouvert pour une durée | 22 | TCP |
| Navigateur → kertivo — interface et API en HTTPS | 443 | TCP |
| Postes et serveurs clients → kertivo _(optionnel)_ — racine et liste de révocation publiques : /pki/<id>/ca.crt, /pki/<id>/crl | 443 | TCP |
| Serveur ACME → kertivo _(optionnel)_ — seulement pendant un défi http-01 (appliance : vers 8081 ; conteneur : désactivé) | 80 | TCP |
| Reverse proxy (conteneur) → Conteneur kertivo — conteneur : interface et API en HTTP | 8098 → 8080 | TCP |
| kertivo → vCenter, ESXi, BMC, XCP-ng, switchs, applis — relevé TLS ; API vCenter, Redfish (iDRAC, iLO, XCC), XenAPI | 443 | TCP |
| kertivo → Proxmox VE _(optionnel)_ — API Proxmox VE (jeton) | 8006 | TCP |
| kertivo → Proxmox Backup Server _(optionnel)_ | 8007 | TCP |
| kertivo → Windows, Hyper-V _(optionnel)_ — WinRM HTTPS | 5986 | TCP |
| kertivo → Windows, Hyper-V _(optionnel)_ — certificat RDP | 3389 | TCP |
| kertivo → Annuaires _(optionnel)_ — LDAPS / LDAP StartTLS | 636 / 389 | TCP |
| kertivo → KVM / libvirt _(optionnel)_ — libvirt TLS | 16514 | TCP |
| kertivo → Cockpit _(optionnel)_ | 9090 | TCP |
| kertivo → Serveurs de messagerie _(optionnel)_ — SMTP STARTTLS | 25 / 587 | TCP |
| kertivo → Cibles surveillées _(optionnel)_ — cible « autre service TLS » (IMAP, POP3, FTP, PostgreSQL…) | 1-65535 | TCP |
| kertivo → Serveur ACME _(optionnel)_ — Let's Encrypt ou serveur ACME interne | 443 | TCP |
| kertivo → DNS primaire de la zone _(optionnel)_ — défi dns-01 : mise à jour RFC 2136 signée TSIG | 53 | TCP |
| kertivo → Serveur SMTP _(optionnel)_ — alertes par e-mail | 587 / 465 / 25 | TCP |
| Navigateur → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| kertivo → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| kertivo → Contrôleurs AD _(optionnel)_ — connexion par l'AD : LDAPS, ou LDAP + StartTLS | 636 / 389 | TCP |
| kertivo → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde de l'application vers un partage SMB 2/3 | 445 | TCP |
| kertivo → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un export NFS v3 | 111 / 2049 + mountd | TCP |
| kertivo → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un serveur SFTP (clé d'hôte épinglée) | 22 | TCP |
| kertivo → github.com / api.github.com _(optionnel)_ — mises à jour (images signées de l'appliance) | 443 | TCP |
| kertivo → security-tracker.debian.org, api.osv.dev _(optionnel)_ — suivi des vulnérabilités | 443 | TCP |
| kertivo → Serveurs NTP _(optionnel)_ — appliance | 123 | UDP |
| kertivo → Serveurs DNS — résolution des noms des cibles | 53 | UDP |
| kertivo → Serveur syslog _(optionnel)_ — renvoi des journaux (option) | 514 | UDP |

**À savoir**

- Aucun agent sur les cibles : kertivo se connecte à elles. Le port 80 n'est utile qu'au défi ACME http-01 (le serveur ACME doit joindre http://<nom>/.well-known/acme-challenge/ du nom à certifier, redirigé vers kertivo) ; avec dns-01 il peut rester fermé.
- Derrière un portail SSO, laissez passer sans SSO /pki/* (racine et CRL publiques), /.well-known/acme-challenge/* et /api/v1/health.
- Appliance immuable : seuls 443/TCP et 80/TCP sont ouverts (ping et réponse DHCP en plus) ; SSH fermé d'usine (accès système). Le service écoute sur 8443 et 8081, joignables seulement au travers de la redirection du pare-feu.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
