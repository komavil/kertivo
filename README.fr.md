<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kertivo-logo-sombre.svg">
    <img alt="kertivo" src="docs/logo/kertivo-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Tous vos certificats au même endroit**, avec alerte avant expiration et renouvellement.
Version 0.0.1-alpha. *[English](README.md)*

| Tableau de bord | Certificats |
|---|---|
| ![Tableau de bord](docs/images/dashboard-fr-dark.png) | ![Certificats](docs/images/certificates-fr-dark.png) |

## Installation

[Dernière version](https://github.com/komavil/kertivo/releases)

| Système | Fichier |
|---|---|
| VMware | `kertivo-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, serveur | `kertivo-<version>-amd64.iso` |
| Clé USB, sans installation | `kertivo-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kertivo` |

```sh
git clone https://github.com/komavil/kertivo && cd kertivo/deploiement && cp .env.exemple .env && docker compose up -d
```

## Fonctions

- **Inventaire** des certificats
- **Contrôles** : expiré, clé faible, mauvais nom
- **Alertes** par e-mail
- **Autorité interne**
- **ACME**
- **Renouvellement** automatique
- **Export** CSV
- **Connexion** : comptes locaux, double authentification, Active Directory, Keycloak
- **Sauvegarde** chiffrée, à la main ou planifiée
- **Mises à jour** depuis l'interface
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Compatible avec

- **Installation du certificat** : VMware vCenter, Proxmox VE, Proxmox Backup Server, XCP-ng, iDRAC, iLO, XCC
- **Lecture** : ESXi, Windows, KVM, switchs, sites HTTPS, annuaires, messagerie

Essayé en simulation seulement, pas encore sur de vrais équipements.

## Documentation

[Ports réseau](docs/ports.md) · [Construction](docs/building.md) · [Versions](CHANGELOG.md)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code.

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
