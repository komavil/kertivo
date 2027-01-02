<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kertivo-logo-sombre.svg">
    <img alt="kertivo" src="docs/logo/kertivo-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**All your certificates in one place**, with alerts before expiry and renewal.
Version 0.0.1-alpha. *[Français](README.fr.md)*

| Dashboard | Certificates |
|---|---|
| ![Dashboard](docs/images/dashboard-en-dark.png) | ![Certificates](docs/images/certificates-en-dark.png) |

## Install

[Latest release](https://github.com/komavil/kertivo/releases)

| System | File |
|---|---|
| VMware | `kertivo-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, server | `kertivo-<version>-amd64.iso` |
| USB drive, no installation | `kertivo-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/kertivo` |

```sh
git clone https://github.com/komavil/kertivo && cd kertivo/deploiement && cp .env.exemple .env && docker compose up -d
```

## Features

- **Inventory** of certificates
- **Checks**: expired, weak key, wrong name
- **Alerts** by e-mail
- **Internal authority**
- **ACME**
- **Renewal**, automatic
- **Export** to CSV
- **Sign-in**: local accounts, two-factor codes, Active Directory, Keycloak
- **Backup**, encrypted, by hand or scheduled
- **Updates** from the interface
- **Theme**: light or dark
- **Languages**: English, French

## Works with

- **Certificate installation**: VMware vCenter, Proxmox VE, Proxmox Backup Server, XCP-ng, iDRAC, iLO, XCC
- **Reading**: ESXi, Windows, KVM, switches, HTTPS sites, directories, mail

Tried in simulation only, not yet on real equipment.

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code.

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
