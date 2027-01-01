#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Réglages de l'image de l'appli kertivo, exécutés dans la racine de construction (chroot, socle dessous) par
# build-appli.sh. Usage : configurer-systeme.sh <version>
# Tout ce qui est écrit ici part dans l'image de l'appli : seulement des fichiers à elle. Les fichiers du socle qu'elle
# remplace sont ceux de socle/repris ; nom, fuseau, réseau et /etc/hosts viennent de la configuration signée, appliquée
# à chaque démarrage (kertivo-socle-config). Comptes : sysusers.d/kertivo.conf (service kertivo, uid/gid 973, sans shell ni
# mot de passe).
set -e
V="$1"
chown -R root:root /usr/lib/kertivo /usr/lib/kertivo-socle /etc/nftables.conf
chmod -R u=rwX,go=rX /usr/lib/kertivo /usr/lib/kertivo-socle
chmod 644 /etc/nftables.conf
systemd-sysusers /usr/lib/sysusers.d/kertivo.conf
# état de l'appli (persistant : disque de données, SOCLE_PERSISTE) ; droits remis à chaque démarrage par kertivo-premier
mkdir -p /etc/kertivo /var/lib/kertivo /var/lib/kertivo-coupure
chmod 700 /etc/kertivo /var/lib/kertivo-coupure
chmod 755 /var/lib/kertivo
# unités communes (service, moteur root, configuration, coupure sur faille) fabriquées par ksocle : la commande rend celles à activer
UNITES="$(kertivo-ctl unites /etc/systemd/system)"
systemctl enable $UNITES nftables.service
chown root:root /etc/systemd/system/kertivo*
chmod 644 /etc/systemd/system/kertivo*.service /etc/systemd/system/kertivo*.path /etc/systemd/system/kertivo*.timer
# bannière : /etc/issue minimal, le détail (adresse, empreinte, compte, code de premier accès, secours) est écrit par
# kertivo-premier dans /etc/issue.d/kertivo.issue
# sans numéro de version : /etc n'est pas remplacé par la voie « services », un fichier changé ici l'écarterait à chaque version
printf '\nkertivo \\l\n' > /etc/issue
mkdir -p /etc/issue.d
printf '\nInterface : https://\\4/\n\n' > /etc/issue.d/kertivo.issue
echo "$V" > /usr/lib/kertivo/VERSION
