# SPDX-License-Identifier: AGPL-3.0-or-later
"""Base SQLite de kertivo (<données>/kertivo.sqlite, mode WAL) : cibles, certificats vus, emplacements, historique,
autorités internes et certificats émis, comptes ACME, règles et journal des renouvellements.

Les tables du socle d'administration (comptes, jetons, audit, réglages) sont dans <données>/socle.sqlite (ksocle).
Toutes les requêtes sont paramétrées."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (cle TEXT PRIMARY KEY, valeur TEXT);
CREATE TABLE IF NOT EXISTS cibles (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL,                 -- sonde | vcenter | proxmox | redfish | xapi
  plateforme TEXT NOT NULL,           -- vmware | proxmox | hyperv | xcpng | kvm | bmc | reseau | appli | annuaire | autre
  hote TEXT NOT NULL,
  port INTEGER,
  protocole TEXT NOT NULL DEFAULT 'tls',
  sni TEXT,
  verification TEXT NOT NULL DEFAULT 'epingle',
  empreinte TEXT,                     -- certificat approuvé pour les connexions d'API (mode epingle)
  autorites_pem TEXT,
  secret BLOB,                        -- identifiants chiffrés (coffre)
  options TEXT NOT NULL DEFAULT '{}',
  actif INTEGER NOT NULL DEFAULT 1,
  cree REAL NOT NULL,
  modifie REAL NOT NULL,
  derniere_collecte REAL,
  etat TEXT NOT NULL DEFAULT 'jamais', -- jamais | ok | erreur
  erreur_cle TEXT,
  erreur TEXT
);
CREATE TABLE IF NOT EXISTS certificats (
  empreinte TEXT PRIMARY KEY,
  pem TEXT NOT NULL,
  fiche TEXT NOT NULL,
  fin TEXT NOT NULL,
  premier_vu REAL NOT NULL,
  dernier_vu REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS certificats_fin ON certificats(fin);
CREATE TABLE IF NOT EXISTS emplacements (
  id INTEGER PRIMARY KEY,
  cible_id INTEGER NOT NULL REFERENCES cibles(id) ON DELETE CASCADE,
  emplacement TEXT NOT NULL,
  libelle TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  empreinte TEXT NOT NULL REFERENCES certificats(empreinte),
  chaine TEXT NOT NULL DEFAULT '[]',   -- empreintes de la chaîne présentée (feuille d'abord)
  constats TEXT NOT NULL DEFAULT '[]',
  deployable INTEGER NOT NULL DEFAULT 0,
  present INTEGER NOT NULL DEFAULT 1,  -- vu à la dernière collecte de la cible
  premier_vu REAL NOT NULL,
  dernier_vu REAL NOT NULL,
  change_le REAL,
  UNIQUE (cible_id, emplacement)
);
CREATE TABLE IF NOT EXISTS historique (
  id INTEGER PRIMARY KEY,
  emplacement_id INTEGER NOT NULL REFERENCES emplacements(id) ON DELETE CASCADE,
  date REAL NOT NULL,
  ancienne TEXT,
  nouvelle TEXT NOT NULL,
  origine TEXT NOT NULL                -- collecte | renouvellement | import
);
CREATE TABLE IF NOT EXISTS autorites (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  pem TEXT NOT NULL,
  cle BLOB NOT NULL,
  empreinte TEXT NOT NULL,
  cree REAL NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  crl_numero INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS emis (
  id INTEGER PRIMARY KEY,
  autorite_id INTEGER NOT NULL REFERENCES autorites(id) ON DELETE CASCADE,
  serie TEXT NOT NULL,
  empreinte TEXT NOT NULL,
  sujet TEXT NOT NULL,
  noms TEXT NOT NULL DEFAULT '[]',
  fin TEXT NOT NULL,
  date REAL NOT NULL,
  auteur TEXT NOT NULL DEFAULT '',
  revoque_le REAL,
  raison TEXT,
  UNIQUE (autorite_id, serie)
);
CREATE TABLE IF NOT EXISTS comptes_acme (
  id INTEGER PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  annuaire TEXT NOT NULL,              -- URL du directory ACME (https)
  contact TEXT NOT NULL DEFAULT '',
  cle BLOB NOT NULL,                   -- clé du compte (PEM chiffré)
  kid TEXT,                            -- URL du compte, après création
  autorites_pem TEXT,                  -- autorité du serveur ACME (serveur interne), sinon celles du système
  cree REAL NOT NULL,
  etat TEXT NOT NULL DEFAULT 'nouveau'
);
CREATE TABLE IF NOT EXISTS cles (
  empreinte TEXT PRIMARY KEY,          -- certificat dont c'est la clé
  cle BLOB NOT NULL,
  date REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS regles (
  id INTEGER PRIMARY KEY,
  emplacement_id INTEGER NOT NULL UNIQUE REFERENCES emplacements(id) ON DELETE CASCADE,
  methode TEXT NOT NULL,               -- autorite | acme
  autorite_id INTEGER REFERENCES autorites(id) ON DELETE SET NULL,
  compte_acme_id INTEGER REFERENCES comptes_acme(id) ON DELETE SET NULL,
  defi TEXT NOT NULL DEFAULT 'http-01',
  dns TEXT NOT NULL DEFAULT '{}',      -- dns-01 : serveur, port, zone, nom et algorithme TSIG
  dns_secret BLOB,                     -- secret TSIG chiffré
  noms TEXT NOT NULL,                  -- noms du certificat (le premier = CN)
  sujet TEXT NOT NULL DEFAULT '{}',    -- CSR demandé au BMC : pays, etat, ville, organisation, unite, courriel
  type_cle TEXT NOT NULL DEFAULT 'ec256',
  duree_jours INTEGER NOT NULL DEFAULT 90,
  seuil_jours INTEGER NOT NULL DEFAULT 30,
  deployer INTEGER NOT NULL DEFAULT 1,
  actif INTEGER NOT NULL DEFAULT 1,
  cree REAL NOT NULL,
  modifie REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS renouvellements (
  id INTEGER PRIMARY KEY,
  regle_id INTEGER REFERENCES regles(id) ON DELETE SET NULL,
  emplacement_id INTEGER REFERENCES emplacements(id) ON DELETE SET NULL,
  debut REAL NOT NULL,
  fin REAL,
  etat TEXT NOT NULL,                  -- en_cours | ok | echec
  declencheur TEXT NOT NULL,           -- auto | manuel
  auteur TEXT NOT NULL DEFAULT '',
  etapes TEXT NOT NULL DEFAULT '[]',
  ancienne TEXT,
  nouvelle TEXT,
  erreur_cle TEXT,
  erreur TEXT
);
"""

_verrou = threading.RLock()


def chemin(donnees: Path) -> Path:
    return donnees / "kertivo.sqlite"


class Base:
    def __init__(self, fichier: Path):
        self.fichier = Path(fichier)
        self.fichier.parent.mkdir(parents=True, exist_ok=True)
        with self.connexion() as c:
            c.executescript(SCHEMA)
            c.execute("INSERT OR IGNORE INTO meta (cle, valeur) VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
        try:
            os.chmod(self.fichier, 0o600)
        except OSError:
            pass

    @contextmanager
    def connexion(self):
        c = sqlite3.connect(self.fichier, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=30000")
        try:
            yield c
        finally:
            c.close()

    @contextmanager
    def transaction(self):
        with _verrou, self.connexion() as c:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def lire(self, sql: str, p=()) -> list[dict]:
        with self.connexion() as c:
            return [dict(r) for r in c.execute(sql, p).fetchall()]

    def un(self, sql: str, p=()) -> dict | None:
        r = self.lire(sql, p)
        return r[0] if r else None

    def ecrire(self, sql: str, p=()) -> int:
        with self.transaction() as c:
            cur = c.execute(sql, p)
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount


def maintenant() -> float:
    return time.time()


def j(v) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def dj(v, defaut=None):
    if v is None or v == "":
        return defaut
    try:
        return json.loads(v)
    except ValueError:
        return defaut
