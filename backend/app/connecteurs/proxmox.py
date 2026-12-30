# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteurs Proxmox VE (type `proxmox`) et Proxmox Backup Server (type `pbs`) : même API de certificats.

Sources consultées le 2026-12-28 :
- schéma officiel de l'API PVE : https://pve.proxmox.com/pve-docs/api-viewer/ (données
  https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js) :
  GET /api2/json/nodes → [{node, status (online|offline|unknown), ssl_fingerprint…}] ;
  GET /api2/json/nodes/{node}/certificates/info → [{filename, fingerprint (AA:BB:…), issuer, subject, notbefore,
  notafter, pem, san, public-key-type, public-key-bits}] ;
  POST /api2/json/nodes/{node}/certificates/custom {certificates (PEM, chaîne), key (PEM, facultatif), force,
  restart (redémarre pveproxy)} → info du certificat installé ; droit Sys.Modify sur /nodes/{node}/certificates ;
  POST /api2/json/access/ticket {username, password} → {ticket, CSRFPreventionToken} ;
- authentification PVE : https://pve.proxmox.com/wiki/Proxmox_VE_API (jeton :
  `Authorization: PVEAPIToken=USER@REALM!TOKENID=UUID` ; ticket : cookie `PVEAuthCookie`, et en-tête
  `CSRFPreventionToken` exigé pour toute écriture POST/PUT/DELETE) ;
- schéma officiel de l'API PBS : https://pbs.proxmox.com/docs/api-viewer/ (données
  https://pbs.proxmox.com/docs/api-viewer/apidoc.js) : mêmes chemins /nodes/{node}/certificates/info et /custom,
  mêmes champs ; `node` = nom du nœud « ou 'localhost' » ; GET /nodes ne renvoie rien d'utile (« only for
  compatibility ») : le nœud interrogé est `localhost` ; `restart` est ignoré (le proxy recharge seul) ;
- authentification PBS : https://pbs.proxmox.com/docs/user-management.html (« Authorization HTTP header with method
  PBSAPIToken to the value TOKENID:TOKENSECRET »).

Non vérifié : la forme exacte `PBSAPIToken=TOKENID:SECRET` (la doc décrit la méthode et la valeur, pas le séparateur
entre les deux ; `=` est celui des clients officiels connus) ; le nom du cookie de ticket PBS (`PBSAuthCookie`) n'est
pas dans le schéma, il vient de la doc de l'interface web ; pveproxy sert `pveproxy-ssl.pem` s'il existe, sinon
`pve-ssl.pem` (comportement documenté dans le guide d'administration « Certificate Management », non relu ici).

Emplacements : `pve:<nœud>:<fichier>` / `pbs:<nœud>:<fichier>` (ex. `pve:nœud1:pveproxy-ssl.pem`,
`pbs:localhost:proxy.pem`). Déployables : le certificat servi par l'interface (`pveproxy-ssl.pem`, ou `pve-ssl.pem`
quand aucun certificat personnalisé n'existe — le déploiement crée alors `pveproxy-ssl.pem` qui le remplace pour
l'interface ; `pve-ssl.pem`, signé par l'autorité du cluster, reste utilisé entre nœuds) ; PBS : `proxy.pem`.
`pve-root-ca.pem` (autorité du cluster) n'est pas déployable.

Secret : {jeton_id: "USER@REALM!TOKENID", jeton: "SECRET"} (recommandé), ou {jeton: "USER@REALM!TOKENID=SECRET"}
(PVE) / {jeton: "USER@REALM!TOKENID:SECRET"} (PBS), ou {utilisateur: "USER@REALM", mot_de_passe} (ticket)."""
from __future__ import annotations

import re
from urllib.parse import quote

from . import Connecteur, ErreurConnecteur, Trouve, enregistrer
from ._commun import Session, certificats_pem, empreinte_pem, erreur, liste_bornee, nettoyer, verifier_entrees

_NOEUD = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$")
_FICHIER = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")
_JETON_ID = re.compile(r"^[^\s:!=@]{1,64}@[A-Za-z0-9][A-Za-z0-9._\-]{0,31}![A-Za-z][A-Za-z0-9._\-]{0,63}$")
_JETON_SECRET = re.compile(r"^[A-Za-z0-9\-]{8,128}$")


class _Proxmox(Connecteur):
    prefixe = ""
    produit = ""
    entete_jeton = ""
    separateur_jeton = ""
    cookie = ""
    deployables_ui: tuple[str, ...] = ()
    deploiement = True

    # --- authentification -------------------------------------------------------------------------------------
    def _jeton(self) -> tuple[str, str] | None:
        jid, sec = self.secret.get("jeton_id"), self.secret.get("jeton")
        if not sec:
            return None
        if not jid:
            if self.separateur_jeton not in sec:
                raise erreur(self.type, "auth_refusee", f"jeton {self.produit} mal formé (USER@REALM!ID et secret)")
            jid, sec = sec.rsplit(self.separateur_jeton, 1)
        if not _JETON_ID.match(jid) or not _JETON_SECRET.match(sec):
            raise erreur(self.type, "auth_refusee", f"jeton {self.produit} mal formé (USER@REALM!ID et secret)")
        return jid, sec

    def _ouvrir(self) -> Session:
        j = self._jeton()
        if j:
            s = Session(self, secrets=j)
            s.entetes["Authorization"] = f"{self.entete_jeton}={j[0]}{self.separateur_jeton}{j[1]}"
            s.par_jeton = True
            return s
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(self.type, "auth_refusee", f"identifiants {self.produit} manquants (jeton d'API conseillé)")
        s = Session(self, secrets=(u, p))
        s.par_jeton = False
        try:
            r = s.requete("POST", "/api2/json/access/ticket", data={"username": u, "password": p})
            if r.code in (401, 403):
                raise erreur(self.type, "auth_refusee", f"{self.produit} a refusé les identifiants")
            if r.code != 200:
                raise erreur(self.type, "reponse_invalide", f"ouverture de session : code HTTP {r.code}")
            d = self._donnees(r, "ouverture de session")
            ticket = d.get("ticket") if isinstance(d, dict) else None
            csrf = d.get("CSRFPreventionToken") if isinstance(d, dict) else None
            if not isinstance(ticket, str) or not isinstance(csrf, str) or not ticket or not csrf \
                    or len(ticket) > 4096 or len(csrf) > 512 or any(c in ticket + csrf for c in "\r\n;"):
                raise erreur(self.type, "reponse_invalide", "ouverture de session : ticket absent ou invalide")
            s.secrets = (u, p, ticket, csrf)
            s.entetes["Cookie"] = f"{self.cookie}={ticket}"
            s.csrf = csrf
        except Exception:
            s.fermer()
            raise
        return s

    def _donnees(self, r, quoi: str):
        j = r.json(quoi)
        if not isinstance(j, dict) or "data" not in j:
            raise erreur(self.type, "reponse_invalide", f"{quoi} : enveloppe {{data}} attendue")
        return j["data"]

    def _get(self, s: Session, chemin: str, quoi: str):
        r = s.requete("GET", chemin)
        if r.code == 401:
            raise erreur(self.type, "auth_refusee", f"{quoi} : authentification refusée")
        if r.code == 403:
            raise erreur(self.type, "auth_refusee", f"{quoi} : droits insuffisants (Sys.Audit nécessaire)")
        if r.code != 200:
            raise erreur(self.type, "reponse_invalide", f"{quoi} : code HTTP {r.code}")
        return self._donnees(r, quoi)

    # --- inventaire -------------------------------------------------------------------------------------------
    def _noeuds(self, s: Session) -> list[str]:
        raise NotImplementedError

    def _inventaire(self, s: Session) -> list[Trouve]:
        trouves: list[Trouve] = []
        for noeud in self._noeuds(s):
            infos = liste_bornee(self.type, self._get(
                s, f"/api2/json/nodes/{quote(noeud, safe='')}/certificates/info", f"certificats du nœud {noeud}"),
                f"certificats du nœud {noeud}")
            fichiers = []
            for i in infos:
                if not isinstance(i, dict):
                    raise erreur(self.type, "reponse_invalide", f"certificats du nœud {noeud} : objet attendu")
                f = i.get("filename")
                if not isinstance(f, str) or not _FICHIER.match(f):
                    raise erreur(self.type, "reponse_invalide", f"nœud {noeud} : nom de fichier invalide")
                try:
                    pems = certificats_pem(i.get("pem"))
                except ValueError as e:
                    raise erreur(self.type, "reponse_invalide", f"certificat {f} du nœud {noeud} : {e}") from None
                fichiers.append((f, pems))
            noms = {f for f, _ in fichiers}
            servi = next((f for f in self.deployables_ui if f in noms), None)
            for f, pems in fichiers:
                deployable = f == servi
                extra = {"noeud": noeud, "fichier": f}
                if deployable and f != self.deployables_ui[0]:
                    extra["note"] = (f"le déploiement crée {self.deployables_ui[0]}, qui remplace {f} pour l'interface")
                trouves.append(Trouve(f"{self.prefixe}:{noeud}:{f}", f"{self.produit} {noeud} — {f}", pems,
                                      deployable=deployable, service="https" if deployable else "proxmox",
                                      extra=extra))
        return trouves

    def inventaire(self) -> list[Trouve]:
        with self._ouvrir() as s:
            return self._inventaire(s)

    # --- déploiement ------------------------------------------------------------------------------------------
    def deployer(self, emplacement: str, cert_pem: str, cle_pem: str, chaine_pem: list[str]) -> str:
        feuille, chaine, _cle = verifier_entrees(self.type, cert_pem, cle_pem, chaine_pem, cle_exigee=False)
        with self._ouvrir() as s:
            connus = {t.emplacement: t for t in self._inventaire(s)}
            if emplacement not in connus:
                raise erreur(self.type, "emplacement_inconnu",
                             f"emplacement absent de l'inventaire : {nettoyer(emplacement)}")
            t = connus[emplacement]
            if not t.deployable:
                raise erreur(self.type, "emplacement_non_deployable",
                             f"{t.extra['fichier']} ne se remplace pas par l'API (seul le certificat de l'interface)")
            noeud = t.extra["noeud"]
            corps = {"certificates": feuille + "".join(chaine), "force": "1", "restart": "1"}
            if cle_pem:
                corps["key"] = cle_pem
            entetes = {} if s.par_jeton else {"CSRFPreventionToken": s.csrf}
            r = s.requete("POST", f"/api2/json/nodes/{quote(noeud, safe='')}/certificates/custom", data=corps,
                          entetes=entetes)
            if r.code == 401:
                raise erreur(self.type, "auth_refusee", "installation refusée : authentification refusée")
            if r.code == 403:
                raise erreur(self.type, "auth_refusee", "installation refusée : droit Sys.Modify nécessaire")
            if r.code != 200:
                raise erreur(self.type, "deploiement_refuse",
                             f"{self.produit} a refusé le certificat (code HTTP {r.code})"
                             f"{self._motif(r, s.secrets)}")
            d = self._donnees(r, "installation du certificat")
            if isinstance(d, list) and d:          # PBS renvoie une liste d'infos, PVE un objet
                d = d[0]
            fp = d.get("fingerprint") if isinstance(d, dict) else None
            if isinstance(fp, str) and fp.replace(":", "").lower() != empreinte_pem(feuille):
                raise erreur(self.type, "reponse_invalide",
                             "le certificat annoncé comme installé n'est pas celui qui a été envoyé")
            return f"certificat installé sur le nœud {noeud} ({self.produit}) ; le proxy web redémarre"

    @staticmethod
    def _motif(r, secrets) -> str:
        try:
            j = r.json()
        except ErreurConnecteur:
            return ""
        if not isinstance(j, dict):
            return ""
        morceaux = []
        if isinstance(j.get("message"), str):
            morceaux.append(j["message"])
        if isinstance(j.get("errors"), dict):
            morceaux += [f"{k} : {v}" for k, v in list(j["errors"].items())[:5] if isinstance(v, str)]
        m = nettoyer(" ; ".join(morceaux), secrets)
        return f" : {m}" if m else ""


@enregistrer
class ProxmoxVE(_Proxmox):
    type = "proxmox"
    libelle = "Proxmox VE"
    port_defaut = 8006
    prefixe = "pve"
    produit = "Proxmox VE"
    entete_jeton = "PVEAPIToken"
    separateur_jeton = "="
    cookie = "PVEAuthCookie"
    deployables_ui = ("pveproxy-ssl.pem", "pve-ssl.pem")

    def _noeuds(self, s: Session) -> list[str]:
        noeuds = []
        for n in liste_bornee(self.type, self._get(s, "/api2/json/nodes", "liste des nœuds"), "liste des nœuds"):
            nom = n.get("node") if isinstance(n, dict) else None
            if not isinstance(nom, str) or not _NOEUD.match(nom):
                raise erreur(self.type, "reponse_invalide", "liste des nœuds : nom de nœud invalide")
            if n.get("status") == "offline":
                continue                     # injoignable par le cluster : la sonde TLS du cœur le couvre
            noeuds.append(nom)
        return noeuds


@enregistrer
class ProxmoxBackup(_Proxmox):
    type = "pbs"
    libelle = "Proxmox Backup Server"
    port_defaut = 8007
    prefixe = "pbs"
    produit = "Proxmox Backup Server"
    entete_jeton = "PBSAPIToken"
    separateur_jeton = ":"
    cookie = "PBSAuthCookie"
    deployables_ui = ("proxy.pem",)

    def _noeuds(self, s: Session) -> list[str]:
        return ["localhost"]
