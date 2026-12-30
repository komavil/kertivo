# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur XCP-ng / XenServer (XenAPI en JSON-RPC).

Sources consultées le 2026-12-28 :
- protocole : https://github.com/xapi-project/xen-api/blob/master/doc/content/xen-api/wire-protocol.md
  (JSON-RPC 1.0 et 2.0 reconnus ; requête {jsonrpc: "2.0", method, params: [session, …], id non nul} ; réponse
  {result} ou {error: {code (inutilisé), message = code d'erreur XenAPI, data = paramètres}} ; en 1.0 `error` est
  une liste [code, paramètres…]) ; point d'entrée : suffixe `/jsonrpc`
  (https://docs.xenserver.com/en-us/xenserver/developer/sdk-guide/using) ;
- session : `session.login_with_password(uname, pwd, version, originator)` → référence de session
  (https://xapi-project.github.io/xen-api/wire-protocol.html), `session.logout(session)` ;
- hôtes : https://xapi-project.github.io/xen-api/classes/host.html — `host.get_all`, `host.get_record` (uuid,
  name_label, hostname, address, certificates), `host.get_server_certificate(session, host)` → PEM du certificat TLS
  installé (tous rôles RBAC), `host.install_server_certificate(session, host, certificate, private_key,
  certificate_chain)` (PEM ; clé non chiffrée en PKCS#8 ; rôle pool-admin ; Citrix Hypervisor 8.2 et suivants) ;
- certificats : https://xapi-project.github.io/xen-api/classes/certificate.html — classe Certificate (8.2+) :
  type (ca | host | host_internal | pinned), not_before, not_after, fingerprint_sha256 (XAPI 24.20.0, sinon
  `fingerprint`), host. Elle ne contient PAS le PEM : le PEM vient de host.get_server_certificate, la classe
  Certificate ne sert qu'à compléter `extra` (ignorée si absente).

Non vérifié : la valeur attendue de `version` à la connexion (« 1.0 » envoyé ; la doc ne fixe pas de valeur) ; le
redémarrage du service TLS après install_server_certificate (la connexion peut être coupée : la fermeture de
session est alors ignorée).

Connexion à un membre du pool (non maître) : XenAPI répond HOST_IS_SLAVE avec l'adresse du maître ; l'erreur
`connecteur.xapi.hote_esclave` invite à viser le maître (aucune redirection automatique).

Emplacements : `xapi:<uuid de l'hôte>` (certificat TLS de l'hôte, déployable ; un par hôte du pool).
Secret : {utilisateur, mot_de_passe}."""
from __future__ import annotations

import itertools
import re

from . import Connecteur, Trouve, enregistrer
from ._commun import Session, certificats_pem, cle_pkcs8, erreur, liste_bornee, nettoyer, verifier_entrees

T = "xapi"
_REF = re.compile(r"^OpaqueRef:[A-Za-z0-9\-]{1,64}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class ErreurXapi(Exception):
    def __init__(self, code: str, params: list):
        super().__init__(code)
        self.code, self.params = code, params


@enregistrer
class XenAPI(Connecteur):
    type = T
    libelle = "XCP-ng / XenServer (XenAPI)"
    port_defaut = 443
    deploiement = True

    # --- JSON-RPC ---------------------------------------------------------------------------------------------
    def _appel(self, s: Session, methode: str, *params):
        r = s.requete("POST", "/jsonrpc", json={"jsonrpc": "2.0", "method": methode, "params": list(params),
                                                "id": next(self._ids)})
        if r.code in (401, 403):
            raise erreur(T, "auth_refusee", f"{methode} : accès refusé (code HTTP {r.code})")
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{methode} : code HTTP {r.code}")
        j = r.json(methode)
        if not isinstance(j, dict):
            raise erreur(T, "reponse_invalide", f"{methode} : objet JSON-RPC attendu")
        e = j.get("error")
        if e is not None:
            if isinstance(e, dict) and isinstance(e.get("message"), str):
                code, data = e["message"], e.get("data")
            elif isinstance(e, list) and e and isinstance(e[0], str):          # JSON-RPC 1.0
                code, data = e[0], e[1:]
            else:
                raise erreur(T, "reponse_invalide", f"{methode} : erreur JSON-RPC illisible")
            data = [x for x in data if isinstance(x, str)][:10] if isinstance(data, list) else []
            raise ErreurXapi(code[:100], data)
        if "result" not in j:
            raise erreur(T, "reponse_invalide", f"{methode} : résultat absent")
        return j["result"]

    def _traduire(self, e: ErreurXapi, s: Session, quoi: str):
        code = nettoyer(e.code)
        if code == "SESSION_AUTHENTICATION_FAILED":
            return erreur(T, "auth_refusee", "XenAPI a refusé les identifiants")
        if code == "HOST_IS_SLAVE":
            maitre = nettoyer(e.params[0], s.secrets)[:255] if e.params else "?"
            return erreur(T, "hote_esclave", f"cet hôte n'est pas le maître du pool : viser le maître ({maitre})")
        if code in ("RBAC_PERMISSION_DENIED", "PERMISSION_DENIED"):
            return erreur(T, "auth_refusee", f"{quoi} : droits insuffisants (rôle pool-admin pour l'installation)")
        return None

    # --- session ----------------------------------------------------------------------------------------------
    def _ouvrir(self) -> Session:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants XenAPI manquants (utilisateur et mot de passe)")
        self._ids = itertools.count(1)
        s = Session(self, secrets=(u, p))
        s.ref = None
        try:
            try:
                ref = self._appel(s, "session.login_with_password", u, p, "1.0", "kertivo")
            except ErreurXapi as e:
                raise self._traduire(e, s, "connexion") or erreur(
                    T, "auth_refusee", f"connexion refusée ({nettoyer(e.code)})") from None
            if not isinstance(ref, str) or not _REF.match(ref):
                raise erreur(T, "reponse_invalide", "connexion : référence de session invalide")
            s.ref = ref
            s.secrets = (u, p, ref)
        except Exception:
            s.fermer()
            raise
        return s

    def _fermer(self, s: Session) -> None:
        try:
            if s.ref:
                self._appel(s, "session.logout", s.ref)
        except Exception:  # noqa: BLE001 - fermeture best-effort (le service TLS peut redémarrer)
            pass
        finally:
            s.fermer()

    def _lire(self, s: Session, methode: str, *params):
        try:
            return self._appel(s, methode, s.ref, *params)
        except ErreurXapi as e:
            raise self._traduire(e, s, methode) or erreur(
                T, "reponse_invalide", f"{methode} : erreur XenAPI {nettoyer(e.code)}") from None

    # --- inventaire -------------------------------------------------------------------------------------------
    def _inventaire(self, s: Session) -> tuple[list[Trouve], dict[str, str]]:
        trouves, refs = [], {}
        for ref in liste_bornee(T, self._lire(s, "host.get_all"), "liste des hôtes"):
            if not isinstance(ref, str) or not _REF.match(ref):
                raise erreur(T, "reponse_invalide", "liste des hôtes : référence invalide")
            rec = self._lire(s, "host.get_record", ref)
            if not isinstance(rec, dict) or not isinstance(rec.get("uuid"), str) or not _UUID.match(rec["uuid"]):
                raise erreur(T, "reponse_invalide", "fiche d'hôte : uuid invalide")
            uuid = rec["uuid"].lower()
            nom = nettoyer(rec.get("name_label") or rec.get("hostname") or uuid)[:120]
            try:
                pems = certificats_pem(self._lire(s, "host.get_server_certificate", ref))
            except ValueError as e:
                raise erreur(T, "reponse_invalide", f"certificat de l'hôte {nom} : {e}") from None
            extra = {"uuid": uuid, "nom": nom, **self._infos_certificat(s, rec.get("certificates"))}
            trouves.append(Trouve(f"xapi:{uuid}", f"XenAPI {nom} — certificat TLS de l'hôte", pems,
                                  deployable=True, service="https", extra=extra))
            refs[f"xapi:{uuid}"] = ref
        return trouves, refs

    def _infos_certificat(self, s: Session, certs) -> dict:
        """Complément facultatif depuis la classe Certificate (dates, empreinte) ; rien si indisponible."""
        if not isinstance(certs, list):
            return {}
        for c in certs[:50]:
            if not isinstance(c, str) or not _REF.match(c):
                continue
            try:
                rec = self._appel(s, "Certificate.get_record", s.ref, c)
            except ErreurXapi:
                return {}
            if isinstance(rec, dict) and rec.get("type") in ("host", None):
                return {k: nettoyer(rec[k])[:100] for k in ("not_after", "fingerprint_sha256", "fingerprint")
                        if isinstance(rec.get(k), str)}
        return {}

    def inventaire(self) -> list[Trouve]:
        s = self._ouvrir()
        try:
            return self._inventaire(s)[0]
        finally:
            self._fermer(s)

    # --- déploiement ------------------------------------------------------------------------------------------
    def deployer(self, emplacement: str, cert_pem: str, cle_pem: str, chaine_pem: list[str]) -> str:
        feuille, chaine, cle = verifier_entrees(T, cert_pem, cle_pem, chaine_pem, cle_exigee=True)
        s = self._ouvrir()
        try:
            trouves, refs = self._inventaire(s)
            if emplacement not in refs:
                raise erreur(T, "emplacement_inconnu", f"emplacement absent de l'inventaire : {nettoyer(emplacement)}")
            try:
                self._appel(s, "host.install_server_certificate", s.ref, refs[emplacement], feuille, cle_pkcs8(cle),
                            "".join(chaine))
            except ErreurXapi as e:
                raise self._traduire(e, s, "installation") or erreur(
                    T, "deploiement_refuse", f"XenAPI a refusé le certificat ({nettoyer(e.code)})") from None
            nom = next(t.extra["nom"] for t in trouves if t.emplacement == emplacement)
            return f"certificat installé sur l'hôte {nom} ; le service TLS de XenAPI redémarre"
        finally:
            self._fermer(s)
