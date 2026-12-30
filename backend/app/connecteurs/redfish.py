# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Redfish (BMC Dell iDRAC, HPE iLO, Lenovo XCC… ; DMTF DSP0266).

Sources consultées le 2026-12-28 :
- schémas DMTF : https://redfish.dmtf.org/schemas/v1/CertificateService.v1_1_0.json (actions
  `#CertificateService.ReplaceCertificate` {CertificateString*, CertificateType*, CertificateUri*, Password} et
  `#CertificateService.GenerateCSR` {CertificateCollection*, CommonName*, AlternativeNames, Country, State, City,
  Organization, OrganizationalUnit, Email, KeyPairAlgorithm, KeyBitLength, KeyCurveId…} → {CSRString,
  CertificateCollection}) ; https://redfish.dmtf.org/schemas/v1/CertificateLocations.v1_0_4.json
  (Links.Certificates[]) ; https://redfish.dmtf.org/schemas/v1/Certificate.v1_9_0.json et Certificate.json
  (CertificateString, CertificateType ∈ PEM | PEMchain | PKCS7 | PKCS12, CertificateUsageTypes, ValidNotAfter…) ;
- sessions : DSP0266 (https://www.dmtf.org/dsp/DSP0266) : POST /redfish/v1/SessionService/Sessions {UserName,
  Password} → en-têtes `X-Auth-Token` et `Location` (session à supprimer par DELETE en fin d'usage) ;
- HPE iLO : https://servermanagementportal.ext.hpe.com/docs/redfishservices/ilos/supplementdocuments/securityservice.md
  — certificat HTTPS hors CertificateService : /redfish/v1/Managers/1/SecurityService/HttpsCert (propriétés
  X509CertificateInformation {Issuer, Subject, ValidNotBefore, ValidNotAfter…} et CertificateSigningRequest, SANS
  le PEM du certificat : il est lu sur la poignée de main TLS de la requête elle-même) ; actions
  `HpeHttpsCert.GenerateCSR` {OrgName, OrgUnit, CommonName, Country, State, City, IncludeIP} (asynchrone : jusqu'à
  10 min, CSR relu ensuite dans CertificateSigningRequest) et `HpeHttpsCert.ImportCertificate` {Certificate} ;
  import d'un certificat AVEC sa clé privée (PEM du certificat puis PEM de la clé dans `Certificate`) à partir
  d'iLO 6 1.30 et en natif sur iLO 7 ; sur iLO 5 la clé reste dans l'iLO (CSR obligatoire) ;
- Lenovo XCC2 : https://pubs.lenovo.com/xcc2-restapi/certmgt_generate_csr_post — GenerateCSR standard, collection
  HTTPS /redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates ; Country, City, CommonName, State et Organization
  y sont obligatoires (à passer dans `sujet`) ;
- Dell iDRAC : CertificateService standard sur iDRAC 9 récent ; Dell propose en plus l'action OEM
  `DelliDRACCardService.ImportSSLCertificate` (non implémentée ici) pour importer un certificat, et une procédure
  d'import « certificat + clé privée » (https://www.dell.com/support/kbdoc/en-us/000120158) dont la forme Redfish
  n'a pas pu être vérifiée.

Renouvellement Redfish standard : ReplaceCertificate n'importe PAS de clé privée (la clé naît dans le BMC par
GenerateCSR). Le parcours est donc : `generer_csr(emplacement, cn, sans, **sujet)` → CSR PEM → signature par
l'autorité → `deployer(emplacement, certificat, "", chaîne)`. Un `deployer` avec clé privée sur un emplacement
standard est refusé (`connecteur.redfish.cle_non_importable`). Seul l'emplacement HPE HttpsCert accepte une clé
(iLO 6 ≥ 1.30, iLO 7). Le type PKCS12 + Password de ReplaceCertificate porterait une clé, mais sa prise en charge par
les BMC n'est pas vérifiée : non utilisé.

Non vérifié : chemins exacts Dell (ex. /redfish/v1/Managers/iDRAC.Embedded.1/NetworkProtocol/HTTPS/Certificates/…)
et champs obligatoires de GenerateCSR chez Dell ; acceptation d'une chaîne (intermédiaires) dans
HpeHttpsCert.ImportCertificate ; type « PEM » accepté avec une chaîne par chaque BMC (option `type_certificat` :
PEM par défaut, PEMchain possible).

Emplacements : `redfish:<@odata.id du certificat>` (ex.
`redfish:/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1`) ;
HPE : `redfish:/redfish/v1/Managers/1/SecurityService/HttpsCert`. Déployables : certificats HTTPS (chemin
…/NetworkProtocol/HTTPS/Certificates/… ou CertificateUsageTypes contenant « Web ») si l'action existe.
Secret : {utilisateur, mot_de_passe}. Options de cible : `auth` = "session" (défaut) | "basic",
`type_certificat` = "PEM" | "PEMchain"."""
from __future__ import annotations

import base64
import re
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import Connecteur, ErreurConnecteur, Trouve, enregistrer
from ._commun import (Session, cle_pkcs8, certificats_pem, erreur, liste_bornee, nettoyer, pem_der,
                      verifier_entrees)

T = "redfish"
SERVICE = "/redfish/v1/CertificateService"
LOCALISATIONS = f"{SERVICE}/CertificateLocations"
REMPLACER = f"{SERVICE}/Actions/CertificateService.ReplaceCertificate"
GENERER = f"{SERVICE}/Actions/CertificateService.GenerateCSR"
HPE = "/redfish/v1/Managers/1/SecurityService/HttpsCert"
_CHEMIN = re.compile(r"^/redfish/v1/[A-Za-z0-9._\-~:@!$&'()*+,;=%/]{1,480}$")
_SUJET = {"pays": "Country", "etat": "State", "ville": "City", "organisation": "Organization",
          "unite": "OrganizationalUnit", "courriel": "Email", "algorithme": "KeyPairAlgorithm",
          "taille_cle": "KeyBitLength", "courbe": "KeyCurveId"}
_SUJET_HPE = {"pays": "Country", "etat": "State", "ville": "City", "organisation": "OrgName", "unite": "OrgUnit"}


def _chemin(v, quoi: str) -> str:
    if not isinstance(v, str) or not _CHEMIN.match(v) or "/../" in v + "/" or "/./" in v + "/":
        raise erreur(T, "reponse_invalide", f"{quoi} : lien Redfish invalide")
    return v.rstrip("/")


def _cible_action(ressource: dict, nom: str, defaut: str | None) -> str | None:
    a = ressource.get("Actions") if isinstance(ressource.get("Actions"), dict) else {}
    x = a.get(nom)
    if isinstance(x, dict) and "target" in x:
        return _chemin(x["target"], f"action {nom}")
    return defaut if x is not None else None


def _message(r, secrets) -> str:
    try:
        j = r.json()
    except ErreurConnecteur:
        return ""
    e = j.get("error") if isinstance(j, dict) else None
    if not isinstance(e, dict):
        return ""
    morceaux = [e["message"]] if isinstance(e.get("message"), str) else []
    infos = e.get("@Message.ExtendedInfo")
    if isinstance(infos, list):
        morceaux += [i["Message"] for i in infos[:5] if isinstance(i, dict) and isinstance(i.get("Message"), str)]
    m = nettoyer(" ; ".join(morceaux), secrets)
    return f" : {m}" if m else ""


@enregistrer
class Redfish(Connecteur):
    type = T
    libelle = "BMC Redfish (iDRAC, iLO, XCC…)"
    port_defaut = 443
    deploiement = True

    @property
    def _options(self) -> dict:
        o = self.cible.get("options")
        return o if isinstance(o, dict) else {}

    # --- session ----------------------------------------------------------------------------------------------
    def _ouvrir(self) -> Session:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants du BMC manquants (utilisateur et mot de passe)")
        s = Session(self, secrets=(u, p))
        s.session_redfish = None
        mode = self._options.get("auth") or "session"
        if mode == "basic":
            s.entetes["Authorization"] = "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()
            return s
        if mode != "session":
            s.fermer()
            raise erreur(T, "cible_invalide", "option auth : « session » ou « basic »")
        try:
            r = s.requete("POST", "/redfish/v1/SessionService/Sessions", json={"UserName": u, "Password": p})
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "le BMC a refusé les identifiants")
            if r.code not in (200, 201):
                raise erreur(T, "reponse_invalide",
                             f"ouverture de session : code HTTP {r.code} (option auth « basic » possible)")
            jeton = r.entetes.get("X-Auth-Token")
            if not jeton or len(jeton) > 1024 or any(c in jeton for c in "\r\n"):
                raise erreur(T, "reponse_invalide", "ouverture de session : X-Auth-Token absent")
            s.secrets = (u, p, jeton)
            s.entetes["X-Auth-Token"] = jeton
            s.session_redfish = self._chemin_session(r.entetes.get("Location"))
        except Exception:
            s.fermer()
            raise
        return s

    def _chemin_session(self, location: str | None) -> str | None:
        """Chemin de la session à supprimer ; une Location vers un autre hôte est ignorée (rien n'y est envoyé)."""
        if not location:
            return None
        u = urlsplit(location)
        if u.netloc and u.netloc.lower() != urlsplit(self.base).netloc.lower():
            return None
        try:
            return _chemin(u.path, "session")
        except ErreurConnecteur:
            return None

    def _fermer(self, s: Session) -> None:
        try:
            if s.session_redfish:
                s.requete("DELETE", s.session_redfish)
        except ErreurConnecteur:
            pass
        finally:
            s.fermer()

    def _get(self, s: Session, chemin: str, quoi: str, absent_ok: bool = False, presente: bool = False):
        r = s.requete("GET", chemin, presente=presente)
        if r.code in (401, 403):
            raise erreur(T, "auth_refusee", f"{quoi} : authentification ou droits refusés (code {r.code})")
        if absent_ok and r.code in (400, 404, 405, 501):
            return None, r
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{quoi} : code HTTP {r.code}")
        j = r.json(quoi)
        if not isinstance(j, dict):
            raise erreur(T, "reponse_invalide", f"{quoi} : objet attendu")
        return j, r

    # --- inventaire -------------------------------------------------------------------------------------------
    def _inventaire(self, s: Session) -> list[Trouve]:
        trouves: list[Trouve] = []
        svc, _ = self._get(s, SERVICE, "service des certificats", absent_ok=True)
        if svc is not None:
            remplacer = _cible_action(svc, "#CertificateService.ReplaceCertificate", REMPLACER)
            generer = _cible_action(svc, "#CertificateService.GenerateCSR", GENERER)
            loc = svc.get("CertificateLocations")
            chemin_loc = _chemin(loc["@odata.id"], "CertificateLocations") if isinstance(loc, dict) and \
                "@odata.id" in loc else LOCALISATIONS
            locs, _ = self._get(s, chemin_loc, "emplacements de certificats", absent_ok=True)
            liens = (locs or {}).get("Links", {}) if isinstance((locs or {}).get("Links", {}), dict) else None
            if liens is None:
                raise erreur(T, "reponse_invalide", "emplacements de certificats : Links invalide")
            for lien in liste_bornee(T, liens.get("Certificates", []), "emplacements de certificats"):
                if not isinstance(lien, dict):
                    raise erreur(T, "reponse_invalide", "emplacements de certificats : lien invalide")
                chemin = _chemin(lien.get("@odata.id"), "certificat")
                c, _ = self._get(s, chemin, f"certificat {chemin}")
                type_c = c.get("CertificateType")
                if type_c not in (None, "PEM", "PEMchain"):
                    continue                     # PKCS7 / PKCS12 : non lus ici
                try:
                    pems = certificats_pem(c.get("CertificateString"))
                except ValueError as e:
                    raise erreur(T, "reponse_invalide", f"certificat {chemin} : {e}") from None
                usages = c.get("CertificateUsageTypes") if isinstance(c.get("CertificateUsageTypes"), list) else []
                https = "/NetworkProtocol/HTTPS/Certificates/" in chemin + "/" or "Web" in usages
                trouves.append(Trouve(f"redfish:{chemin}", f"BMC — {'HTTPS' if https else 'certificat'} {chemin}",
                                      pems, deployable=bool(https and remplacer), service="https" if https else "bmc",
                                      extra={"chemin": chemin, "remplacer": remplacer, "generer_csr": generer,
                                             "collection": chemin.rsplit("/", 1)[0]}))
        if not any(t.service == "https" for t in trouves):
            hpe = self._hpe(s)
            if hpe:
                trouves.append(hpe)
            elif svc is None:
                raise erreur(T, "certificats_absents",
                             "le BMC n'expose ni CertificateService ni le certificat HTTPS HPE (HttpsCert)")
        return trouves

    def _hpe(self, s: Session) -> Trouve | None:
        res, r = self._get(s, HPE, "certificat HTTPS HPE", absent_ok=True, presente=True)
        if res is None:
            return None
        if not r.der_presente:
            raise erreur(T, "reponse_invalide", "certificat HTTPS HPE : certificat présenté illisible")
        importer = _cible_action(res, "#HpeHttpsCert.ImportCertificate",
                                 f"{HPE}/Actions/HpeHttpsCert.ImportCertificate")
        generer = _cible_action(res, "#HpeHttpsCert.GenerateCSR", f"{HPE}/Actions/HpeHttpsCert.GenerateCSR")
        info = res.get("X509CertificateInformation") if isinstance(res.get("X509CertificateInformation"), dict) else {}
        return Trouve(f"redfish:{HPE}", "iLO — certificat HTTPS", [pem_der(r.der_presente)],
                      deployable=bool(importer), service="https",
                      extra={"chemin": HPE, "hpe": True, "importer": importer, "generer_csr": generer,
                             "valide_jusqua": nettoyer(info.get("ValidNotAfter", ""))[:40],
                             "note": "clé privée importable à partir d'iLO 6 1.30 et sur iLO 7"})

    def inventaire(self) -> list[Trouve]:
        s = self._ouvrir()
        try:
            return self._inventaire(s)
        finally:
            self._fermer(s)

    def _trouver(self, s: Session, emplacement: str) -> Trouve:
        connus = {t.emplacement: t for t in self._inventaire(s)}
        if emplacement not in connus:
            raise erreur(T, "emplacement_inconnu", f"emplacement absent de l'inventaire : {nettoyer(emplacement)}")
        t = connus[emplacement]
        if not t.deployable:
            raise erreur(T, "emplacement_non_deployable",
                         "seul un certificat HTTPS du BMC se remplace (et seulement si le BMC propose l'action)")
        return t

    # --- déploiement ------------------------------------------------------------------------------------------
    def deployer(self, emplacement: str, cert_pem: str, cle_pem: str, chaine_pem: list[str]) -> str:
        feuille, chaine, cle = verifier_entrees(T, cert_pem, cle_pem, chaine_pem, cle_exigee=False)
        type_c = self._options.get("type_certificat") or "PEM"
        if type_c not in ("PEM", "PEMchain"):
            raise erreur(T, "cible_invalide", "option type_certificat : « PEM » ou « PEMchain »")
        s = self._ouvrir()
        try:
            t = self._trouver(s, emplacement)
            if t.extra.get("hpe"):
                corps = {"Certificate": feuille + "".join(chaine) + (cle_pkcs8(cle) if cle is not None else "")}
                cible_action = t.extra["importer"]
            else:
                if cle is not None:
                    raise erreur(T, "cle_non_importable",
                                 "Redfish n'importe pas de clé privée : générer la demande sur le BMC "
                                 "(generer_csr), la faire signer, puis déployer le certificat sans clé")
                corps = {"CertificateString": feuille + "".join(chaine), "CertificateType": type_c,
                         "CertificateUri": {"@odata.id": t.extra["chemin"]}}
                cible_action = t.extra["remplacer"]
            r = s.requete("POST", cible_action, json=corps)
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "remplacement refusé : droits d'administration du BMC nécessaires")
            if r.code not in (200, 201, 202, 204):
                raise erreur(T, "deploiement_refuse",
                             f"le BMC a refusé le certificat (code HTTP {r.code}){_message(r, s.secrets)}")
            suite = " (tâche en cours sur le BMC)" if r.code == 202 else ""
            if t.extra.get("hpe"):
                return f"certificat importé dans l'iLO{suite} ; l'iLO redémarre son interface pour l'appliquer"
            return f"certificat du BMC remplacé{suite}"
        finally:
            self._fermer(s)

    # --- demande de certificat (clé générée par le BMC) ------------------------------------------------------
    def generer_csr(self, emplacement: str, cn: str, sans: list[str] | None = None, **sujet) -> str:
        """Fait générer par le BMC une clé et une demande de certificat (CSR PEM) pour `emplacement`.
        `sujet` : pays, etat, ville, organisation, unite, courriel, algorithme, taille_cle, courbe (selon le BMC :
        Lenovo exige pays, ville, etat, organisation). Sur iLO (HttpsCert), la génération est asynchrone : l'erreur
        `connecteur.redfish.csr_en_cours` est levée, puis `lire_csr(emplacement)` rend le CSR une fois prêt."""
        if not isinstance(cn, str) or not 0 < len(cn) <= 64 or not cn.isprintable():
            raise erreur(T, "parametre_invalide", "nom commun (CN) invalide (1 à 64 caractères)")
        sans = list(sans or [])
        if len(sans) > 100 or not all(isinstance(x, str) and 0 < len(x) <= 253 and x.isprintable() for x in sans):
            raise erreur(T, "parametre_invalide", "noms alternatifs invalides")
        inconnus = set(sujet) - set(_SUJET)
        if inconnus:
            raise erreur(T, "parametre_invalide", f"champs de sujet inconnus : {', '.join(sorted(inconnus))}")
        s = self._ouvrir()
        try:
            t = self._trouver(s, emplacement)
            if t.extra.get("hpe"):
                corps = {"CommonName": cn, "IncludeIP": False}
                corps.update({_SUJET_HPE[k]: str(v) for k, v in sujet.items() if k in _SUJET_HPE})
                cible_action = t.extra["generer_csr"]
            else:
                corps = {"CertificateCollection": {"@odata.id": t.extra["collection"]}, "CommonName": cn}
                if sans:
                    corps["AlternativeNames"] = sans
                for k, v in sujet.items():
                    corps[_SUJET[k]] = int(v) if k == "taille_cle" else str(v)
                cible_action = t.extra["generer_csr"]
            if not cible_action:
                raise erreur(T, "emplacement_non_deployable", "le BMC ne propose pas la génération de CSR")
            r = s.requete("POST", cible_action, json=corps)
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "génération refusée : droits d'administration du BMC nécessaires")
            if r.code not in (200, 201, 202, 204):
                raise erreur(T, "csr_refuse",
                             f"le BMC a refusé la demande (code HTTP {r.code}){_message(r, s.secrets)}")
            if t.extra.get("hpe") or r.code in (202, 204):
                raise erreur(T, "csr_en_cours", "génération lancée sur le BMC (jusqu'à 10 minutes) : relire le CSR "
                                                "ensuite (lire_csr)")
            j = r.json("demande de certificat")
            return _csr(j.get("CSRString") if isinstance(j, dict) else None)
        finally:
            self._fermer(s)

    def lire_csr(self, emplacement: str) -> str:
        """CSR prêt sur un iLO (HttpsCert.CertificateSigningRequest) ; `csr_en_cours` s'il n'est pas encore prêt."""
        s = self._ouvrir()
        try:
            t = self._trouver(s, emplacement)
            if not t.extra.get("hpe"):
                raise erreur(T, "parametre_invalide", "lire_csr ne sert qu'aux iLO (ailleurs, generer_csr le rend)")
            res, _ = self._get(s, HPE, "certificat HTTPS HPE")
            v = res.get("CertificateSigningRequest")
            if not v:
                raise erreur(T, "csr_en_cours", "le CSR n'est pas encore prêt sur l'iLO")
            return _csr(v)
        finally:
            self._fermer(s)


def _csr(v) -> str:
    if not isinstance(v, str) or "BEGIN CERTIFICATE REQUEST" not in v or len(v) > 64 * 1024:
        raise erreur(T, "reponse_invalide", "demande de certificat : CSR PEM attendu")
    try:
        csr = x509.load_pem_x509_csr(v.encode())
    except ValueError:
        raise erreur(T, "reponse_invalide", "demande de certificat : CSR illisible") from None
    if not csr.is_signature_valid:
        raise erreur(T, "reponse_invalide", "demande de certificat : signature du CSR invalide")
    return csr.public_bytes(serialization.Encoding.PEM).decode()
