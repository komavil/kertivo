# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur vCenter (vSphere Automation API, vCenter 7 et 8).

Sources consultées le 2026-12-28 :
- session : https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/session/post/
  (POST /api/session en Basic → 201, corps = jeton JSON ; en-tête `vmware-api-session-id` ; 401 si refus) ;
  fermeture : DELETE /api/session ;
- certificat de l'interface (rhttpproxy, « Machine SSL ») :
  https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/certificate-management/vcenter/tls/get/
  (GET /api/vcenter/certificate-management/vcenter/tls → Info dont `cert` = PEM, privilège System.Read) et
  https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/certificate-management/vcenter/tls/put/
  (PUT même chemin, Spec {cert (requis), key (facultatif : la clé de VECS sert si absente ; exigée pour un certificat
  signé par une autorité tierce), root_cert (facultatif, autorité racine tierce, ajoutée au magasin de confiance)} ;
  204 = succès ; 400 = même empreinte que l'actuel ; privilège CertificateManagement.Administer ; les services qui
  utilisent le certificat redémarrent si une racine tierce est ajoutée) ;
- racines de confiance :
  https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/certificate-management/vcenter/trusted-root-chains/get/
  (liste de {chain}) et .../trusted-root-chains/chain/get/ (GET /…/trusted-root-chains/{chain} →
  {cert_chain: {cert_chain: [chaînes]}}, décrites comme « base64-encoded » : PEM et base64 DER nu sont acceptés) ;
- certificat de signature : https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/vcenter/certificate-management/vcenter/signing-certificate/get/
  (vSphere API 7.0.3.0 : {active_cert_chain: {cert_chain: […]}, signing_cert_chains: [{cert_chain: […]}]}). C'est
  le certificat du service de jetons (STS), PAS la racine VMCA : la racine VMCA figure parmi les racines de confiance.
  Absent avant 7.0.3 : ignoré sans erreur.

Hôtes ESXi : la vSphere Automation API (REST) de vSphere 8 n'expose pas le certificat d'un hôte ESXi ; la doc VMware le
gère par le vSphere Client, PowerCLI ou l'API SOAP du Web Services SDK (vim.CertificateManager /
HostCertificateManager), cf. https://docs.vmware.com/en/VMware-vSphere/8.0/vsphere-automation-rest-programming-guide/GUID-00873A68-B8DE-4FEB-BC42-81FEA236D1AB.html.
Aucun SOAP n'est implémenté ici : les ESXi sont couverts par la sonde TLS du cœur (lecture seule).

Non vérifié : mettre les intermédiaires dans `root_cert` (concaténés avec la racine) est la pratique courante mais la
doc ne décrit que « Root CA certificate » ; le privilège exact de trusted-root-chains (la doc ne cite que le 403).

Emplacements : `vcenter:tls` (déployable), `vcenter:racine:<id de chaîne>`, `vcenter:signature` (chaîne active),
`vcenter:signature:<16 premiers hex SHA-256>` (autres chaînes de signature) ; seul `vcenter:tls` est déployable.
Secret : {utilisateur, mot_de_passe}."""
from __future__ import annotations

import re
from urllib.parse import quote

from . import Connecteur, ErreurConnecteur, Trouve, enregistrer
from ._commun import Session, certificats_pem, empreinte_pem, erreur, liste_bornee, nettoyer, verifier_entrees

T = "vcenter"
CERT = "/api/vcenter/certificate-management/vcenter"
_ID_CHAINE = re.compile(r"^[A-Za-z0-9._:@=+\-]{1,200}$")


def _message_vapi(rep) -> str:
    """Texte d'une erreur vAPI ({error_type, messages: [{default_message}]}) ; vide si illisible."""
    try:
        j = rep.json()
    except ErreurConnecteur:
        return ""
    if not isinstance(j, dict):
        return ""
    msgs = j.get("messages") if isinstance(j.get("messages"), list) else []
    textes = [m["default_message"] for m in msgs[:5]
              if isinstance(m, dict) and isinstance(m.get("default_message"), str)]
    base = j.get("error_type") if isinstance(j.get("error_type"), str) else ""
    return " ; ".join(x for x in [base, *textes] if x)


@enregistrer
class VCenter(Connecteur):
    type = T
    libelle = "vCenter (vSphere Automation API)"
    port_defaut = 443
    deploiement = True

    # --- session ----------------------------------------------------------------------------------------------
    def _ouvrir(self) -> Session:
        u, p = self.secret.get("utilisateur"), self.secret.get("mot_de_passe")
        if not u or not p:
            raise erreur(T, "auth_refusee", "identifiants vCenter manquants (utilisateur et mot de passe)")
        s = Session(self, secrets=(u, p))
        try:
            r = s.requete("POST", "/api/session", auth=(u, p))
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee", "vCenter a refusé les identifiants")
            if r.code not in (200, 201):
                raise erreur(T, "reponse_invalide", f"ouverture de session : code HTTP {r.code}")
            jeton = r.json("ouverture de session")
            if not isinstance(jeton, str) or not jeton or len(jeton) > 512:
                raise erreur(T, "reponse_invalide", "ouverture de session : jeton absent")
            s.secrets = (u, p, jeton)
            s.entetes["vmware-api-session-id"] = jeton
        except Exception:
            s.fermer()
            raise
        return s

    def _fermer(self, s: Session) -> None:
        try:
            if "vmware-api-session-id" in s.entetes:
                s.requete("DELETE", "/api/session")
        except ErreurConnecteur:
            pass
        finally:
            s.fermer()

    def _get(self, s: Session, chemin: str, quoi: str, absent_ok: bool = False):
        r = s.requete("GET", chemin)
        if r.code in (401, 403):
            raise erreur(T, "auth_refusee", f"{quoi} : droits insuffisants ou session refusée (code {r.code})")
        if absent_ok and r.code in (404, 400):
            return None
        if r.code != 200:
            raise erreur(T, "reponse_invalide", f"{quoi} : code HTTP {r.code}")
        return r.json(quoi)

    # --- inventaire -------------------------------------------------------------------------------------------
    def _inventaire(self, s: Session) -> list[Trouve]:
        trouves: list[Trouve] = []
        info = self._get(s, f"{CERT}/tls", "certificat TLS")
        if not isinstance(info, dict):
            raise erreur(T, "reponse_invalide", "certificat TLS : objet attendu")
        try:
            pems = certificats_pem(info.get("cert"))
        except ValueError as e:
            raise erreur(T, "reponse_invalide", f"certificat TLS : {e}") from None
        trouves.append(Trouve("vcenter:tls", "vCenter — certificat TLS de l'interface", pems, deployable=True,
                              service="https"))

        chaines = self._get(s, f"{CERT}/trusted-root-chains", "racines de confiance")
        for c in liste_bornee(T, chaines, "racines de confiance"):
            ident = c.get("chain") if isinstance(c, dict) else None
            if not isinstance(ident, str) or not _ID_CHAINE.match(ident):
                raise erreur(T, "reponse_invalide", "racines de confiance : identifiant de chaîne invalide")
            d = self._get(s, f"{CERT}/trusted-root-chains/{quote(ident, safe='')}", "racine de confiance")
            brut = d.get("cert_chain", {}).get("cert_chain") if isinstance(d, dict) and isinstance(
                d.get("cert_chain"), dict) else None
            pems = []
            try:
                for x in liste_bornee(T, brut, "racine de confiance"):
                    pems.extend(certificats_pem(x))
            except ValueError as e:
                raise erreur(T, "reponse_invalide", f"racine de confiance : {e}") from None
            if pems:
                trouves.append(Trouve(f"vcenter:racine:{ident}", "vCenter — racine de confiance", pems,
                                      service="confiance", extra={"chaine": ident}))

        sig = self._get(s, f"{CERT}/signing-certificate", "certificat de signature", absent_ok=True)
        if isinstance(sig, dict):
            vus = set()
            entrees = []
            if isinstance(sig.get("active_cert_chain"), dict):
                entrees.append((True, sig["active_cert_chain"].get("cert_chain")))
            for x in liste_bornee(T, sig.get("signing_cert_chains") or [], "chaînes de signature"):
                if isinstance(x, dict):
                    entrees.append((False, x.get("cert_chain")))
            for active, brut in entrees:
                pems = []
                try:
                    for x in liste_bornee(T, brut, "chaîne de signature"):
                        pems.extend(certificats_pem(x))
                except ValueError as e:
                    raise erreur(T, "reponse_invalide", f"certificat de signature : {e}") from None
                if not pems:
                    continue
                fp = empreinte_pem(pems[0])
                if fp in vus:
                    continue
                vus.add(fp)
                emp = "vcenter:signature" if active else f"vcenter:signature:{fp[:16]}"
                trouves.append(Trouve(emp, "vCenter — signature des jetons (STS)" + ("" if active else ", inactive"),
                                      pems, service="sts", extra={"active": active}))
        return trouves

    def inventaire(self) -> list[Trouve]:
        s = self._ouvrir()
        try:
            return self._inventaire(s)
        finally:
            self._fermer(s)

    # --- déploiement ------------------------------------------------------------------------------------------
    def deployer(self, emplacement: str, cert_pem: str, cle_pem: str, chaine_pem: list[str]) -> str:
        feuille, chaine, _cle = verifier_entrees(T, cert_pem, cle_pem, chaine_pem, cle_exigee=False)
        s = self._ouvrir()
        try:
            connus = {t.emplacement: t for t in self._inventaire(s)}
            if emplacement not in connus:
                raise erreur(T, "emplacement_inconnu", f"emplacement absent de l'inventaire : {nettoyer(emplacement)}")
            if not connus[emplacement].deployable:
                raise erreur(T, "emplacement_non_deployable",
                             "seul le certificat TLS de l'interface (vcenter:tls) se remplace par l'API")
            corps = {"cert": feuille}
            if cle_pem:
                corps["key"] = cle_pem
            if chaine:
                corps["root_cert"] = "".join(chaine)
            r = s.requete("PUT", f"{CERT}/tls", json=corps)
            if r.code in (401, 403):
                raise erreur(T, "auth_refusee",
                             "remplacement refusé : privilège CertificateManagement.Administer nécessaire")
            if r.code not in (200, 204):
                msg = nettoyer(_message_vapi(r), s.secrets)
                raise erreur(T, "deploiement_refuse",
                             f"vCenter a refusé le certificat (code HTTP {r.code}){' : ' + msg if msg else ''}")
            return ("certificat TLS de vCenter remplacé ; les services qui l'utilisent peuvent redémarrer "
                    "pendant quelques minutes")
        finally:
            self._fermer(s)
