# SPDX-License-Identifier: AGPL-3.0-or-later
"""Connecteur Redfish contre de faux BMC locaux (schémas DMTF CertificateService, et HttpsCert d'HPE)."""
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from app.connecteurs import ErreurConnecteur
from app.connecteurs.redfish import Redfish
from outils import ServeurTLS, autorite, cle, feuille, nom, pem, pem_cle
from outils_connecteurs import cible, cible_autre_empreinte, corps_json

SECRET = {"utilisateur": "kertivo", "mot_de_passe": "Mdp-bmc-secret"}
JETON = "jeton-session-0123456789"
HTTPS = "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1"
LDAP = "/redfish/v1/AccountService/LDAP/Certificates/1"
SESSION = "/redfish/v1/SessionService/Sessions/42"
HPE = "/redfish/v1/Managers/1/SecurityService/HttpsCert"


def csr_pem(cn="bmc.exemple.test"):
    k = cle()
    return x509.CertificateSigningRequestBuilder().subject_name(nom(cn)).sign(k, hashes.SHA256()).public_bytes(
        serialization.Encoding.PEM).decode()


def session(r):
    j = json.loads(r["corps"])
    if j != {"UserName": SECRET["utilisateur"], "Password": SECRET["mot_de_passe"]}:
        return 401, {"error": {"code": "Base.1.0.NoValidSession", "message": "refus"}}
    return 201, {"@odata.id": SESSION}, {"X-Auth-Token": JETON, "Location": SESSION}


def auth(f):
    return lambda r: f(r) if r["entetes"].get("X-Auth-Token") == JETON else (401, {"error": {"message": "x"}})


def faux_bmc(c_https, ca, *, cert_corps=None, remplacer_code=200, liens=None):
    routes = {
        ("POST", "/redfish/v1/SessionService/Sessions"): session,
        ("DELETE", SESSION): auth(lambda r: (204, b"")),
        ("GET", "/redfish/v1/CertificateService"): auth(lambda r: (200, {
            "@odata.id": "/redfish/v1/CertificateService", "Id": "CertificateService", "Name": "x",
            "CertificateLocations": {"@odata.id": "/redfish/v1/CertificateService/CertificateLocations"},
            "Actions": {
                "#CertificateService.ReplaceCertificate": {
                    "target": "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate"},
                "#CertificateService.GenerateCSR": {
                    "target": "/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR"}}})),
        ("GET", "/redfish/v1/CertificateService/CertificateLocations"): auth(lambda r: (200, {
            "Links": {"Certificates": liens if liens is not None else [{"@odata.id": HTTPS}, {"@odata.id": LDAP}]}})),
        ("GET", HTTPS): auth(lambda r: (200, cert_corps if cert_corps is not None else {
            "@odata.id": HTTPS, "CertificateString": pem(c_https), "CertificateType": "PEM",
            "ValidNotAfter": "2030-01-01T00:00:00Z"})),
        ("GET", LDAP): auth(lambda r: (200, {"@odata.id": LDAP, "CertificateString": pem(ca[0]),
                                             "CertificateType": "PEM"})),
        ("POST", "/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate"): auth(
            lambda r: (remplacer_code, {} if remplacer_code == 200 else {
                "error": {"code": "Base.1.8.GeneralError", "message": "Certificat refusé",
                          "@Message.ExtendedInfo": [{"Message": "Key mismatch"}]}})),
        ("POST", "/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR"): auth(lambda r: (200, {
            "CSRString": csr_pem(), "CertificateCollection": {
                "@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"}})),
    }
    return routes


@pytest.fixture
def ca():
    return autorite("CA BMC")


def test_inventaire_standard(ca):
    c, k = feuille("bmc")
    with ServeurTLS([c], k, faux_bmc(c, ca)) as s:
        t = {x.emplacement: x for x in Redfish(cible(s, c), SECRET).inventaire()}
        assert set(t) == {f"redfish:{HTTPS}", f"redfish:{LDAP}"}
        assert t[f"redfish:{HTTPS}"].deployable and t[f"redfish:{HTTPS}"].chaine_pem == [pem(c)]
        assert not t[f"redfish:{LDAP}"].deployable
        assert s.recues[-1]["methode"] == "DELETE" and s.recues[-1]["chemin"] == SESSION
        assert "Mdp-bmc-secret" not in "".join(str(r["entetes"]) for r in s.recues[1:])


def test_deploiement_sans_cle(ca):
    c, k = feuille("bmc")
    nouveau, _ = feuille("bmc.exemple.test", emetteur=ca[0], cle_emetteur=ca[1])
    with ServeurTLS([c], k, faux_bmc(c, ca)) as s:
        assert "remplacé" in Redfish(cible(s, c), SECRET).deployer(f"redfish:{HTTPS}", pem(nouveau), "", [pem(ca[0])])
        post = [r for r in s.recues if r["chemin"].endswith("ReplaceCertificate")][0]
        assert corps_json(post) == {"CertificateString": pem(nouveau) + pem(ca[0]), "CertificateType": "PEM",
                                    "CertificateUri": {"@odata.id": HTTPS}}


def test_cle_privee_refusee_en_standard(ca):
    c, k = feuille("bmc")
    nouveau, kn = feuille()
    with ServeurTLS([c], k, faux_bmc(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).deployer(f"redfish:{HTTPS}", pem(nouveau), pem_cle(kn), [])
        assert e.value.cle == "connecteur.redfish.cle_non_importable" and "generer_csr" in e.value.detail
        assert not [r for r in s.recues if "ReplaceCertificate" in r["chemin"]]


def test_deploiement_refuse(ca):
    c, k = feuille("bmc")
    nouveau, _ = feuille()
    with ServeurTLS([c], k, faux_bmc(c, ca, remplacer_code=400)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).deployer(f"redfish:{HTTPS}", pem(nouveau), "", [])
        assert e.value.cle == "connecteur.redfish.deploiement_refuse" and "Key mismatch" in e.value.detail


def test_emplacements_refuses(ca):
    c, k = feuille("bmc")
    nouveau, _ = feuille()
    with ServeurTLS([c], k, faux_bmc(c, ca)) as s:
        b = Redfish(cible(s, c), SECRET)
        for emp, cas in ((f"redfish:{HTTPS}9", "emplacement_inconnu"),
                         (f"redfish:{LDAP}", "emplacement_non_deployable")):
            with pytest.raises(ErreurConnecteur) as e:
                b.deployer(emp, pem(nouveau), "", [])
            assert e.value.cle == f"connecteur.redfish.{cas}"
        assert not [r for r in s.recues if "ReplaceCertificate" in r["chemin"]]


def test_generer_csr(ca):
    c, k = feuille("bmc")
    with ServeurTLS([c], k, faux_bmc(c, ca)) as s:
        csr = Redfish(cible(s, c), SECRET).generer_csr(f"redfish:{HTTPS}", "bmc.exemple.test", ["bmc.exemple.test"],
                                                         pays="FR", ville="Paris", etat="IDF", organisation="Ex")
        assert x509.load_pem_x509_csr(csr.encode()).is_signature_valid
        post = [r for r in s.recues if r["chemin"].endswith("GenerateCSR")][0]
        assert corps_json(post) == {
            "CertificateCollection": {"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"},
            "CommonName": "bmc.exemple.test", "AlternativeNames": ["bmc.exemple.test"], "Country": "FR",
            "City": "Paris", "State": "IDF", "Organization": "Ex"}
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).generer_csr(f"redfish:{HTTPS}", "x", inconnu="1")
        assert e.value.cle == "connecteur.redfish.parametre_invalide"


def test_basic(ca):
    c, k = feuille("bmc")
    routes = faux_bmc(c, ca)
    import base64
    attendu = "Basic " + base64.b64encode(b"kertivo:Mdp-bmc-secret").decode()
    for cle_route, f in list(routes.items()):
        routes[cle_route] = (lambda g: lambda r: g({**r, "entetes": {**r["entetes"], "X-Auth-Token": JETON}})
                             if r["entetes"].get("Authorization") == attendu else (401, {}))(f)
    with ServeurTLS([c], k, routes) as s:
        assert len(Redfish(cible(s, c, auth="basic"), SECRET).inventaire()) == 2
        assert not any("Sessions" in r["chemin"] for r in s.recues)


def test_auth_refusee(ca):
    c, k = feuille("bmc")
    with ServeurTLS([c], k, faux_bmc(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), {"utilisateur": "kertivo", "mot_de_passe": "faux"}).inventaire()
        assert e.value.cle == "connecteur.redfish.auth_refusee"


@pytest.mark.parametrize("cert_corps,liens", [
    ({"CertificateString": "pas un PEM", "CertificateType": "PEM"}, None),
    (["liste"], None),
    (None, [{"@odata.id": "/autre/chemin"}]),
    (None, [{"@odata.id": "/redfish/v1/../../etc"}]),
    (None, "pas une liste"),
    (None, [{"@odata.id": HTTPS}] * 1001),
])
def test_reponses_malformees(ca, cert_corps, liens):
    c, k = feuille("bmc")
    with ServeurTLS([c], k, faux_bmc(c, ca, cert_corps=cert_corps, liens=liens)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).inventaire()
        assert e.value.cle == "connecteur.redfish.reponse_invalide"


def test_empreinte_non_approuvee_aucune_requete(ca):
    c, k = feuille("bmc")
    with ServeurTLS([c], k, faux_bmc(c, ca)) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible_autre_empreinte(s), SECRET).inventaire()
        assert e.value.cle == "connecteur.redfish.empreinte_differente"
        assert s.recues == []


def test_location_vers_autre_hote_ignoree(ca):
    c, k = feuille("bmc")
    routes = faux_bmc(c, ca)
    routes[("POST", "/redfish/v1/SessionService/Sessions")] = lambda r: (
        201, {}, {"X-Auth-Token": JETON, "Location": "https://ailleurs.exemple/redfish/v1/SessionService/Sessions/1"})
    with ServeurTLS([c], k, routes) as s:
        Redfish(cible(s, c), SECRET).inventaire()
        assert not [r for r in s.recues if r["methode"] == "DELETE"]


# --- HPE iLO : HttpsCert hors CertificateService ---------------------------------------------------------------

def faux_ilo(import_code=200, csr=None):
    return {
        ("POST", "/redfish/v1/SessionService/Sessions"): session,
        ("DELETE", SESSION): auth(lambda r: (204, b"")),
        ("GET", "/redfish/v1/CertificateService"): auth(lambda r: (404, {"error": {"message": "absent"}})),
        ("GET", HPE): auth(lambda r: (200, {
            "@odata.id": HPE + "/", "Id": "HttpsCert",
            "X509CertificateInformation": {"Issuer": "x", "Subject": "y", "ValidNotAfter": "2033-02-06T17:34:46Z"},
            **({"CertificateSigningRequest": csr} if csr else {}),
            "Actions": {"#HpeHttpsCert.GenerateCSR": {"target": HPE + "/Actions/HpeHttpsCert.GenerateCSR/"},
                        "#HpeHttpsCert.ImportCertificate": {
                            "target": HPE + "/Actions/HpeHttpsCert.ImportCertificate/"}}})),
        ("POST", HPE + "/Actions/HpeHttpsCert.ImportCertificate"): auth(lambda r: (import_code, {})),
        ("POST", HPE + "/Actions/HpeHttpsCert.GenerateCSR"): auth(lambda r: (200, {})),
    }


def test_ilo_inventaire_par_poignee_tls_et_import_avec_cle():
    c, k = feuille("ilo")
    nouveau, kn = feuille("ilo.exemple.test")
    with ServeurTLS([c], k, faux_ilo()) as s:
        b = Redfish(cible(s, c), SECRET)
        t = b.inventaire()
        assert [(x.emplacement, x.deployable, x.chaine_pem) for x in t] == [(f"redfish:{HPE}", True, [pem(c)])]
        assert "importé" in b.deployer(f"redfish:{HPE}", pem(nouveau), pem_cle(kn), [])
        post = [r for r in s.recues if "ImportCertificate" in r["chemin"]][0]
        assert corps_json(post) == {"Certificate": pem(nouveau) + pem_cle(kn)}


def test_ilo_csr_asynchrone():
    c, k = feuille("ilo")
    with ServeurTLS([c], k, faux_ilo()) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).generer_csr(f"redfish:{HPE}", "ilo.exemple.test", pays="FR", organisation="Ex")
        assert e.value.cle == "connecteur.redfish.csr_en_cours"
        post = [r for r in s.recues if "GenerateCSR" in r["chemin"]][0]
        assert corps_json(post) == {"CommonName": "ilo.exemple.test", "IncludeIP": False, "Country": "FR",
                                    "OrgName": "Ex"}
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).lire_csr(f"redfish:{HPE}")
        assert e.value.cle == "connecteur.redfish.csr_en_cours"
    with ServeurTLS([c], k, faux_ilo(csr=csr_pem())) as s:
        assert "CERTIFICATE REQUEST" in Redfish(cible(s, c), SECRET).lire_csr(f"redfish:{HPE}")


def test_ni_service_ni_hpe():
    c, k = feuille("bmc")
    routes = {("POST", "/redfish/v1/SessionService/Sessions"): session, ("DELETE", SESSION): auth(lambda r: (204, b""))}
    with ServeurTLS([c], k, routes) as s:
        with pytest.raises(ErreurConnecteur) as e:
            Redfish(cible(s, c), SECRET).inventaire()
        assert e.value.cle == "connecteur.redfish.certificats_absents"
