# SPDX-License-Identifier: AGPL-3.0-or-later
"""API de bout en bout (TestClient) : cibles, collecte contre un serveur TLS local, liste et fiche, tableau de bord,
alertes, autorité interne (émission, téléchargements, révocation, CRL publique), règle de renouvellement exécutée,
réglages, contrôle d'accès."""
import io
import zipfile

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi.testclient import TestClient

from outils import ServeurTLSBrut, autorite, feuille

H = {"X-Kertivo-Cle": "cle-de-test-passerelle", "X-Requested-With": "kertivo"}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("KERTIVO_DONNEES", str(tmp_path))
    monkeypatch.setenv("KERTIVO_CLE_PASSERELLE", "cle-de-test-passerelle")
    monkeypatch.setenv("KERTIVO_DEPOT_MAJ", "")      # aucun appel GitHub pendant les tests
    monkeypatch.setenv("KERTIVO_PORT_ACME", "0")
    import importlib

    from app import main
    importlib.reload(main)
    with TestClient(main.app, headers=H) as c:
        c.main = main
        yield c


def test_acces(client):
    assert client.get("/api/v1/health").json()["version"] == client.main.VERSION
    nu = TestClient(client.main.app)
    assert nu.get("/api/v1/targets").status_code == 401
    assert client.post("/api/v1/targets", json={}, headers={"X-Requested-With": ""}).status_code == 403


def _cible(client, port, **k):
    r = client.post("/api/v1/targets", json={"nom": k.pop("nom", "srv-1"), "type": "sonde", "plateforme": "appli",
                                             "hote": "127.0.0.1", "port": port, "protocole": "tls", **k})
    assert r.status_code == 200, r.text
    return r.json()


def test_collecte_liste_fiche_alertes(client):
    ca, kca = autorite()
    f, k = feuille("srv.exemple.org", ("srv.exemple.org",), fin_jours=5, emetteur=ca, cle_emetteur=kca)
    with ServeurTLSBrut([f, ca], k) as s:
        c = _cible(client, s.port, sni="srv.exemple.org")
        r = client.post(f"/api/v1/targets/{c['id']}/collect").json()
        assert r["etat"] == "ok" and r["nouveaux"] == 1
    liste = client.get("/api/v1/certificates").json()
    assert liste["total"] == 1
    x = liste["elements"][0]
    assert x["cn"] == "srv.exemple.org" and x["etat"] == "critique" and 4 < x["jours"] <= 5
    fiche = client.get(f"/api/v1/certificates/{x['id']}").json()
    assert len(fiche["chaine"]) == 2 and fiche["historique"][0]["origine"] == "collecte"
    assert client.get(f"/api/v1/pem/{x['empreinte']}").text.startswith("-----BEGIN CERTIFICATE-----")
    tb = client.get("/api/v1/dashboard").json()
    assert tb["etats"]["critique"] == 1 and tb["calendrier"][0] == 1
    pb = client.main.surveillance.problemes(client.main.base, client.main.reglages())
    assert any(p["code"] == "echeance" and p["params"]["jours"] == 7 for p in pb)
    assert client.get("/api/v1/certificates", params={"q": "inconnu"}).json()["total"] == 0
    # cible injoignable : erreur lisible gardée, le relevé précédent reste
    r = client.post(f"/api/v1/targets/{c['id']}/collect").json()
    assert r["etat"] == "erreur" and r["cle"].startswith("sonde.")
    assert client.get("/api/v1/certificates").json()["total"] == 1


def test_validation_cible(client):
    assert client.post("/api/v1/targets", json={"nom": "x", "hote": "a b", "type": "sonde"}).status_code == 400
    assert client.post("/api/v1/targets", json={"nom": "x", "hote": "h", "port": 70000}).status_code == 400
    r = client.post("/api/v1/targets", json={"nom": "pve", "type": "proxmox", "plateforme": "proxmox", "hote": "h"})
    assert r.status_code == 400 and r.json()["key"] == "kv.empreinte_requise"
    r = client.post("/api/v1/targets", json={"nom": "pve", "type": "proxmox", "plateforme": "proxmox", "hote": "h",
                                             "empreinte": "ab" * 32, "identifiants": {"jeton_id": "a@pve!k",
                                                                                      "jeton": "s3cret"}})
    assert r.status_code == 200 and r.json()["identifiants"] is True and "secret" not in r.json()
    lot = client.post("/api/v1/targets/batch", json={"hotes": "a.exemple.org\nb.exemple.org\na.exemple.org",
                                                     "port": 5986, "plateforme": "hyperv"}).json()
    assert lot["crees"] == 2 and lot["ignores"] == ["a.exemple.org:5986"]


def test_autorite_emission_telechargements_revocation(client):
    a = client.post("/api/v1/authorities", json={"nom": "Interne", "cn": "Autorite interne de test"}).json()
    assert a["fiche"]["autorite"] is True
    r = client.post(f"/api/v1/authorities/{a['id']}/issue", json={"noms": "app.exemple.org, 10.0.0.5",
                                                                  "duree_jours": 30}).json()
    e = r["empreinte"]
    assert r["cle_detenue"] and r["fiche"]["noms"] == ["app.exemple.org", "10.0.0.5"]
    assert client.post(f"/api/v1/download/{e}", json={"format": "pem_cle"}).json()["key"] == "kv.confirmation"
    z = client.post(f"/api/v1/download/{e}", json={"format": "pem_cle", "confirmation": "app.exemple.org"})
    noms = zipfile.ZipFile(io.BytesIO(z.content)).namelist()
    assert "app.exemple.org.key" in noms and "app.exemple.org-chaine.crt" in noms
    p = client.post(f"/api/v1/download/{e}", json={"format": "pfx", "confirmation": "app.exemple.org",
                                                   "mot_de_passe": "mot-de-passe-long"})
    k, c, ch = pkcs12.load_key_and_certificates(p.content, b"mot-de-passe-long")
    assert c is not None and len(ch) == 1
    w = client.post(f"/api/v1/download/{e}", json={"format": "windows", "confirmation": "app.exemple.org",
                                                   "mot_de_passe": "mot-de-passe-long"})
    zw = zipfile.ZipFile(io.BytesIO(w.content))
    script = zw.read("installer-certificat.ps1").decode()
    assert "Import-PfxCertificate" in script and "SSLCertificateSHA1Hash" in script
    # racine et CRL publiques (sans identité)
    nu = TestClient(client.main.app)
    assert nu.get(f"/pki/{a['id']}/ca.crt").text.startswith("-----BEGIN CERTIFICATE-----")
    serie = client.get(f"/api/v1/authorities/{a['id']}/issued").json()[0]["serie"]
    assert client.post(f"/api/v1/authorities/{a['id']}/revoke", json={"serie": serie,
                                                                     "raison": "keyCompromise"}).json()["ok"]
    crl = x509.load_der_x509_crl(nu.get(f"/pki/{a['id']}/crl").content)
    assert crl.get_revoked_certificate_by_serial_number(int(serie, 16)) is not None
    audit = client.main.socle.stock.lire("SELECT action FROM socle_audit")
    assert any(r["action"] == "certificate.key_download" for r in audit)


def test_regle_autorite_executee(client):
    f, k = feuille("app.exemple.org", ("app.exemple.org",), fin_jours=3)
    with ServeurTLSBrut([f], k) as s:
        c = _cible(client, s.port)
        client.post(f"/api/v1/targets/{c['id']}/collect")
    eid = client.get("/api/v1/certificates").json()["elements"][0]["id"]
    a = client.post("/api/v1/authorities", json={"nom": "Interne", "cn": "AC"}).json()
    g = client.post("/api/v1/rules", json={"emplacement_id": eid, "methode": "autorite", "autorite_id": a["id"],
                                           "noms": ["app.exemple.org"], "duree_jours": 60, "seuil_jours": 20})
    assert g.status_code == 200, g.text
    g = g.json()
    assert g["echu"] is True
    r = client.post(f"/api/v1/rules/{g['id']}/run").json()
    assert r["etat"] == "ok" and r["installe"] is False and r["nouvelle"]
    # sonde : pas d'installation, certificat téléchargeable avec sa clé
    z = client.post(f"/api/v1/download/{r['nouvelle']}", json={"format": "pem_cle", "confirmation": "app.exemple.org"})
    assert z.status_code == 200
    assert client.get("/api/v1/renewals").json()[0]["etat"] == "ok"
    bad = client.post("/api/v1/rules", json={"emplacement_id": eid, "methode": "acme", "compte_acme_id": 99,
                                             "noms": ["x"]})
    assert bad.status_code in (400, 409)


def test_reglages(client):
    assert client.put("/api/v1/settings", json={"seuils_jours": [60, 0]}).status_code == 400
    r = client.put("/api/v1/settings", json={"seuils_jours": [7, 60, 30]}).json()
    assert r["seuils_jours"] == [60, 30, 7]
    assert client.put("/api/v1/settings", json={"inconnu": 1}).status_code == 400


def test_jeton_d_api_refuse_sur_le_systeme_immuable(client, monkeypatch):
    """L'administration du système de l'appliance est réservée à une personne : un jeton d'API, même
    administrateur, est refusé avant tout appel au moteur root."""
    monkeypatch.setattr(client.main.socle.appli, "reauth_passerelle", True)   # jeton créé par la passerelle
    r = client.post("/api/v1/access/tokens", json={"name": "jeton-essai", "role": "admin", "days": 1})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/immuable/nettoyage", json={}, headers={"Authorization": "Bearer " + r.json()["valeur"],
                                                                 "X-Kertivo-Cle": ""})
    assert r.status_code == 403, r.text


def test_renouvellement_coupe_par_un_arret(client):
    """Un renouvellement resté « en cours » quand le service s'est arrêté est dit en échec au démarrage suivant."""
    m = client.main
    rid = m.base.ecrire("INSERT INTO renouvellements (regle_id, emplacement_id, debut, etat, declencheur, auteur) "
                        "VALUES (NULL, NULL, 1, 'en_cours', 'planifie', '')")
    with TestClient(m.app, headers=H):
        pass
    x = m.base.un("SELECT * FROM renouvellements WHERE id=?", (rid,))
    assert x["etat"] == "echec" and x["erreur_cle"] == "renouvellement.interrompu" and x["fin"]
