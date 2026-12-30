# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures d'écran de l'interface sur l'instance de démonstration (données d'exemple seulement).

  1. .venv/bin/python tools/demo/demo.py --port 18098          (autre terminal ; 127.0.0.1 seulement)
  2. .venv/bin/python tools/demo/captures.py [http://127.0.0.1:18098] [dossier-copie]

Quatre variantes (fr/en × clair/sombre), 1440 × 900 : connexion, tableau de bord, certificats, fiche (vue d'ensemble
et règle), ajout de cible (étape d'approbation du certificat), autorités, comptes ACME, règles, journal (étapes
dépliées), réglages, Ports, À propos ; puis tableau de bord, certificats et fiche à 1024 px. Chaque page est aussi
contrôlée : aucune erreur JavaScript, aucun défilement horizontal de la page. Images : docs/captures/<écran>-<fr|en>-
<clair|sombre>.png, à relire à l'œil avant publication. Navigateur : Chromium de Playwright
(PLAYWRIGHT_CHROMIUM=<chemin> pour un navigateur déjà installé).
"""
import os
import shutil
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

RACINE = Path(__file__).resolve().parents[2]
URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18098"
COPIE = Path(sys.argv[2]) if len(sys.argv) > 2 else None
OUT = RACINE / "docs" / "captures"
UTILISATEUR, MDP = "kertivo-admin", "demo-mot-de-passe-2026"
VARIANTES = [("fr", "clair"), ("fr", "sombre"), ("en", "clair"), ("en", "sombre")]
DEFAUTS = []


def prendre(page, nom, lang, theme, attente=700):
    page.wait_for_timeout(attente)
    largeur = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    if largeur > 0:
        DEFAUTS.append(f"{nom}-{lang}-{theme} : défilement horizontal de {largeur} px")
    if not nom.endswith("-1024"):
        tbl = page.evaluate("[...document.querySelectorAll('.page .tbl-wrap')].filter(w => w.scrollWidth > w.clientWidth + 1).length")
        if tbl:
            DEFAUTS.append(f"{nom}-{lang}-{theme} : {tbl} tableau(x) plus large(s) que la page à 1440 px")
    page.screenshot(path=str(OUT / f"{nom}-{lang}-{theme}.png"))


def ouvrir(page, ancre, attendre=".page h1, .ph h1"):
    page.goto(URL + "/#/" + ancre)
    page.wait_for_selector(attendre)


def connexion(page, lang, theme):
    page.goto(URL + "/")
    page.wait_for_selector("#cx-u")
    prendre(page, "connexion", lang, theme, 400)
    page.fill("#cx-u", UTILISATEUR)
    page.fill("#cx-p", MDP)
    page.press("#cx-p", "Enter")
    page.wait_for_selector(".kpi-etats")


def id_fiche(page, emplacement):
    return page.evaluate("""async (e) => {
      const r = await fetch('/api/v1/certificates?limite=1000', { credentials: 'same-origin' }).then(x => x.json());
      return r.elements.find(x => x.emplacement === e).id; }""", emplacement)


def parcours(page, lang, theme, suffixe=""):
    n = lambda x: x + suffixe
    ouvrir(page, "", ".kpi-etats")
    prendre(page, n("tableau-de-bord"), lang, theme, 1200)
    ouvrir(page, "certificates", ".tbl-certs")
    prendre(page, n("certificats"), lang, theme)
    fid = id_fiche(page, "vcenter:machine_ssl")
    ouvrir(page, f"certificate?id={fid}", ".k-onglets")
    prendre(page, n("fiche"), lang, theme)
    if suffixe:
        return
    ouvrir(page, f"certificate?id={fid}&onglet=renouvellement", ".k-onglets")
    prendre(page, "fiche-regle", lang, theme, 1000)
    # règle d'un BMC (ACME dns-01, sujet du CSR) : formulaire de modification
    bid = id_fiche(page, "redfish:bmc")
    ouvrir(page, f"certificate?id={bid}&onglet=renouvellement", ".k-onglets")
    page.wait_for_timeout(600)
    page.locator("#fc-p-renouvellement .card-actions .btn").first.click()
    page.wait_for_selector(".dlg form")
    page.locator(".dlg details.avance").first.evaluate("d => d.open = true")
    prendre(page, "regle-formulaire", lang, theme, 500)
    page.keyboard.press("Escape")
    # ajout guidé d'une cible : vCenter, relevé du certificat, approbation
    ouvrir(page, "targets")
    prendre(page, "cibles", lang, theme)
    page.locator(".ph-actions .btn-primary").click()
    page.wait_for_selector(".svc")
    prendre(page, "cible-ajout-service", lang, theme, 400)
    page.locator(".svc", has_text="vCenter").first.click()
    page.fill(".assistant input.mono", "vcsa-02.exemple.org")
    page.locator(".approbation .btn-primary").click()
    page.wait_for_selector(".releve-carte")
    page.locator(".releve-carte input[type=checkbox]").check()
    prendre(page, "cible-ajout-approbation", lang, theme, 400)
    page.keyboard.press("Escape")
    ouvrir(page, "rules")
    prendre(page, "regles", lang, theme)
    ouvrir(page, "renewals", ".tbl-journal")
    for b in page.locator(".depli").all()[:3]:
        b.click()
    prendre(page, "journal", lang, theme)
    ouvrir(page, "authorities", ".pki-carte")
    prendre(page, "autorites", lang, theme)
    ouvrir(page, "acme")
    prendre(page, "comptes-acme", lang, theme)
    ouvrir(page, "settings")
    prendre(page, "reglages", lang, theme)
    ouvrir(page, "ports", ".ports-vue svg")
    prendre(page, "ports", lang, theme, 1000)
    ouvrir(page, "about", ".apropos")
    prendre(page, "a-propos", lang, theme, 800)


def clavier(page):
    """Onglets de la fiche au clavier : flèche droite = onglet suivant, focus visible."""
    fid = id_fiche(page, "vcenter:machine_ssl")
    ouvrir(page, f"certificate?id={fid}", ".k-onglets")
    page.focus("#fc-t-apercu")
    page.keyboard.press("ArrowRight")
    actif = page.evaluate("document.activeElement.id")
    visible = page.evaluate("!document.getElementById('fc-p-chaine').hidden")
    if actif != "fc-t-chaine" or not visible:
        DEFAUTS.append(f"clavier : onglets ({actif}, panneau visible {visible})")
    page.keyboard.press("Tab")
    if page.evaluate("document.activeElement.id") != "fc-p-chaine":
        DEFAUTS.append("clavier : Tab ne mène pas au panneau de l'onglet")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    opts = {"executable_path": os.environ["PLAYWRIGHT_CHROMIUM"]} if os.environ.get("PLAYWRIGHT_CHROMIUM") else {}
    with sync_playwright() as p:
        nav = p.chromium.launch(**opts)
        for lang, theme in VARIANTES:
            for largeur, suffixe in ((1440, ""), (1024, "-1024")):
                ctx = nav.new_context(viewport={"width": largeur, "height": 900}, device_scale_factor=1,
                                      color_scheme="light" if theme == "clair" else "dark",
                                      locale="fr-FR" if lang == "fr" else "en-GB")
                ctx.add_init_script(f"localStorage.setItem('kertivo.lang', '{lang}');"
                                    f"localStorage.setItem('kertivo.theme', '{theme}');")
                page = ctx.new_page()
                page.on("pageerror", lambda e, l=lang, t=theme: DEFAUTS.append(f"{l}-{t} : erreur JS {e}"))
                connexion(page, lang, theme) if not suffixe else None
                if suffixe:
                    page.goto(URL + "/")
                    page.wait_for_selector("#cx-u")
                    page.fill("#cx-u", UTILISATEUR)
                    page.fill("#cx-p", MDP)
                    page.press("#cx-p", "Enter")
                    page.wait_for_selector(".kpi-etats")
                parcours(page, lang, theme, suffixe)
                if not suffixe and (lang, theme) == VARIANTES[0]:
                    clavier(page)
                ctx.close()
        nav.close()
    if COPIE:
        COPIE.mkdir(parents=True, exist_ok=True)
        for f in sorted(OUT.glob("*.png")):
            shutil.copy2(f, COPIE / f.name)
    print(f"{len(list(OUT.glob('*.png')))} captures dans {OUT}")
    print("\n".join(DEFAUTS) or "aucun défaut détecté")
    return 1 if DEFAUTS else 0


if __name__ == "__main__":
    sys.exit(main())
