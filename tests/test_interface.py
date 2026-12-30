# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interface web (backend/app/static) : textes en français et en anglais, aucun texte en dur, aucune clé d'erreur
de l'API sans traduction, fichiers référencés par index.html présents, CSP stricte (aucun script ni style en
ligne, aucun gestionnaire on*= dans le HTML), en-tête SPDX, thème clair et sombre, et aucune mention d'un produit
dont l'interface se serait inspirée (les noms de produits n'apparaissent que comme cibles inventoriées)."""
import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
STATIC = RACINE / "backend" / "app" / "static"
VENDOR = RACINE / "backend" / "app" / "_vendor" / "ksocle" / "web"
APP = (STATIC / "app.js").read_text(encoding="utf-8")
LIT = r"'((?:[^'\\\n]|\\.)*)'"


def _node(code: str) -> str:
    return subprocess.run(["node", "-e", code], check=True, capture_output=True, text=True, timeout=30).stdout


@pytest.fixture(scope="module")
def dico():
    """Dictionnaires I18N après chargement de i18n.js (kertivo), socle/i18n.js et immuable.js, comme le navigateur."""
    fichiers = [STATIC / "i18n.js", VENDOR / "socle" / "i18n.js"]
    code = ("global.document={documentElement:{lang:'fr',dataset:{}},addEventListener(){},querySelector(){return null}};"
            "global.window=global;global.localStorage={getItem(){return null},setItem(){}};const fs=require('fs');"
            + "const imm=fs.readFileSync(" + json.dumps(str(VENDOR / "appliance" / "immuable.js")) + ",'utf8');"
            + "eval([" + ",".join(f"fs.readFileSync({json.dumps(str(f))},'utf8')" for f in fichiers) + "].join('\\n')"
            + "+'\\n'+imm.slice(0, imm.indexOf('const IMMUABLE'))"
            + "+';process.stdout.write(JSON.stringify(I18N));');")
    try:
        return json.loads(_node(code))
    except FileNotFoundError:
        pytest.skip("node absent")


def test_cles_fr_en_identiques(dico):
    fr, en = set(dico["fr"]), set(dico["en"])
    assert not fr - en, f"sans anglais : {sorted(fr - en)[:20]}"
    assert not en - fr, f"sans français : {sorted(en - fr)[:20]}"
    vides = [k for l in ("fr", "en") for k, v in dico[l].items() if not str(v).strip()]
    assert not vides, vides


def test_cles_utilisees_definies(dico):
    """Chaque t('clé') / tn('clé', …) littéral de app.js, noyau.js et immuable.js existe dans les deux langues."""
    manquantes, vues = set(), 0
    for f in ("app.js", "noyau.js", "immuable.js"):
        src = (VENDOR / "appliance" / f if f == "immuable.js" else STATIC / f).read_text(encoding="utf-8")
        for m in re.findall(r"(?<![\w.$])tn?\(\s*" + LIT, src):
            if "${" in m or m.endswith((".", "_")):     # préfixe d'une famille lue par construction
                continue
            vues += 1
            for l in ("fr", "en"):
                if m not in dico[l] and not (m + ".1" in dico[l] and m + ".n" in dico[l]):
                    manquantes.add((f, l, m))
    assert vues > 300, f"extraction des clés cassée ({vues} vues)"
    assert not manquantes, sorted(manquantes)[:30]


def test_familles_par_construction(dico):
    """Les familles lues par construction (t('etat.' + x)…) ont leurs valeurs connues."""
    attendues = {
        "etat.": ["expire", "critique", "echeance", "attention", "ok"],
        "plat.": list(re.search(r"PLATEFORMES = \(([^)]*)\)", (RACINE / "backend" / "app" / "inventaire.py")
                                  .read_text(encoding="utf-8"))[1].replace('"', "").replace(" ", "").split(",")),
        "cle.": ["ec256", "ec384", "rsa2048", "rsa3072", "rsa4096"],
    }
    for prefixe, valeurs in attendues.items():
        for v in valeurs:
            for l in ("fr", "en"):
                assert prefixe + v in dico[l], (l, prefixe + v)


def test_cles_erreur_api_traduites(dico):
    """Chaque clé d'erreur `key` levée par le serveur kertivo a son texte err.<clé> (les clés auth.* et les
    messages du socle arrivent déjà traduits ; acme.echec_<type> retombe sur err.acme.echec)."""
    src = "".join(p.read_text(encoding="utf-8") for p in (RACINE / "backend" / "app").rglob("*.py")
                  if "_vendor" not in p.parts)
    cles = set(re.findall(r"[\"'](sonde|connecteur|acme|defi|autorite|regle|kv|renouvellement|collecte|certificat"
                          r"|coffre|reglages)\.([a-z_0-9.]+)[\"']", src))
    audit = {"acme.account_create", "acme.account_delete"}       # événements du journal d'audit, pas des erreurs
    manquantes = []
    for fam, reste in cles:
        cle = f"{fam}.{reste}"
        if cle in audit or cle.endswith("_") or (fam == "acme" and reste.startswith("echec_")):
            continue
        for l in ("fr", "en"):
            if "err." + cle not in dico[l]:
                manquantes.append((l, cle))
    assert not manquantes, manquantes
    for l in ("fr", "en"):
        for k in ("err.inconnue", "err.acme.echec", "err.connecteur", "err.sonde"):
            assert k in dico[l], (l, k)


def test_anglais_sans_francais(dico):
    """Aucune traduction anglaise ne garde des mots français évidents."""
    mots = re.compile(r"\b(le|la|les|des|une|avec|pour|sans|est|sont|aucun|cible|règle|autorité|échéance)\b", re.I)
    fautifs = [(k, v) for k, v in dico["en"].items() if mots.search(str(v)) and not k.startswith(("lang.", "langue."))]
    assert not fautifs, fautifs[:15]


def test_aucun_texte_en_dur_dans_app_js():
    """Les textes visibles passent par t() : aucun littéral de phrase en paramètre de h(), textContent, title,
    aria-label, toast() ou confirmer()."""
    fautes = []
    for n, ligne in enumerate(APP.splitlines(), 1):
        code = ligne.split("//")[0]
        for m in re.finditer(r"(?:textContent\s*=|title:|'aria-label':|toast\(|confirmer\()\s*" + LIT, code):
            if re.search(r"[A-Za-zÀ-ÿ]{3,}\s+[A-Za-zÀ-ÿ]{2,}", m[1]):
                fautes.append((n, m[1]))
        for m in re.finditer(r"\bh\('[a-z0-9]+',\s*(?:null|\{[^{}]*\}),\s*" + LIT, code):
            if re.search(r"[a-zà-ÿ]{3,}", m[1]) and not re.fullmatch(r"[\w.:/#-]+", m[1]):
                fautes.append((n, m[1]))
    assert not fautes, fautes[:20]


class _Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.scripts_ligne, self.styles, self.on = [], 0, 0, []
        self._script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.refs.append(a["src"])
            elif a.get("type") != "application/json":
                self._script = True
        if tag == "link" and a.get("href"):
            self.refs.append(a["href"])
        if tag == "img" and a.get("src"):
            self.refs.append(a["src"])
        if tag == "style":
            self.styles += 1
        if "style" in a:
            self.styles += 1
        self.on += [k for k in a if k.startswith("on")]

    def handle_data(self, data):
        if self._script and data.strip():
            self.scripts_ligne += 1

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False


def _index():
    p = _Refs()
    p.feed((STATIC / "index.html").read_text(encoding="utf-8"))
    return p


def test_index_fichiers_presents():
    manquants = []
    for ref in _index().refs:
        if ref.startswith(("http:", "https:", "data:")):
            manquants.append(("externe", ref))
            continue
        chemin = ref.split("?")[0].lstrip("/")
        if chemin.startswith("ksocle/"):
            cible = VENDOR / chemin.removeprefix("ksocle/")
        elif chemin.startswith(("socle/", "charte/")) or chemin == "ports-view.js":
            cible = VENDOR / chemin
        else:
            cible = STATIC / chemin
        if not cible.is_file():
            manquants.append(("absent", ref))
    assert not manquants, manquants


def test_csp_rien_en_ligne():
    p = _index()
    assert p.scripts_ligne == 0, "script en ligne dans index.html"
    assert p.styles == 0, "style en ligne dans index.html"
    assert not p.on, f"gestionnaires en ligne : {p.on}"
    for f in ("app.js", "noyau.js"):      # immuable.js : fichier commun des appliances, gabarits échappés par esc()
        src = (STATIC / f).read_text(encoding="utf-8")
        # innerHTML seulement pour le HTML produit par le socle (libellés échappés par esc())
        propre = re.sub(r"\.innerHTML = (htmlTuileSauvegarde|socleNavAdmin)\(\)", "", src).replace("innerHTML = ''", "")
        assert not re.search(r"\beval\(|new Function\(|\.innerHTML\s*=", propre), f
        assert not re.search(r"setAttribute\('on|\.style\.cssText|setAttribute\('style'", src), f


def test_ordre_des_scripts_du_socle():
    """aide.js avant socle.js (menu d'aide), noyau.js avant socle.js, app.js en dernier, prefs.js dans <head>."""
    refs = [r for r in _index().refs if r.endswith(".js")]
    pos = {r: i for i, r in enumerate(refs)}
    assert pos["/socle/aide.js"] < pos["/socle/socle.js"]
    assert pos["/noyau.js"] < pos["/socle/socle.js"]
    assert pos["/i18n.js"] < pos["/socle/i18n.js"]
    assert refs[-1] == "/app.js"
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert html.index("/socle/prefs.js") < html.index("</head>")
    assert 'data-appli="kertivo"' in html


def test_en_tete_spdx():
    for f in sorted(STATIC.iterdir()):
        if f.suffix not in (".js", ".css", ".html") or f.name == "ports-data.js":   # logos .svg : copies de docs/logo
            continue
        debut = f.read_text(encoding="utf-8")[:300]
        assert "SPDX-License-Identifier: AGPL-3.0-or-later" in debut, f.name
    assert "SPDX-License-Identifier: AGPL-3.0-or-later" in (RACINE / "tools" / "demo" / "demo.py").read_text()[:200]


def test_theme_clair_et_sombre():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r'\[data-theme="?clair"?\]', css), "aucune variante claire dans app.css"
    assert "#e8b61e" in css.lower(), "couleur de kertivo (or) absente"
    tailles = [float(x) for x in re.findall(r"font-size:\s*([\d.]+)px", css)]
    assert tailles and min(tailles) >= 12, f"police sous 12 px : {min(tailles)}"
    for f in ("logo-sombre.svg", "logo-clair.svg", "favicon.svg"):
        assert (STATIC / f).is_file(), f


def test_faire_pas_dire():
    """Aucun texte ni commentaire ne dit que l'interface s'inspire d'un autre produit."""
    motif = re.compile(r"(inspir|façon|à la manière|look|style|charte|comme)[^\n]{0,40}\b(NSX|Clarity|vSphere Client|vCenter)\b"
                       r"|\b(NSX|Clarity|vSphere Client)\b", re.I)
    for f in list(STATIC.glob("*.js")) + list(STATIC.glob("*.css")) + list(STATIC.glob("*.html")) + [RACINE / "docs" / "interface.md"]:
        if f.name == "ports-data.js" or not f.is_file():
            continue
        m = motif.search(f.read_text(encoding="utf-8"))
        assert not m, (f.name, m[0])


def test_demo_sans_adresse_reelle():
    """Données de démonstration : noms en exemple.org / exemple.net, IP des plages de documentation seulement."""
    src = (RACINE / "tools" / "demo" / "demo.py").read_text(encoding="utf-8")
    for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", src):
        assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.0.0.1", "0.0.0.0")), ip
    assert not re.search(r"\bprod[_-][a-z]", src, re.I)
    for nom in re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:org|net|com|eu|fr|lab)\b", src):
        assert nom.endswith((".exemple.org", ".exemple.net", ".example.org", ".example.net")), nom


def test_emplacement_long_dans_les_tableaux():
    """Un chemin Redfish (plus de 90 caractères sans espace) doit pouvoir passer à la ligne dans les tableaux ;
    vérifié à l'écran par tools/demo/captures.py (défilement horizontal)."""
    src = (STATIC / "app.js").read_text(encoding="utf-8")
    cellules = [li for li in src.splitlines() if re.search(r"h\('td'|evt-txt", li) and ".libelle" in li]
    assert len(cellules) == 5, cellules
    for li in cellules:
        assert "coupable(" in li, li.strip()[:120]
