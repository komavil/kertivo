# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dépendances de l'image Docker : verrou complet à empreintes (requirements.lock, --require-hashes), revue 0.0.1 S-05."""
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def _entrees(texte: str) -> dict[str, tuple[str, int]]:
    """Fichier de pip -> {nom normalisé: (version, nombre d'empreintes)}."""
    out, courant = {}, None
    for ligne in texte.splitlines():
        s = ligne.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s\\;]+)", s)
        if m:
            courant = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            out[courant] = (m.group(2), 0)
        if courant and "--hash=sha256:" in s:
            v, n = out[courant]
            out[courant] = (v, n + s.count("--hash=sha256:"))
    return out


def test_verrou_complet_et_a_empreintes():
    voulu = _entrees((RACINE / "requirements.txt").read_text())
    verrou = _entrees((RACINE / "requirements.lock").read_text())
    assert voulu, "requirements.txt vide ?"
    for nom, (v, _) in voulu.items():
        assert nom in verrou and verrou[nom][0] == v, f"{nom}=={v} absent du verrou : régénérer requirements.lock"
    for nom, (v, n) in verrou.items():
        assert n >= 1, f"{nom}=={v} sans empreinte"
        assert re.fullmatch(r"[0-9][0-9A-Za-z.+!-]*", v), f"{nom} : version non exacte {v}"
    assert {"starlette", "pydantic-core", "anyio", "h11", "httpcore", "cffi", "pynacl"} <= set(verrou)


def test_dockerfile_installe_le_verrou_avec_empreintes():
    d = (RACINE / "Dockerfile").read_text()
    assert re.search(r"pip install [^\n]*--require-hashes[^\n]*--no-deps[^\n]*-r /tmp/requirements\.lock", d)
    assert "COPY requirements.lock" in d and "requirements.txt" not in d.split("FROM", 1)[1].split("pip check")[0]
    assert re.search(r"^FROM [^\s]+@sha256:[0-9a-f]{64}$", d, re.M)
