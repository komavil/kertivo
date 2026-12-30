# SPDX-License-Identifier: AGPL-3.0-or-later
import os
import sys
from pathlib import Path

import pytest

ICI = Path(__file__).resolve().parent
sys.path.insert(0, str(ICI.parent / "backend"))
sys.path.insert(0, str(ICI))
os.environ.setdefault("KERTIVO_DONNEES_TEST", "1")


@pytest.fixture(autouse=True)
def boucle_locale_permise(monkeypatch, request):
    """Les serveurs jetables des tests écoutent sur 127.0.0.1 ; test_adresses.py garde la règle entière."""
    from app import adresses
    monkeypatch.setattr(adresses, "_admises", ())
    if request.module.__name__ != "test_adresses":
        monkeypatch.setattr(adresses, "REFUSES", tuple(r for r in adresses.REFUSES if not r.is_loopback))
