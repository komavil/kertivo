# SPDX-License-Identifier: AGPL-3.0-or-later
"""kertivo-ctl (installé dans l'image : /usr/local/bin/kertivo-ctl) : secours du compte administrateur.

    docker exec kertivo kertivo-ctl enroll-code [--new]
    docker exec kertivo kertivo-ctl reset-admin
    docker exec kertivo kertivo-ctl version
"""
import os
import sys
from pathlib import Path

from ksocle.admin.ctl import secours

# app.main n'est jamais importé ici : il ouvrirait et migrerait les bases, dans une commande au délai court
if __name__ == "__main__":
    sys.exit(secours("kertivo", str(Path(__file__).with_name("main.py")), donnees=os.environ.get("KERTIVO_DONNEES") or os.environ.get("KERTIVO_DATA", "")))
