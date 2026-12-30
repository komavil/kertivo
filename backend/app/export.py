# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fichiers à télécharger pour installer un certificat là où kertivo n'a pas d'API d'installation : archive PEM
(certificat, chaîne, clé), PKCS#12 protégé par mot de passe, et paquet Windows (PKCS#12 + script PowerShell qui
l'importe dans le magasin de l'ordinateur et l'attache à l'écouteur WinRM HTTPS et / ou à RDP).

Windows : `Import-PfxCertificate` (module PKI), écouteur WinRM par `Set-WSManInstance winrm/config/Listener
-SelectorSet @{Address='*';Transport='HTTPS'} -ValueSet @{CertificateThumbprint=…}` (création par
`New-WSManInstance` s'il n'existe pas), RDP par la propriété `SSLCertificateSHA1Hash` de la classe CIM
`Win32_TSGeneralSetting` (espace root\\cimv2\\TerminalServices). L'empreinte attendue par Windows est le SHA-1 du
certificat (identifiant du magasin, pas un contrôle de sécurité).
Sources : https://learn.microsoft.com/en-us/powershell/module/pki/import-pfxcertificate,
https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/set-wsmaninstance,
https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/new-wsmaninstance,
https://learn.microsoft.com/en-us/windows/win32/termserv/win32-tsgeneralsetting (consultées le 2026-12-28).
Chiffrement du PKCS#12 : PBES2 AES-256-CBC + HMAC-SHA256 (accepté par Windows Server 2019 / Windows 10 1709 et
suivants ; Windows Server 2016 ne lit que 3DES : non proposé)."""
from __future__ import annotations

import hashlib
import io
import re
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.primitives.serialization.pkcs12 import PBES

NOM_FICHIER_RE = re.compile(r"[^A-Za-z0-9._-]+")


def nom_fichier(s: str) -> str:
    return (NOM_FICHIER_RE.sub("-", s).strip("-.") or "certificat")[:60]


def pfx(cert_pem: str, cle_pem: str, chaine_pem: list[str], mot_de_passe: str, nom: str = "kertivo") -> bytes:
    if len(mot_de_passe) < 12:
        raise ValueError("mot de passe du PKCS#12 : 12 caractères au moins")
    c = x509.load_pem_x509_certificate(cert_pem.encode())
    k = serialization.load_pem_private_key(cle_pem.encode(), None)
    ch = [x509.load_pem_x509_certificate(p.encode()) for p in chaine_pem]
    chiffre = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(100000)
               .key_cert_algorithm(PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256())
               .build(mot_de_passe.encode()))
    return pkcs12.serialize_key_and_certificates(nom.encode()[:64], k, c, ch or None, chiffre)


def archive_pem(cert_pem: str, chaine_pem: list[str], cle_pem: str | None, nom: str) -> bytes:
    b = io.BytesIO()
    n = nom_fichier(nom)
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{n}.crt", cert_pem)
        z.writestr(f"{n}-chaine.crt", "".join(chaine_pem))
        z.writestr(f"{n}-complet.crt", cert_pem + "".join(chaine_pem))
        if cle_pem:
            z.writestr(f"{n}.key", cle_pem)
    return b.getvalue()


SCRIPT = r"""# SPDX-License-Identifier: AGPL-3.0-or-later
# Installation du certificat {cn} (produit par kertivo) sur ce serveur Windows.
# A lancer dans une console PowerShell en administrateur, dans le dossier du fichier {pfx}.
#   .\installer-certificat.ps1 -WinRM -RDP
# Empreinte SHA-1 attendue (identifiant du magasin Windows) : {sha1}
[CmdletBinding()]
param([switch]$WinRM, [switch]$RDP)
$ErrorActionPreference = 'Stop'
$fichier = Join-Path $PSScriptRoot '{pfx}'
$mdp = Read-Host -AsSecureString 'Mot de passe du fichier PKCS#12 / PKCS#12 password'
$c = Import-PfxCertificate -FilePath $fichier -CertStoreLocation Cert:\LocalMachine\My -Password $mdp
if ($c.Thumbprint -ne '{sha1}') {{ throw "Empreinte inattendue : $($c.Thumbprint)" }}
Write-Host "Certificat importe dans LocalMachine\My : $($c.Thumbprint)"
if ($WinRM) {{
  $sel = @{{Address='*'; Transport='HTTPS'}}
  $ecouteur = Get-WSManInstance winrm/config/Listener -Enumerate | Where-Object {{ $_.Transport -eq 'HTTPS' -and $_.Address -eq '*' }}
  if ($ecouteur) {{
    Set-WSManInstance winrm/config/Listener -SelectorSet $sel -ValueSet @{{CertificateThumbprint=$c.Thumbprint}} | Out-Null
  }} else {{
    New-WSManInstance winrm/config/Listener -SelectorSet $sel -ValueSet @{{Hostname='{cn}'; CertificateThumbprint=$c.Thumbprint}} | Out-Null
  }}
  Write-Host 'Ecouteur WinRM HTTPS (5986) : nouveau certificat'
}}
if ($RDP) {{
  $ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
  Set-CimInstance -InputObject $ts -Property @{{SSLCertificateSHA1Hash=$c.Thumbprint}}
  Write-Host 'RDP (3389) : nouveau certificat (sessions suivantes)'
}}
"""


def paquet_windows(cert_pem: str, cle_pem: str, chaine_pem: list[str], mot_de_passe: str) -> bytes:
    c = x509.load_pem_x509_certificate(cert_pem.encode())
    cn_attr = c.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    cn = str(cn_attr[0].value) if cn_attr else "serveur"
    if not re.fullmatch(r"[A-Za-z0-9.*-]{1,253}", cn):
        cn = "serveur"                        # jamais de texte libre recopié dans le script
    sha1 = hashlib.sha1(c.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    nom = nom_fichier(cn.replace("*", "joker"))
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{nom}.pfx", pfx(cert_pem, cle_pem, chaine_pem, mot_de_passe, cn))
        z.writestr("installer-certificat.ps1", SCRIPT.format(cn=cn, pfx=f"{nom}.pfx", sha1=sha1))
        z.writestr(f"{nom}-chaine.crt", "".join(chaine_pem))
    return b.getvalue()
