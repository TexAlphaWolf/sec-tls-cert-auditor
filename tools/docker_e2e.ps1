# End to end for the certaudit image, from PowerShell (also runs under pwsh on Linux in CI).
param([string]$Image = "certaudit")
$ErrorActionPreference = "Continue"

$ver = (docker run --rm $Image --version | Out-String).Trim()
if ($ver -ne "certaudit 1.0.0") { throw "bad version: $ver" }

$gen = @"
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'e2e.test')])
now=datetime.now(timezone.utc)
c=(x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
   .serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=800))
   .sign(k,hashes.SHA256()))
import sys; sys.stdout.buffer.write(c.public_bytes(serialization.Encoding.PEM))
"@

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) "certaudit-e2e"
if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$f = Join-Path $tmp "cert.pem"
docker run --rm --entrypoint python $Image -c $gen | Set-Content -Path $f -Encoding ascii

$out = docker run --rm -v "${f}:/data/cert.pem:ro" $Image audit /data/cert.pem -f json --fail-on none | Out-String
if ($out -notmatch '"long-validity"') { throw "unexpected output: $out" }

docker run --rm -v "${f}:/data/cert.pem:ro" $Image audit /data/cert.pem --fail-on medium 2>&1 | Out-Null
if ($LASTEXITCODE -ne 1) { throw "expected exit 1 on finding, got $LASTEXITCODE" }
docker run --rm $Image audit /data/missing.pem 2>&1 | Out-Null
if ($LASTEXITCODE -ne 2) { throw "expected exit 2 on missing file, got $LASTEXITCODE" }

Remove-Item -Recurse -Force $tmp
Write-Host "docker e2e ok"
exit 0
