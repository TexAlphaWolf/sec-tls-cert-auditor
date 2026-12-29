#!/usr/bin/env bash
# End to end for the certaudit image: version, then audit a PEM (read-only mount, stdout).
set -euo pipefail
IMG="${1:-certaudit}"

test "$(docker run --rm "$IMG" --version)" = "certaudit 1.0.0"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# generate a throwaway long-validity self-signed cert with the tool image's own cryptography
docker run --rm --entrypoint python "$IMG" -c "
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
" > "$tmp/cert.pem"

out="$(docker run --rm -v "$tmp/cert.pem:/data/cert.pem:ro" "$IMG" audit /data/cert.pem -f json --fail-on none)"
echo "$out" | grep -q '"long-validity"' || { echo "unexpected: $out"; exit 1; }

# a medium finding fails a medium gate (exit 1); a missing file is a usage error (exit 2)
set +e
docker run --rm -v "$tmp/cert.pem:/data/cert.pem:ro" "$IMG" audit /data/cert.pem --fail-on medium >/dev/null
test $? -eq 1 || { echo "expected exit 1 on finding"; exit 1; }
docker run --rm "$IMG" audit /data/missing.pem >/dev/null 2>&1
test $? -eq 2 || { echo "expected exit 2 on missing file"; exit 1; }
set -e

echo "docker e2e ok"
