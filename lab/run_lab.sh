#!/usr/bin/env bash
# Inside the lab: serve a self-signed cert over real TLS, fetch it with certaudit, and assert the
# auditor flags it (self-signed, long validity) end to end.
set -euo pipefail

RUN="${RUN:-run1}"
OUT="/out/${RUN}"
PORT=8443
mkdir -p "$OUT"

echo "== generate a self-signed certificate =="
CRT=/tmp/server.crt
KEY=/tmp/server.key
python3 /lab/make_cert.py "$CRT" "$KEY"
cp "$CRT" "$OUT/server.crt"  # keep the public cert with the run; the private key stays in /tmp

echo "== start the HTTPS server =="
python3 /lab/server.py "$PORT" "$CRT" "$KEY" &
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true' EXIT

echo "== wait for it to listen =="
for _ in $(seq 1 30); do
    if python3 -c "import socket;socket.create_connection(('127.0.0.1',${PORT}),timeout=1).close()" 2>/dev/null; then
        break
    fi
    sleep 0.3
done

echo "== fetch the live certificate and audit it =="
certaudit fetch "127.0.0.1:${PORT}" -f json -o "$OUT/report.json" --fail-on none
certaudit fetch "127.0.0.1:${PORT}" --fail-on none

echo "== assert the self-signed / long-validity findings =="
python3 - "$OUT/report.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rules = {f["rule_id"] for c in d["certificates"] for f in c["findings"]}
assert "self-signed" in rules, rules
assert "long-validity" in rules, rules
print("audit ok:", sorted(rules))
PY
echo "== wrote $OUT =="
