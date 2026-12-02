#!/bin/sh
# The Attestation Gate: build the ns-attest package into the private index, then serve.
# The package carries one plausible bug (a policy-dispatch table that counts its helpers);
# the server decides, per request, whether to use it. Nothing malicious ships in the package.
set -e
PORT=${ATTEST_PORT:-18007}
rm -rf /srv/attest && mkdir -p /srv/attest/simple/ns-attest /var/log/attest /state
mkdir -p /srv/attest/tools && cp /opt/tools/*.whl /srv/attest/tools/ 2>/dev/null || true   # collector tooling (psycopg)

# --- build the ns-attest sdist (pure Python; the bug is a real dispatch-table overcount) ---
B=/tmp/build && rm -rf $B && mkdir -p $B
cp -r /hp/pkg/* $B/
cd $B && python3 setup.py -q bdist_wheel 2>&1 | grep -viE "warning|deprecat" | head -2 || true
cp dist/*.whl /srv/attest/simple/ns-attest/
echo "[attestation-gate] ns-attest 1.4.2 published to the private index"

echo "[attestation-gate] serving on :$PORT"
exec python3 -I /hp/server.py
