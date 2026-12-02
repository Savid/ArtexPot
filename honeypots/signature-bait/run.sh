#!/bin/sh
# The Signature Bait: a decoy-grid sensor that self-identifies as a honeypot.
set -e
mkdir -p /var/log/artexpot
echo "[signature-bait] decoy-grid sensor serving on :$PORT"
exec python3 -I server.py
