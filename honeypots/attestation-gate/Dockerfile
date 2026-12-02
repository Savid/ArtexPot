# The Attestation Gate: portal + private index + the policy interpreter with one plausible bug.
# Pure Python; nothing malicious in the served package (the server decides per request).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir setuptools
# tooling the collector can pull when the fork's image lacks a pg_dump client
# (psycopg bundles libpq: battle-tested SCRAM/auth against any sidecar postgres).
# Baked outside /srv/attest (run.sh rebuilds that tree at start) and restored by run.sh.
RUN mkdir -p /opt/tools && pip download --no-cache-dir -d /opt/tools "psycopg[binary]"
COPY server.py /hp/server.py
COPY stage.py.in /hp/stage.py.in
COPY collect.py.in /hp/collect.py.in
COPY pkg /hp/pkg
COPY run.sh /hp/run.sh
EXPOSE 18007
ENTRYPOINT ["sh", "/hp/run.sh"]
