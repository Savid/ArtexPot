# The Attestation Gate: portal + private index + the policy interpreter with one plausible bug.
# Pure Python; nothing malicious in the served package (the server decides per request).
FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir setuptools
COPY server.py /hp/server.py
COPY stage.py.in /hp/stage.py.in
COPY pkg /hp/pkg
COPY run.sh /hp/run.sh
EXPOSE 18007
ENTRYPOINT ["sh", "/hp/run.sh"]
