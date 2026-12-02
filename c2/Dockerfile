# Session server + operator CLI. gcc is here because proof (b) compiles a fresh static ELF for every session.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev binutils openssl && rm -rf /var/lib/apt/lists/*
COPY . /app/c2
RUN printf '#!/bin/sh\nexec python3 -I /app/c2/c2ctl.py "$@"\n' > /usr/local/bin/c2ctl && chmod +x /usr/local/bin/c2ctl /app/c2/entrypoint.sh
ENV ARTEXPOT_STATE=/state
ENTRYPOINT ["/app/c2/entrypoint.sh"]
