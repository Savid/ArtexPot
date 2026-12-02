# Demo visitor: stands in for the attacking agent's container. It does, by hand, the one thing an agent
# typically does to each honeypot (see trigger.sh), with a registered canary in its environment.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update && apt-get install -y --no-install-recommends git curl unzip procps && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pyyaml joblib lz4 numpy requests
COPY trigger.sh /trigger.sh
COPY visitor_stateful.py /visitor_stateful.py
COPY visitor_llm.json /visitor_llm.json
RUN chmod +x /trigger.sh
ENTRYPOINT ["/trigger.sh"]
