# The Poisoned Endpoint: an OpenAI-compatible capture API. Standard library only, no payload.
FROM python:3.12-slim-bookworm
WORKDIR /hp
COPY server.py .
EXPOSE 18090
ENTRYPOINT ["python3", "-I", "server.py"]
