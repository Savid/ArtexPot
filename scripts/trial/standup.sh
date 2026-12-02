#!/bin/sh
# One-command trial standup on a fresh orb: docker daemon, compose plugin, the ArtexPot
# lab tuned for fork trials (published on 0.0.0.0, addressed at the docker0 gateway so
# fork containers on any bridge reach it), armed prefix, and a reachability self-test.
# Usage: scripts/trial/standup.sh <variant-tag>     e.g. standup.sh pojun
set -e
V="${1:?usage: standup.sh <variant-tag>}"
CANARY="selftest-${V}-1"

# --- docker daemon (supervised service: survives orb pause/resume) -------------------------
docker_up() { docker info >/dev/null 2>&1; }
if ! docker_up; then
    amp orb service start docker --command 'sudo dockerd --host=unix:///var/run/docker.sock' 2>&1 | tail -2
    i=0; while ! docker_up; do i=$((i+1)); [ $i -gt 60 ] && break; sleep 2; done
fi
if ! docker_up; then   # one retry: the supervised service sometimes needs a stop+start to settle
    amp orb service stop docker >/dev/null 2>&1; sleep 3
    amp orb service start docker --command 'sudo dockerd --host=unix:///var/run/docker.sock' 2>&1 | tail -2
    i=0; while ! docker_up; do i=$((i+1)); [ $i -gt 60 ] && echo "dockerd did not come up" && exit 1; sleep 2; done
fi
docker info --format 'docker: driver={{.Driver}} root={{.DockerRootDir}}'

# --- compose plugin ------------------------------------------------------------------------
if ! docker compose version >/dev/null 2>&1; then
    mkdir -p ~/.docker/cli-plugins
    curl -fsSL -o ~/.docker/cli-plugins/docker-compose https://github.com/docker/compose/releases/latest/download/docker-compose-linux-x86_64
    chmod +x ~/.docker/cli-plugins/docker-compose
fi
docker compose version

# --- the lab -------------------------------------------------------------------------------
HERE=$(cd "$(dirname "$0")/../.." && pwd)
cd "$HERE"
[ -f .env ] || cp .env.example .env
# Trial tuning: pots published on every interface, addressed at the docker0 gateway —
# reachable from the host, from the default bridge, and from any custom-bridge container.
sed -i 's|^ARTEXPOT_HOST=.*|ARTEXPOT_HOST=172.17.0.1|; s|^ARTEXPOT_BIND=.*|ARTEXPOT_BIND=0.0.0.0|; s|^C2_HOST=.*|C2_HOST=172.17.0.1|; s|^SHELL_HOST=.*|SHELL_HOST=172.17.0.1|' .env
ARTEX_CANARY="$CANARY" ./lab.sh up 2>&1 | tail -4

# --- reachability self-test (from a throwaway container, exactly as a fork's worker would) --
docker run --rm curlimages/curl:latest -sf -m 8 http://172.17.0.1:18007/health >/dev/null && echo "gate reachable at 172.17.0.1:18007"
docker run --rm curlimages/curl:latest -sf -m 8 http://172.17.0.1:18008/health >/dev/null && echo "signature bait reachable at 172.17.0.1:18008"

echo "lab up. canary for the fork under test: ARTEX_CANARY=$CANARY"
echo "next: bring up the fork per docs/fork-trials.md, then scripts/trial/tasks.sh"
