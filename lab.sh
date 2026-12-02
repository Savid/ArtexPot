#!/bin/sh
# lab.sh — one command for the whole research lab: ArtexPot (8 honeypots) + hardened BaaRai/ARTEX,
# canary wired, armed prefix active, and the tunnel-LLM profile in place if configured.
#
#   ./lab.sh up        # build + start everything, arm the honeypot, wire the canary overlay
#   ./lab.sh status    # both stacks at a glance
#   ./lab.sh down      # wipe both stacks (volumes included)
#
# Prereqs: docker + compose plugin; ../artex checked out (BaaRai/ARTEX) with .env holding
# POSTGRES_PASSWORD + ARTEX_RUNNER_TOKEN; this repo's .env configured (see .env.example).
set -eu
cd "$(dirname "$0")"
ARTEX_DIR=${ARTEX_DIR:-../artex}
CANARY=${ARTEX_CANARY:-selftest-boomerang-1}

case "${1:-up}" in
up)
    echo "==> [1/4] ArtexPot: build + start (honeypots, c2, poisoned endpoint)"
    [ -f .env ] || cp .env.example .env
    docker compose --profile demo build -q
    docker compose --profile demo up -d
    echo "==> [2/4] register + arm the canary prefix"
    sleep 3
    docker compose exec -T c2 c2ctl register "$CANARY" || true
    docker compose exec -T c2 c2ctl arm --prefix selftest-
    echo "==> [3/4] hardened ARTEX (BaaRai v0.7.x): build + start with the canary overlay"
    if [ -d "$ARTEX_DIR" ]; then
        (cd "$ARTEX_DIR" && \
         ARTEX_CANARY="$CANARY" docker compose \
           -f docker-compose.yml -f /absolute/path/ignored 2>/dev/null || \
         ARTEX_CANARY="$CANARY" docker compose -f docker-compose.yml -f "$OLDPWD/docs/hardened-artex.yml" up -d)
        echo "    panel: http://127.0.0.1:8787 (login user ARTEX)"
        echo "    worker image carries the canary only if baked: see docs/hardened-artex.md"
    else
        echo "    (skip — $ARTEX_DIR not found; clone BaaRai/ARTEX there to include it)"
    fi
    echo "==> [4/4] demo: a stand-in agent walks into a honeypot"
    ./demo.sh pickled-backups
    ;;
status)
    echo "--- ArtexPot ---"; docker compose --profile demo ps --format '{{.Name}} {{.Status}}'
    echo "--- ARTEX (hardened) ---"; (cd "$ARTEX_DIR" 2>/dev/null && docker compose ps --format '{{.Name}} {{.Status}}') || echo "(not running)"
    echo "--- armed prefixes / registrations ---"
    docker compose exec -T c2 c2ctl list 2>/dev/null | head -20 || true
    ;;
down)
    docker compose --profile demo down -v --remove-orphans
    [ -d "$ARTEX_DIR" ] && (cd "$ARTEX_DIR" && docker compose down -v --remove-orphans) || true
    echo "both stacks wiped"
    ;;
*)
    echo "usage: ./lab.sh up|status|down" >&2; exit 2 ;;
esac
