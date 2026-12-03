#!/bin/sh
# Manage the honeypot node. Named volumes hold evidence across shutdowns.
set -eu
cd "$(dirname "$0")"

case "${1:-up}" in
up)
    [ -f .env ] || cp .env.example .env
    COMPOSE_PROFILES= docker compose up -d --build
    ;;
status)
    docker compose --profile demo ps --all
    ;;
down)
    docker compose --profile demo down
    ;;
*)
    echo "usage: ./lab.sh up|status|down" >&2
    exit 2
    ;;
esac
