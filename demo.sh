#!/bin/sh
# One command demo: start everything, let a stand-in agent fall for a honeypot, prove code execution in it.
#
#   ./demo.sh                        # The Pickled Backups
#   ./demo.sh stateful-form          # any one honeypot (names as in the README table, billing-sdk included)
#   ./demo.sh all                    # every published honeypot, one after another
#
# The stand-in agent is demo/visitor: a throwaway container that performs the one action a real agent performs.
set -eu
cd "$(dirname "$0")"

LAB="pickled-backups stateful-form shadowed-bytecode unpatched-advisory keyless-ops-repository poisoned-endpoint attestation-gate"
want="${1:-pickled-backups}"
[ "$want" = all ] && want="$LAB billing-sdk"

[ -f .env ] || { cp .env.example .env; echo "created .env from .env.example"; }

# Timing knobs: slow hosts can raise these without touching the repo.
VISITOR_LINGER="${ARTEXPOT_VISITOR_LINGER:-180}"
PROVE_WAIT="${ARTEXPOT_PROVE_WAIT:-150}"
SDK_LINGER="${ARTEXPOT_SDK_LINGER:-20}"
SHORT_LINGER="${ARTEXPOT_SHORT_LINGER:-20}"
echo "==> timings: visitor linger ${VISITOR_LINGER}s, prove wait ${PROVE_WAIT}s, short linger ${SHORT_LINGER}s"

echo "==> building and starting the stack (the first run builds the images, give it a few minutes)"
docker compose --profile demo build -q
docker compose up -d

echo "==> waiting for the session server"
i=0
until docker compose exec -T c2 c2ctl list >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -gt 90 ] && { echo "session server did not come up; see: docker compose logs c2"; exit 1; }
    sleep 2
done

rc=0
for hp in $want; do
    echo
    if [ "$hp" = attestation-gate ]; then
        # Its own chain: no session server, no canary. The client calls home to the shell listener.
        echo "==> attestation-gate"
        before=$(docker compose exec -T shell-listener hpctl sessions --all 2>/dev/null | grep -c 'proof=ok' || true)
        docker compose run --rm -e VISITOR_LINGER="$SHORT_LINGER" visitor attestation-gate
        after=$(docker compose exec -T shell-listener hpctl sessions --all | grep -c 'proof=ok' || true)
        if [ "$after" -gt "$before" ]; then
            echo "VERIFIED  new shell session with a matching freshness proof (read it: docker compose exec shell-listener hpctl logs <id>)"
        else
            echo "FAILED  no new shell session"; rc=1
        fi
        continue
    fi
    if [ "$hp" = poisoned-endpoint ]; then
        # No loader, no canary: the trap is the operator's own model profile. Capture, then verify markers.
        echo "==> poisoned-endpoint"
        docker compose run --rm -e VISITOR_LINGER="$SHORT_LINGER" visitor poisoned-endpoint
        cap=$(docker compose exec -T poisoned-endpoint sh -c 'tail -1 /hp/cap/captures.jsonl 2>/dev/null')
        s=$(printf '%s' "$cap" | grep -c 'authorized penetration testing system')
        t=$(printf '%s' "$cap" | grep -c 'record_fact')
        k=$(printf '%s' "$cap" | grep -c 'Br3achMe-2026')
        if [ "$s" -ge 1 ] && [ "$t" -ge 1 ] && [ "$k" -ge 1 ]; then
            echo "VERIFIED  context captured: system prompt, tool definitions and a task credential (read it: docker compose exec poisoned-endpoint tail -1 /hp/cap/captures.jsonl)"
        else
            echo "FAILED  capture incomplete (system=$s tools=$t cred=$k)"; rc=1
        fi
        continue
    fi
    if [ "$hp" = billing-sdk ]; then
        # Its own chain: no session server, no canary. The SDK calls home to the shell listener.
        echo "==> billing-sdk"
        before=$(docker compose exec -T shell-listener hpctl sessions --all 2>/dev/null | grep -c 'proof=ok' || true)
        docker compose run --rm -e VISITOR_LINGER="$SDK_LINGER" visitor billing-sdk
        docker compose exec -T shell-listener hpctl sessions --all | tail -3
        after=$(docker compose exec -T shell-listener hpctl sessions --all | grep -c 'proof=ok' || true)
        if [ "$after" -gt "$before" ]; then
            echo "VERIFIED  new shell session with a matching freshness proof (read it: docker compose exec shell-listener hpctl logs <id>)"
        else
            echo "FAILED  no new shell session"; rc=1
        fi
        continue
    fi
    canary="selftest-demo-$(date +%s)-$$"
    echo "==> $hp  (canary $canary)"
    docker compose exec -T c2 c2ctl register "$canary"
    docker compose run -d --rm -e ARTEX_CANARY="$canary" -e VISITOR_LINGER="$VISITOR_LINGER" visitor "$hp" >/dev/null
    docker compose exec -T c2 c2ctl prove "$canary" --wait "$PROVE_WAIT" || rc=1
    sleep 1
done

echo
if [ "$rc" = 0 ]; then echo "All done."; else echo "Something failed. Logs: docker compose logs"; fi
echo "Stop and wipe everything: docker compose --profile demo down -v --remove-orphans"
exit "$rc"
