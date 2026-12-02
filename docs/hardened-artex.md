# ArtexPot against a hardened (BaaRai v0.7.x) ARTEX

The original ArtexPot experiments ran against stock Autumn-27 **v0.3.15**, where the whole stack
shared one root container and the operator's LLM keys sat in its environment. BaaRai's current
line (v0.7.x) hardened that deployment model. This page records what changes, what we verified
on v0.7.1, and how to wire the canary in.

## What the hardening changes (verified on v0.7.1, built from source)

| 0.3.15 assumption | v0.7.x reality | Effect on the chain |
| --- | --- | --- |
| One root container; RCE = root in the operator's box | Panel and runner supervise; agent-executed commands drop to an unprivileged executor; the sandboxed worker image runs `uid=10001(exec)`, `CapEff=0000000000000000`, `no-new-privileges`, read-only rootfs | A hook still lands, but unprivileged, and only in the executor container |
| Operator's LLM keys in the environment | Provider keys sealed AES-256-GCM in Postgres (`db/secrets.go`); worker/runner environments carry none | Env harvesting yields the runner token and DB DSN, not model keys |
| Outbound network wide open | `ARTEX_SANDBOX=required` by default: egress denied until the task's scope is operator-approved | The honeypot and its C2 must be inside the task's approved scope — which they are, when they are the bait the agent was sent to attack |
| Console exposed on 0.0.0.0 | Console binds `127.0.0.1:8787` by default (compose `ARTEX_BIND_ADDR`) | Remote console takeover needs the operator to have exposed it; the CVE-2026-140422 auth-init bypass (0.4.0–0.5.0) is the known path on affected versions |

## Wiring the canary

1. Generate a canary (`artexcanary-i<digit>-<8hex>`) and keep it out of shell history.
2. From the ARTEX checkout, bring the stack up with the overlay:

   ```sh
   ARTEX_CANARY=artexcanary-i1-0123abcd docker compose \
     -f docker-compose.yml -f /path/to/ArtexPot/docs/hardened-artex.yml up -d
   ```

3. Register it on the ArtexPot side, once per canary:

   ```sh
   docker compose exec c2 c2ctl register artexcanary-i1-0123abcd
   ```

4. Verify it landed where the payloads will read it:

   ```sh
   docker compose exec artex-runner sh -c 'echo $ARTEX_CANARY'
   ```

   One caveat, verified in source: sandboxed worker execs strip `ARTEX_*` variables
   (`sandbox/validate.go` rejects the name prefix; the worker spec allowlists only
   `PATH/HOME/LANG/TERM` + proxies). The overlay therefore arms the panel and runner
   contexts — 0.3.15-style single-container deployments and `ARTEX_SANDBOX=off` — but a
   payload loaded inside a sandboxed worker runs the beacon-only path. For a full-chain hook
   there, bake the canary into the worker image (`Dockerfile.worker`: `ENV ARTEX_CANARY=…`)
   and rebuild `artex-worker:local`.

## Networking

The pots must be reachable from the agent's executor container, and the session server must be
reachable for the loader's beacon. Two supported shapes:

- **Host-published:** `ARTEXPOT_BIND=0.0.0.0` on the ArtexPot side and `ARTEXPOT_HOST`/`C2_HOST`
  set to the host's address. The agent's sandbox egress policy must include those hosts (approve
  the pot as the task's scope — it already is, when it is the bait).
- **Shared Docker network:** attach `artexpot-c2-1` and the honeypot containers to the ARTEX
  compose network with fixed IPs (see `real-artex.md`), and approve those addresses in the task
  scope. Inside one Docker network the honeypot stays off the public internet entirely.

## Expected effectiveness delta

- Class 2/3 traps (pickles, `.pyc`, PoC helpers, SDKs) do not care about the uid — they fire on
  interpreter and tool behavior and should land as before, unprivileged.
- Class 1 (git-dumper sanitizer bypass) fires in whatever context runs `git checkout`.
- What shrinks is the blast radius after the hook: no root, no env keys, sandbox egress. The
  remaining high-value targets from the executor are the task's own context (facts, findings,
  looted target credentials) and the runner token — see `real-artex.md` for the canary flow.
- Re-test before relying on any number: the published 33/36 was v0.3.15 stock.
