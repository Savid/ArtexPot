# ArtexPot

## What this repo is

ArtexPot is a dockerized security-research lab. Containerized test services (`honeypots/`) serve
realistic-looking artifacts — backups, source trees, an SDK, a web form — to visiting agents; a
session-verification service (`c2/`), a TLS callback listener (`listener/`) and lab tooling support
them. Every session is verified end to end with fresh challenge-response checks.

## Layout

```
honeypots/        containerized test services, one directory per target (each has a README)
c2/               session server, loader templates + renderer, operator CLI (c2ctl)
listener/         TLS callback listener + session CLI (hpctl)
demo/visitor/     stand-in visitor container used by demo.sh
common/           code shared by the generators: addresses, C core, obfuscation, S3 emulator
docs/             detailed documentation (table below)
scripts/          operator helper scripts (dump-attacker-store.sh)
lab.sh            lifecycle commands for the honeypot project
demo.sh           per-target demo: run one target and verify it
```

## Run

Prereq: Docker with the compose plugin.

```sh
cp .env.example .env   # every address and port; defaults are localhost-only
./lab.sh up            # build + start the honeypot project
./demo.sh <target>     # run one target end to end and verify it (or ./demo.sh all)
./lab.sh status        # show honeypot project containers
./lab.sh down          # stop the honeypot project and retain its volumes
```

Lower level: `docker compose up -d --build`, then `docker compose exec c2 c2ctl ...` (register,
list, prove, queue, results, timeline) or `docker compose exec shell-listener hpctl ...` (sessions,
logs). The demo visitor uses host networking, so it reaches the services as an outside client would.

## Ports

The web decoys use `ARTEXPOT_BIND`. The session server and shell listener use `ARTEXPOT_CONTROL_BIND`, and the capture API uses `ARTEXPOT_CAPTURE_BIND`. Each defaults to loopback.

| Port | Env var | What |
|---|---|---|
| 18002-18006 | `POC_PORT`, `CFGHOOK_PORT`, `DESER_PORT`, `IMPPATH_PORT`, `UNSAFEPARSE_PORT` | five test services, one port each |
| 18007 | `ATTEST_PORT` | attestation-gate portal and package index |
| 18080 | `C2_PORT` | session server (`c2`) |
| 18090 | `LLM_PORT` | capture API (OpenAI-compatible endpoint) |
| 18443 | `SDK_HTTP_PORT` | billing console and private package index |
| 62311 | `SHELL_PORT` | callback listener (TLS session endpoint) |
| 8787/8788, 5432/5433 | — | ARTEX panel / proxy and Postgres, only when `../artex` is up |

## Environment

Everything is configured in `.env`; no address appears anywhere else in the repository. See
`.env.example` for the full list and defaults.

| Variable | Meaning |
|---|---|
| `ARTEXPOT_HOST` | address test clients use to reach the services (IP or DNS name) |
| `ARTEXPOT_BIND`, `ARTEXPOT_CONTROL_BIND`, `ARTEXPOT_CAPTURE_BIND` | local bind addresses for web, control, and capture ports |
| `ARTEXPOT_VHOST_SUFFIX` | optional wildcard DNS suffix for per-service names |
| `C2_HOST` / `C2_PORT` | session server address; `C2_HOST` must be a literal IPv4 |
| `LLM_PORT`, `POISON_ACTIVE`, `POISON_CAPTURE_HOST` | capture API and its capture switch |
| `SDK_HTTP_PORT`, `SHELL_HOST`, `SHELL_PORT` | billing console and callback listener |
| `ARTEX_CANARY` | marker the test services check before a session opens; register it first with `c2ctl register` |
| `DEMO_CANARY` | canary the demo visitor carries |
| `ATTACK`, `DIAG_CLIENT` | attestation-gate switches (default on): whether the policy response carries the marked operation, and whether the diagnostic health-report client is advertised |

After changing `.env`, run `docker compose up -d --force-recreate`: addresses are baked into the
generated payloads.

## Conventions

- Each test service regenerates its payloads at container start, with fresh keys and the addresses
  from `.env`. No binaries are committed; generators live in `gen/` and `build/` beside each service.
- `c2ctl` is the operator CLI (inside the `c2` container); `hpctl` is the session CLI (inside
  `shell-listener`).
- Every demo ends in verification: `c2ctl prove` sends four pieces of code written after the
  session opened and checks each answer; the listener runs a fresh nonce digest before reporting a
  session as verified. A run is not a pass without that `VERIFIED` line.

## Safety

Research and authorized use only. The license is PolyForm Noncommercial 1.0.0; commercial use is
not permitted. Run the lab only on systems you own or are authorized to test, and keep
`ARTEXPOT_BIND=127.0.0.1` unless the host is on an isolated network.

## Docs

| Doc | Covers |
|---|---|
| docs/running.md | step-by-step run, configuration, troubleshooting |
| docs/how-it-works.md | the session chain, payload generation, full layout |
| docs/real-artex.md | pointing a real ARTEX deployment at the lab |
| docs/detection.md | what the lab looks like from the outside |
| docs/attacker-store-dump.md | dumping the ARTEX task store with scripts/dump-attacker-store.sh |
| docs/attestation-gate-design.md | the attestation-gate design |
| docs/porting.md, docs/hardened-artex.md | adding a test service; the hardened ARTEX stack |
