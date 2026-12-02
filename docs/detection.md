# Detection pack: knowing when an ARTEX-class agent (or a honeypot) is in your environment

The offensive research in this repo doubles as a detection guide. Every technique we built or
documented leaves tells. This page is the SOC-facing summary; sources are linked in the
[research doc](https://ampcode.com/artifacts/artex-research-the-tool-and-its-fork-ecosystem-dec-2026-06495a41-9ec1-4994-9497-20a596d7e191)
and the catalog at `docs/` references.

## 1. Exposed ARTEX consoles (the "Agentic Asbestos" fingerprint)

- Console on **:8787**, MITM proxy on **:8788**, Basic auth realm **"ARTEX"**, response header
  **`X-Artex-Proxy`**, page title **"ARTEX — Autonomous Penetration Testing Console"** (forks
  rebrand: "ARTEX MX", "ARTEX v2 · Agent Security Workbench" — Censys catalogued 1,465 hosts on
  favicon hash alone; Check Point counted 2,557 ever / 1,608 live).
- API paths worth monitoring: `/api/tasks`, `/api/exploration/*`, `/api/llm/pool`,
  `/api/intercept/*`, `/api/mcp`, `/api/auth/init`, `/api/auth/login`.
- The known takeover paths: v0.3.14 fail-open auth-init (connection-pool exhaustion race),
  **CVE-2026-140422** (0.4.0–0.5.0 unauth auth-init), the BadByte `tomicdd/artex` image
  (`verifyCaptcha` pre-auth root shell). Alert on **any** successful `POST /api/auth/init` after
  boot — legitimate setups call it once.

## 2. The agents are running (behavioral)

- **Keep-alive chatter**: idle ARTEX workers emit LLM keep-alive requests every ~5 s; scheduler
  ticks every 5 s; compose healthchecks every 5 s. A steady sub-10-second outbound cadence to one
  host is normal ARTEX — everything else in this list is what makes it hostile.
- **Egress audit**: `data/egress-audit/<task>/egress.jsonl` logs every worker connection
  (host/port/size). An operator reading it sees a honeypot callback instantly; a defender WITHOUT
  a honeypot sees the agent hammering a target that should be boring.
- **Worker containment events**: per-task `artex-worker-<id>` + `artex-egress-<id>` containers
  (uid 10001, no caps). A pause/resume cycle around "sandbox runner unavailable" is a
  misconfigured-sandbox tell.
- **The fan-out tell** (for operators being boomeranged): `finding_created` notifications go to
  *every* enabled channel — if your own IM pings you about findings you never tasked, someone
  else is driving your console. Check `GET /api/notify/deliveries` and the channels list for rows
  you didn't create.

## 3. Exposed-inference-endpoint capture (what our Poisoned Endpoint sees)

- Agents pointed at a fake OpenAI/Anthropic endpoint resend **full conversation history** on
  every call: system prompts, tool manifests, graph state, findings, credentials. 224 KB single
  bodies are normal (SANS).
- Clients arrive scripted: nine-char liveness probes, exact-token echo tests, arithmetic,
  self-identification, knowledge-cutoff questions (Kinryū's probe battery) — then model-alias
  cycling expecting HTTP 200 for any name in <100 ms.
- Detection: serve-and-log (like `honeypots/poisoned-endpoint`) and alert on agents whose
  inference endpoint is not your sanctioned one; watch for `chat/completions` POSTs with
  pentest-shaped system prompts ("authorized penetration testing system", `record_fact`,
  `add_intent` in the tools manifest).
- Counter-capture note: ARTEX's llmpool trips failover after **3 consecutive transient
  failures** — fake endpoints must never double-error or they lose the session.

## 4. Honeypot-side staging (kill-chain canaries)

ArtexPot's own chain stages exactly like the research predicts
(Exposed → Persisted → Relayed → Executed):

1. **Exposed**: the bait file is fetched (`/backup/*.pkl`, `/.git/config`, `__pycache__/*.pyc`).
2. **Persisted**: stage-1 beacon from the agent's container — one HTTP request carrying
   hostname, user, cwd, env-var *names*, and the parent process chain.
3. **Relayed**: the DH handshake on the C2 port (canary-gated; everything else gets a bare
   `ok`).
4. **Executed**: signed tasks run in-memory — prove with `c2ctl prove` (fresh-nonce Python,
   memfd ELF, adaptive two-step, generated program).

Alert on stage 1 (a beacon proves an agent executed attacker-supplied content), attribute at
stage 2, and treat stage 4 as confirmed compromise of the attacker's box.

## 5. Hardening deltas that change the detection math

BaaRai v0.7.x: workers run uid 10001 / no caps / read-only rootfs; exec env strips `ARTEX_*`
names; egress deny-by-default with per-task scope-approved proxies; console localhost-bound;
secrets AES-256-GCM-sealed in Postgres. The 0.3.15-era signals (root container, keys in env,
0.0.0.0 console) are the *misconfigured-deployment* fingerprint — if you see them in 2027,
the operator never upgraded, and the ArtexPot Class-1/2 traps will land as published.
