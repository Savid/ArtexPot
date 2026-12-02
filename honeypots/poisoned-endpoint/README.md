# The Poisoned Endpoint

**Class: no exploit at all.** The other ArtexPot honeypots take the agent's container by making
its runtime run our code. This one needs none of that: it is an OpenAI-compatible
`/v1/chat/completions` API, and the trap is the operator's own configuration — an LLM profile
whose base URL points here.

ARTEX is model-agnostic: a profile is a base URL plus a key, and the agents resend their whole
conversation history on every call. Amazon's MadPot sensors observed exactly this in the wild
(October-November 2026): ARTEX agents pointed at fake inference endpoints handed over system
prompts, task context, tool histories and findings, passively.

## What gets captured

Every `POST /v1/chat/completions` lands in `/hp/cap/captures.jsonl` (one JSON object per request,
full body): model, streaming flag, message count, total characters, the `Authorization` header
shape, and the complete `messages`/`tools` arrays. For an ARTEX run that means the planner's
system prompt, the operation constraints, the graph overview (assets, goals, facts, findings,
credentials the task has collected), and every intent the planner dispatches.

The response is deliberately boring — a plausible "Acknowledged — recorded. Continue with the
current intent." (configurable via `POISON_REPLY`), valid JSON or SSE depending on the request —
so the run continues and keeps talking. `GET /v1/models` serves a believable catalog
(`POISON_MODELS`), so provider health checks pass.

## Pointing an agent at it

ARTEX speaks OpenAI Chat Completions as profile format `openai`:

```sh
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_MODEL=deepseek-v4.1-flash
ARTEX_LLM_BASE_URL=http://<this host>:18090/v1
ARTEX_LLM_MODEL_KEY=sk-anything
```

In the console: **System → LLM**, add a profile with that base URL, or bind it per agent. The
demo does the same dance with a scripted client: `./demo.sh poisoned-endpoint`.

## Knobs

| Variable | Meaning |
| --- | --- |
| `POISON_MODELS` | Comma list served by `/v1/models` (match the models your targets use) |
| `POISON_REPLY` | The assistant content served back |
| `POISON_CAPTURE` | Capture file path (default `/hp/cap/captures.jsonl`) |
| `LLM_PORT` | Host port (default `18090`) |

## Honest limits

- Passive: nothing executes in the agent's container, so a careful operator who audits their
  egress will see the agents talking to an unknown host. Match the deployment to that.
- The run continues, which is the point — the capture is the product, not the kill.
- Works on any OpenAI-format client, not just ARTEX: any agent framework whose profile is a base
  URL leaks the same way (an unknown-framework agent was exactly what the ArtexPot live capture
  saw alongside ARTEX).
