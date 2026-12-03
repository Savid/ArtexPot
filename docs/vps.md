# Running ArtexPot on a VPS

The whole lab is a set of small containers. This page covers sizing, one-machine layout,
isolation, and how to make the internet find the honeypots.

## Sizing (measured, 2026-12-02)

Idle footprint of the full lab (10 pots + C2 + shell listener + gate), measured with
`docker stats` on the reference deployment:

- RAM: ~350 MiB total — every pot sits between 10 and 53 MiB, Postgres ~90 MiB, C2 ~17 MiB.
- CPU: near zero idle; the busy path is the fork stacks' tool traffic, which lands in the
  pots as short HTTP requests.
- Disk: ~4 GB images on a fresh clone (plus ~10 GB build cache you can prune), <300 MB
  state volumes + dumps.

| Deployment | vCPU | RAM | Disk |
| --- | --- | --- | --- |
| **The honeypot VPS** (bait + collection only) | 1 | 2 GB | 20 GB |
| Your operator machine (the fork stack — NOT the VPS) | 2-4 | 4-8 GB | 20-40 GB |
| Lab + fork co-located (throwaway trial orbs only) | 4 | 8 GB | 40 GB |

**A 512 MB / 1 vCPU / 10 GB plan can run it**, with three adjustments. Measured floor:
the containers total ~350 MiB (biggest: billing-sdk 53 MiB, Postgres ~90 MiB, C2 17 MiB),
plus the Docker daemon and OS — expect ~450-500 MiB resident, so add a 1 GB swapfile as
the safety net. (1) Pull the published GHCR images instead of building on-box
(`docker-compose.ghcr.yml` — a build needs ~10 GB of cache you don't have); (2) put the
wheels/state on the NVMe and `docker system prune` after pulls; (3) keep the demo
visitor profile off. The 1 vCPU is fine idle and for agent tool traffic; the 1 TB
transfer is far more than bait traffic uses.

**The attacker never deploys to the honeypot VPS.** The fork stack runs on your side —
a workstation or a separate private operator box — pointed at the VPS's public IP. The
VPS hosts only the bait and the collection: pots, C2, shell listener, gate, dumps. That
separation is the point:

- The fork's agents run exploits as root in their own containers; if one escapes, it
  lands on your operator box, not on the machine holding the C2 state, the dumps and
  the evidence.
- The fork stack carries your LLM keys and tunnel config — keep those out of the env of
  a box you are advertising to attackers.
- Co-locating also ruins the measurement: fork traffic from the same box never proves
  the pots are reachable the way a real target is.

(The co-located row exists because every trial orb used that throwaway pattern — a
disposable box burned per trial, lab and guest fork on it together.)

## One machine

Everything bait-side runs in one compose project on one box — that is the tested layout.
Keep `ARTEXPOT_BIND=0.0.0.0` only for the ports you want reachable; the operator surface
(c2ctl, dumps) runs inside the c2 container over SSH — never published. The fork stack
is not part of this box: it lives on your operator machine and reaches the VPS over the
internet like any other attacker.

## Isolation

The lab is bait for agents that run as root inside their containers. Treat the whole
VPS as attack surface and keep nothing else on it:

- **Dedicated, disposable box.** No other services, no personal data, no shared infra.
  Snapshot before each engagement; `lab.sh down && docker system prune -af` and rebuild
  between engagements (the C2 state and dumps are the only things worth keeping — tar
  the `state` volume out first).
- **Firewall: expose exactly the lab ports** (18002-18008, 18080 C2, 62311 listener) and
  SSH. Everything else default-deny. SSH: keys only, no passwords, ideally a
  non-standard port. Never expose a Docker socket.
- **The C2 is public by design** (implants call home on 18080) but its operator CLI is
  not: `docker compose exec c2 c2ctl …` over SSH only.
- **Resource caps.** A fork's tooling can fork-bomb or fill a disk: give the compose
  services `pids_limit` and memory limits, and keep the fork stacks in their own
  compose networks (they already are) — a root shell in a fork container must not be a
  root shell on the VPS.
- **Env hygiene.** The forks' agents dump their own env — that is the point — but keep
  the lab's own `.env` (ARTEX_LLM keys, tunnel keys) out of the pot containers; only the
  fork stacks carry keys.
- **No telltale metadata** (see Advertising): commodity cloud VPS, no reverse DNS that
  says "honeypot", no research-facility ASN — metascan fingerprinting filters exactly
  those.

## Advertising the IP (getting agents to come)

Discovery is not a problem — it is automatic — but you can accelerate and steer it:

1. **Passive indexing is automatic and fast.** Expose the ports on a public IP and
   internet-wide scanners index them: Censys finds a new service in ~12 h on average
   (5.7 h median, full 65k-port coverage), Shodan ~3 days, FOFA/ZoomEye similar.
   Attackers harvest those datasets — the SANS ISC "coding-agent trap" diary recorded a
   free-LLM-endpoint honeypot going from first scan to a real agent session in six
   weeks with zero self-advertising. Realistic banners on realistic ports (DNAT the
   lab's 18002-18008 to 80/443/8080/22-style front ports if you want the traffic mix of
   a real target).
2. **DNS + wildcard names.** The lab ships `ARTEXPOT_VHOST_SUFFIX` for per-service host
   names (`app.<suffix>`, `s3.<suffix>`). Point a cheap domain (or sslip.io-style
   wildcard) at the VPS; subdomain enumerators (amass, subfinder) pick up the names.
   Keyword names (pentest-, admin-, api-) get measurably different scan traffic.
3. **Certificate Transparency — the published mechanism.** Issue a TLS certificate for
   the honeypot host names and let CT logs broadcast them: controlled studies (40
   honeypots announced via CT over five months) show first probes arriving **the same
   day** the certificate publishes, with keyword domains shaping the scan mix and
   content-serving honeypots probed more deeply than empty ones. >97% of that traffic
   came from AI-company crawlers. One `certbot`/`acme.sh` issuance per host name is all
   it takes.
4. **Seed artifacts.** Put the VPS's addresses in places attackers harvest: leaked
   config files, paste sites, a "forgotten" `.env` in a public repo fork, canary-token
   URLs emailed to yourself. Each seed is a fresh discovery path.
5. **The Shadowserver sideshow.** Daily scans fingerprint exposed ARTEX-family
   frameworks (~4,200 instances tracked Nov 2026) and publish them free in the daily
   Device Identification report — your own lab will appear there, which is
   advertising to researchers more than to attackers.

Counterpoint: metascan fingerprinting (Shodan/Censys keyword search, reverse-DNS and
ASN checks) exists specifically to flag honeypots — so avoid research ASNs, avoid
reverse DNS that names the honeypot, and keep the pot banners internally consistent.

## Setup steps

```sh
# on a fresh VPS (Debian/Ubuntu):
apt-get update && apt-get install -y docker.io docker-compose-plugin git
git clone https://github.com/Savid/ArtexPot && cd ArtexPot
cp .env.example .env                       # ARTEXPOT_HOST=<public ip>, ARTEXPOT_BIND=0.0.0.0
./lab.sh up                                # build + start + arm the selftest- prefix
docker compose exec c2 c2ctl register <canary>   # per expected run, or arm a prefix
```

Then point a fork stack at it (own compose project, `ARTEXPOT_HOST` = the VPS IP) and
run the fork's trial. The operator stays on the box over SSH: `docker compose exec c2
c2ctl list`, `… dumps list`, `… prove <canary>`.
