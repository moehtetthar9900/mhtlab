# MHT Lab

A single-file Flask console for **authorised** load / auth testing against sites you own.
No build step, no database, no external services — one Python file, one port, one token.

![dashboard](screenshots/dashboard.png)

---

## What it is

`MHTLab.py` is one self-contained Flask app (~1.3k lines, UI embedded) that gives you:

| Panel | What it does |
|---|---|
| **HTTP flood** | N worker threads, keep-alive socket pool, live RPS / P50 / P95 / status-code histogram |
| **Slowloris** | Half-open connections — measures how well the target times out idle sockets |
| **Connection exhaustion** | Opens sockets without completing the handshake |
| **Mixed** | Rotates all of the above |
| **Brute force** | Dictionary / password-spray / credential-stuffing against a login form, with automatic CSRF token harvesting (Yii2, Laravel, Django, Rails, Flask-WTF) |
| **Probe** | `POST /api/probe` — single request, returns status + latency. No load. |
| **Egress rotation** | Proxy pool and/or IPv6 `/64` — every request leaves from a different address, so a per-IP rate limit stops being the ceiling |
| **ARTEX engine** | `[ artex ]` tab — launches and monitors the real ARTEX autonomous pentest console (planner + workers, evidence-bound findings) on the same target |

Everything streams to the browser through a 700 ms stats sampler, so the numbers move while the
run is in progress. State is bounded (`deque(maxlen=...)`) — memory does not grow with run length.

---

## ARTEX integration

MHT Lab is the front door; **ARTEX** is the brain next to it. The real ARTEX app
(Go binary + Next.js UI + PostgreSQL, from `BaaRai/ARTEX`) runs as its own Docker stack on
`127.0.0.1:8787`, and MHT Lab talks to it server-side.

```
browser ──► MHT Lab :8080 ──(X-Lab-Token)──► /api/artex/* ──► ARTEX :8787 ──► PostgreSQL
                 │                                              │
                 └─ ddos / brute / probe / rotation (unchanged)  └─ planner + workers + findings
```

| Piece | What it does |
|---|---|
| `[ artex ]` tab | Engine status, launch form (target shared with the ddos panel), live task list with pause/resume, findings stream |
| `/api/artex/status` | Health + auth + LLM state, engine mode, task/finding counts |
| `/api/artex/overview?task=` | One-shot poll: status + tasks + findings |
| `/api/artex/tasks` `POST` | Create an ARTEX task — blank goal auto-composes an authorised-assessment goal for the target |
| `/api/artex/tasks/<id>/control` | `pause` / `resume` |
| `/api/artex/findings?task=` | Findings, optionally scoped to one task |
| `/api/artex/login` `POST` | Optional — stores the ARTEX admin JWT in memory only (never in the browser) |

All of it sits behind the same `LAB_TOKEN` gate. The ARTEX admin JWT stays on the server.

**Environment** (add to `mhtlab.env` / shell):

| Var | Default | Meaning |
|---|---|---|
| `ARTEX_URL` | `http://127.0.0.1:8787` | ARTEX API base (server-side) |
| `ARTEX_PUBLIC_URL` | same as `ARTEX_URL` | URL the browser opens for the ARTEX console |
| `ARTEX_PASSWORD` | — | ARTEX admin password (username is always `ARTEX`); enables auto-login |
| `ARTEX_TOKEN` | — | Pre-issued JWT, skips login |
| `ARTEX_USER` | `ARTEX` | Login username override |

**Bring ARTEX up on a server:**

```bash
# on the VPS, next to MHT Lab (needs Docker + compose plugin)
sudo ./deploy/vps/artex-setup.sh
# optional: set the admin password in the same run
sudo ARTEX_PASSWORD='your-admin-pass' ./deploy/vps/artex-setup.sh
```

The script clones ARTEX to `/opt/artex`, generates `.env` + PostgreSQL password, runs
`docker compose up -d --build`, waits for `/api/ready`, writes `ARTEX_URL` / `ARTEX_PASSWORD`
into `/opt/mhtlab/mhtlab.env`, and restarts `mhtlab`. First run: open
`http://127.0.0.1:8787/setup` (or through an SSH tunnel) with the one-time setup token from
`docker compose logs artex | grep "Setup token"`.

> ARTEX needs an LLM to run workers — configure it in **ARTEX UI → System → LLM**
> (Anthropic / OpenAI-compatible / local Ollama). Without one the stack is up, tasks are
> created, but no worker runs. Local quick start on a laptop: same `.env` + `docker compose up -d --build`
> inside the ARTEX checkout, then `ARTEX_URL=http://127.0.0.1:8787 LAB_TOKEN=... python3 MHTLab.py`.

---

## Egress rotation

A single-IP run measures the rate limiter, not the application: the first `429` ends the test.
Rotation fixes that by changing where each request comes from.

Two independent sources, usable together:

| Source | What it does | Needs |
|---|---|---|
| **Proxy pool** | Each request gets the next proxy from a round-robin list | a list of proxy URLs |
| **IPv6 prefix** | Each connection binds a different source address out of a routed `/64` | `sysctl -w net.ipv6.ip_nonlocal_bind=1` |

Both are configured in the **ddos** panel — one proxy per line, and an IPv6 prefix like
`2001:db8:abcd::/64` with an address count. Cross them and the pool becomes
`proxies × addresses`.

**Failure handling.** An egress that fails is benched, not discarded:

```
fail 1  → cooldown  2s
fail 2  → cooldown  4s
fail 3  → cooldown  8s
...
ceiling → 30s
```

A `429` benches that egress for exactly the server's `Retry-After` window — retrying a
rate-limited address immediately only extends the ban. `4xx` responses other than 429 are not
blamed on the egress, because switching proxies cannot fix a bad request.

The `egress_rotation` panel under the chart shows live health: `live 10/10`, `switches N`, and a
per-egress `ok / fail` counter.

**Measured**, 10 proxies against a target limited to 20 requests per 60 s per IP:

| Setup | Threads | Success | 429 | Unique source IPs |
|---|---|---|---|---|
| no rotation | 50 | 20 / 200 (10%) | 180 | 1 |
| 5 proxies | 50 | 100 / 200 (50%) | 100 | 5 |
| 10 proxies | 50 | 200 / 200 (100%) | 0 | 10 |

Each egress landed exactly 20 successes — capacity is `egress × rate_limit`, and more threads
never raise it.

> `trust_env` is disabled on any session that carries an explicit egress. Without that, an
> `HTTP_PROXY` in the environment silently overrides the rotation and every request leaves
> through the same upstream.

---

## Quick start

```bash
pip3 install flask requests

# local only, no token
python3 MHTLab.py                 # -> http://127.0.0.1:8080

# with a shared secret (required before exposing it through a tunnel)
LAB_TOKEN=$(openssl rand -hex 16) python3 MHTLab.py
```

Open `http://127.0.0.1:8080`, paste the token into the **Access token** box (stored in
`localStorage` per origin), then fill in a target and press **EXECUTE**.

> The app binds to `127.0.0.1` on purpose. Do not change it to `0.0.0.0` — that turns a
> private tool into an open relay on whatever network you happen to be on.

---

## Edit on GitHub → live in 1 minute

The VPS pulls this repo every minute. You never SSH to deploy.

```
GitHub (private)  ──git pull (cron, 60 s)──►  /srv/mhtlab
                                                   │ syntax check
                                                   ▼
                                    /opt/mhtlab/MHTLab.py → systemctl restart mhtlab
                                                   │ health check
                                                   ▼
                                    https://lab.blackpink.bond
```

**ပြင်နည်း:** GitHub မှာ `MHTLab.py` ဖွင့် → ✏️ → ပြင်ပြီး **Commit changes** → ~၁ မိနစ် စောင့် → dashboard refresh။

| | |
|---|---|
| Auto-deploy script | `deploy/vps/auto-deploy.sh` (cron ၁ မိနစ်) |
| Deploy log | `/var/log/mhtlab-deploy.log` |
| လက်ဖြင့် run | `ssh root@139.180.146.74 '/srv/mhtlab/deploy/vps/auto-deploy.sh'` |
| ဘေးကင်းမှု | syntax မှားရင် / service မ တက်ရင် → **အလိုအလျောက် rollback** |
| VPS access | read-only deploy key — server ကနေ repo ကို မ ပြင်နိုင် |

> ⚠️ `MHTLab.py` ကို edit လုပ်တဲ့အခါ ဖိုင် တစ်ခုတည်း (single-file app) မို့ အားလုံး ဒီထဲ ပါတယ်။
> Commit မလုပ်ခင် **Syntax စစ်ပါ** — မဟုတ်ရင် deploy မ ဖြစ်ဘဲ log မှာ ERROR ပြမယ်။

---

## Backup

This repo is mirrored nightly to **`moehtetthar9900/mhtlab-backup`** (private),
straight from what is running on the VPS — not from what someone remembered to push.

```
/srv/mhtlab (this repo)  ─┐
/opt/mhtlab/MHTLab.py    ─┼─►  mhtlab-backup-sync.sh  ─►  mhtlab-backup repo
server configs           ─┘        (cron 03:15 UTC)
```

| | |
|---|---|
| Mirror | `moehtetthar9900/mhtlab-backup` (private, restore-only) |
| Job | `/usr/local/bin/mhtlab-backup-sync.sh` — source `sync/backup-sync.sh` in the mirror |
| Log | `/var/log/mhtlab-backup.log` |
| Run now | `ssh root@139.180.146.74 mhtlab-backup-sync.sh --verbose` |
| Also captured | systemd unit, tunnel ingress, env template, crontab, git bundle of history |
| Not captured | `LAB_TOKEN`, tunnel credentials, SSH keys — regenerate on restore |

Recovery instructions live in that repo's `RESTORE.md`.

---

## Repository layout

```
MHTLab.py                 the whole application
restore.sh                one-command bootstrap on a fresh machine
requirements.txt

backup/                   pre-edit snapshots, each with a MANIFEST.txt
  20261211-182808/        MHTLab.py as it was before egress rotation

deploy/mac/               laptop deployment: local Flask + Cloudflare Tunnel
  setup.sh                one-time: tunnel create + DNS route
  up.sh                   daily: token, venv check, caffeinate, run both processes
  GUIDE.md

deploy/vps/               server deployment: systemd + tunnel, always-on
  setup.sh                python, venv, /opt/mhtlab, systemd unit, token
  tunnel.sh               cloudflared install + config migration + service
  auto-deploy.sh          GitHub → VPS: pull, syntax check, restart, rollback
  artex-setup.sh          ARTEX Docker stack + mhtlab.env wiring (engine for [ artex ] tab)
  GUIDE.md

tools/
  brute-run.py            feed a wordlist file to the engine, auto-stop on blocking
  gen-wordlist.py         build a target-aware list (seed + case/leet/numbers/years)

docs/
  ARCHITECTURE.md         how the request engine and stats pipeline work
  FINDINGS.md             measurements taken against the reference target
  SECURITY-REPORT.md      external audit of the reference target
  BRUTE-CHECKLIST.md      is it real or fake? positive/negative control + wordlist runs
  mhtlab-guide.html       printable operator guide

screenshots/
```

Two deployment modes, same code:

| | Mac + tunnel | VPS + tunnel |
|---|---|---|
| Survives laptop sleep | ✗ | ✓ |
| Upload bandwidth | home line | 1 Gbps |
| Setup | `setup.sh` once, `up.sh` daily | `setup.sh` + `tunnel.sh` once |
| Cost | 0 | ~$4/mo |

The Cloudflare Tunnel is interchangeable between them — DNS and Access policy stay put, only the
machine running `cloudflared` changes. Never run both at the same time; Cloudflare will round-robin.

---

## Security model

The dashboard is a control panel that fires real traffic. Treat the URL like a password.

1. **`LAB_TOKEN`** — every `/api/*` call must carry `X-Lab-Token`. Empty token = no auth, so only
   acceptable on loopback.
2. **Cloudflare Access** — put an email-OTP policy in front of the hostname. Free plan covers 50 users.
3. **Loopback bind** — `host="127.0.0.1"`. The tunnel dials *out*; no inbound port is ever opened.
4. **Bypass cache** for the dashboard hostname. A cached `/api/stats` returns stale numbers.
5. **Rotate the token** after it appears in a screenshot or a shared terminal.

---

## Rules of use

This tool sends traffic that is indistinguishable from an attack. Use it only where you have
written permission — your own domain, or a client who asked you to.

- Never point it at a third party, including "just to see".
- Hosting providers (Vultr, DigitalOcean, OVH) treat sustained floods as abuse regardless of
  ownership. Notify support before a run longer than a few minutes.
- Residential ISPs will rate-limit you before the target notices. Measure from a VPS if you want
  numbers that reflect the server rather than your uplink.

---

## မြန်မာလို အကျဉ်း

```bash
# ၁။ လိုအပ်တာ တင်
pip3 install flask requests

# ၂။ run (token ပါ)
LAB_TOKEN=$(openssl rand -hex 16) python3 MHTLab.py
#    → http://127.0.0.1:8080

# ၃။ browser မှာ ဖွင့် → token paste → target ထည့် → EXECUTE
```

- **Mac မှာ ၂၄ နာရီ run** ချင်ရင် → `deploy/mac/GUIDE.md`
- **VPS မှာ အမြဲ run** ချင်ရင် → `deploy/vps/GUIDE.md`
- **အသစ်တစ်ခုမှာ ပြန်တင်** ချင်ရင် → `./restore.sh`
- **တိုင်းတာချက်တွေ** (capacity, 10 rps ceiling, 445 ms page) → `docs/FINDINGS.md`

> ဒီ tool က ကိုယ့် site အတွက်ပဲ။ ခွင့်ပြုချက် မ ရှိတဲ့ site ကို မ ထိပါနဲ့။

---

## License

Private / unpublished. Not for redistribution.

---

## Google sign-in + member approval (Firebase)

Optional. When `FIREBASE_CONFIG` is set, the dashboard asks visitors to sign in with
Google (Firebase Auth) instead of typing the access token. Only **approved** members
can use the lab; anyone else lands on a "waiting for approval" screen until an admin
approves them in the `[ members ]` tab.

| env | what |
|---|---|
| `FIREBASE_CONFIG` | the web-app config JSON from Firebase console (public) |
| `ADMIN_EMAILS` | comma list — always approved admins (default: moehtetthar30@gmail.com, moehtetthar.tky@gmail.com, moehtetshineoo179@gmail.com) |
| `MEMBERS_FILE` | where approved/pending members are stored (default: `members.json` next to the app) |

`LAB_TOKEN` keeps working as a service token (`X-Lab-Token` header) for scripts and curl.
Without `FIREBASE_CONFIG` the old token-only behaviour is unchanged.
