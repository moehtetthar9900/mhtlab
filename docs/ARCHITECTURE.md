# Architecture

One process, one file, three moving parts: a **runner** that owns worker threads, a **stats**
object that every worker writes into, and a **Flask app** that renders the UI and exposes the
JSON API the UI polls.

```
browser ──700 ms poll──▶ /api/stats ──▶ Stats.snapshot()
   │                                        ▲
   └──POST /api/start──▶ Runner.start()     │ hit() / event() / attempt()
                              │             │
                              ├─ thread 0 ──┤
                              ├─ thread 1 ──┤   keep-alive socket pool
                              └─ thread N ──┘
```

---

## Process model

Single Flask process, `threaded=True`, bound to `127.0.0.1`. No gunicorn, no workers, no queue.

That is a deliberate constraint: the tool has to run on a laptop with `python3 MHTLab.py` and
nothing else. The cost is that Python's GIL caps useful concurrency at roughly 100 threads on one
vCPU — beyond that the client becomes the bottleneck and the numbers stop describing the target.

`Runner` is a process-wide singleton guarded by a lock. `start()` refuses if a run is already
active, so two browser tabs cannot fight over the same thread list.

---

## Workers

| Mode | Function | What it holds open |
|---|---|---|
| `http` | `_http_worker` | A pool of `sockets` keep-alive connections, reused across requests |
| `slowloris` | `_slowloris_worker` | Sockets that send headers byte-by-byte and never finish |
| `conn` | `_conn_worker` | TCP connections completed, HTTP never sent |
| `mixed` | `_mixed_worker` | Rotates the three above |
| `brute` | wrapped `_brute_worker` | One login form, iterating a (user, pass) queue |

Every worker receives `(runner, stats, stop_event, cfg)` and loops until `stop_event` is set or
the duration expires. Cleanup is in `finally`, so a crash in one worker cannot leave the pool open.

The brute worker differs: it drains a finite queue and terminates on its own. It fetches the login
page once to harvest the CSRF hidden field (`_csrf`, `csrfmiddlewaretoken`, `authenticity_token`,
`csrf_token`), then replays it per attempt and re-fetches on rejection. Success is decided by
"password field gone from the response body" unless an explicit success marker is supplied.

---

## Stats

`Stats` is a plain object with a lock. Every completed request calls `hit(code, latency, error)`,
which classifies:

| Condition | Counted as |
|---|---|
| `200 ≤ code < 400` | `ok` |
| any other code (`429`, `403`, `503`, …) | `err`, bucketed by code string |
| timeout | `err` + `timeout`, bucketed as `TIMEOUT` |
| connection error | `err`, bucketed as `ERR` |

Latency samples live in a `deque` with a fixed `maxlen`; the code histogram is a `Counter`. Both
are bounded, so a one-hour run costs the same memory as a ten-second one.

`snapshot()` computes RPS from the delta since the last call rather than from wall-clock start
time, which keeps the graph honest across pause/resume. Percentiles are computed by sorting the
latency deque — O(n log n) on a few thousand samples, irrelevant at a 700 ms poll interval.

> RPS is a **rate since the previous snapshot**, not a cumulative average. A run that bursts for
> two seconds and then idles will show a spike and then zero, which is the correct reading.

---

## HTTP API

All `/api/*` routes pass through a `before_request` hook. If `LAB_TOKEN` is set in the environment,
the request must carry `X-Lab-Token` with a matching value, otherwise `401`. If `LAB_TOKEN` is
empty the check is skipped entirely — acceptable only because the app is loopback-bound.

| Route | Method | Purpose |
|---|---|---|
| `/` | GET | The entire UI, one HTML string |
| `/api/probe` | POST | One request to the target, returns status + latency. No load. |
| `/api/start` | POST | Validate config, spawn workers |
| `/api/stop` | POST | Set the stop event, join threads |
| `/api/stats` | GET | Current snapshot |
| `/api/wordlist` | GET | Built-in lists (`passwords`, `users`, …) |
| `/favicon.ico`, `/favicon-32.png`, `/apple-touch-icon.png` | GET | Embedded PNG, no files on disk |

The UI polls `/api/stats` on a 700 ms interval with `fetch`. There is no websocket and no SSE —
both would need a second dependency or a longer-lived connection through the tunnel, and neither
is worth it for a number that updates four times a second.

---

## Assets

The favicon and header mark are embedded as base64 PNG plus an inline `data:image/svg+xml` URI.
No `static/` directory, no build step, no 404 on a cold clone. The SVG is served to browsers that
prefer it (Chrome, Firefox, Edge) and the PNG to everything else.

---

## Deployment

Both deployment paths wrap the same file:

- **Mac** — `deploy/mac/up.sh` starts Flask and `cloudflared` side by side, traps `SIGINT` to kill
  both, and holds `caffeinate` so the machine does not sleep the tunnel away.
- **VPS** — `deploy/vps/setup.sh` writes a systemd unit with `Restart=always` and
  `LimitNOFILE=65535` (threads × sockets easily exceeds the default 1024 fd limit), then
  `tunnel.sh` installs `cloudflared` as a service and rewrites the credential path.

In both cases the app itself is unchanged: it still binds `127.0.0.1`. The tunnel dials outbound,
so no inbound port is ever opened and no firewall rule is needed beyond SSH.

---

## ARTEX bridge

ARTEX is a separate process (Go binary + embedded Next.js UI + PostgreSQL, Docker stack on
`127.0.0.1:8787`). MHT Lab does not embed it — it **bridges** it:

```
browser ──[ artex ] tab──▶ /api/artex/*  (X-Lab-Token)  ──▶ ArtexBridge ──▶ ARTEX :8787
```

`ArtexBridge` keeps the ARTEX admin JWT in process memory only. It logs in with
`ARTEX_PASSWORD` (username `ARTEX`) when no `ARTEX_TOKEN` is supplied, retries once on `401`,
and throttles failed logins so a wrong password cannot trip ARTEX's login rate limiter.

| Route | Backed by |
|---|---|
| `GET /api/artex/status` | `/api/ready`, `/api/auth/status`, `/api/health`, `/api/stats` |
| `GET /api/artex/overview` | status + `/api/tasks` + `/api/exploration/findings` (one poll) |
| `POST /api/artex/tasks` | `POST /api/tasks` — blank goal is auto-composed with the target URL |
| `GET /api/artex/tasks/<id>` | `GET /api/tasks/<id>` |
| `POST /api/artex/tasks/<id>/control` | `POST /api/tasks/<id>/control` (`pause` / `resume`) |
| `GET /api/artex/findings` | `GET /api/exploration/findings[?task=]` |
| `POST /api/artex/login` | `POST /api/auth/login` (optional; stores token in memory) |

When ARTEX is down or unconfigured every route returns `online: false` / `authenticated: false`
with a human-readable `error`; the load/brute/probe panels are unaffected.
