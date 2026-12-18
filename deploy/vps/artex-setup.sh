#!/usr/bin/env bash
# ============================================================
#  MHT Lab — ARTEX engine setup (VPS / any Linux server)
#
#  ARTEX (autonomous pentest console) ကို MHT Lab ဘေးမှာ
#  Docker stack အနေနဲ့ တင်ပေးတယ်။
#
#  Usage:
#    sudo ./artex-setup.sh
#    sudo ARTEX_PASSWORD='your-admin-pass' ./artex-setup.sh
#
#  ပြီးရင် MHT Lab ရဲ့ [ artex ] tab က ဒီ engine ကို တိုက်ရိုက်
#  ချိတ်ပြီး task တွေ launch / monitor လုပ်နိုင်မယ်။
# ============================================================
set -euo pipefail

ARTEX_DIR="${ARTEX_DIR:-/opt/artex}"
ARTEX_REPO="${ARTEX_REPO:-https://github.com/BaaRai/ARTEX.git}"
ARTEX_PORT="${ARTEX_PORT:-8787}"
APP_DIR="${APP_DIR:-/opt/mhtlab}"
SVC="${SVC:-mhtlab}"

ok()   { printf "  \033[1;32m✓\033[0m %s\n" "$*"; }
warn() { printf "  \033[1;33m!\033[0m %s\n" "$*"; }
step() { printf "\n\033[1;36m▶ %s\033[0m\n" "$*"; }
die()  { printf "  \033[1;31m✗\033[0m %s\n" "$*"; exit 1; }

[[ $EUID -eq 0 ]] || die "sudo နဲ့ run ပါ:  sudo ./artex-setup.sh"

step "1/6  docker + memory စစ်နေတယ်"
if ! command -v docker >/dev/null 2>&1; then
  warn "docker မ ရှိ — get.docker.com နဲ့ သွင်းနေတယ်"
  curl -fsSL https://get.docker.com | sh
fi
docker compose version >/dev/null 2>&1 || die "docker compose plugin မ ရှိ (docker-compose-plugin သွင်းပါ)"
ok "docker $(docker --version | awk '{print $3}' | tr -d ,)"

# 1 GB VPS: the Go + Next.js image build OOMs without swap
MEM_MB=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
SWAP_MB=$(awk '/SwapTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
if [[ "$MEM_MB" -lt 2500 && "$SWAP_MB" -lt 1500 && ! -f /swapfile ]]; then
  warn "RAM ${MEM_MB}MB / swap ${SWAP_MB}MB — 2 GB swap ဆောက်နေတယ်"
  fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  ok "swap 2 GB တက်ပြီ"
else
  ok "RAM ${MEM_MB}MB / swap ${SWAP_MB}MB"
fi

step "2/6  ARTEX source"
if [[ -d "$ARTEX_DIR/.git" ]]; then
  git -C "$ARTEX_DIR" fetch --quiet --depth 1 origin || warn "fetch မ ရ — ရှိပြီးသား copy ကို သုံးမယ်"
  git -C "$ARTEX_DIR" reset --quiet --hard origin/HEAD 2>/dev/null || true
  ok "update — $ARTEX_DIR"
else
  mkdir -p "$(dirname "$ARTEX_DIR")"
  git clone --depth 1 "$ARTEX_REPO" "$ARTEX_DIR" >/dev/null 2>&1 || die "clone မ ရ: $ARTEX_REPO"
  ok "clone — $ARTEX_DIR"
fi

step "3/6  .env"
if [[ ! -f "$ARTEX_DIR/.env" ]]; then
  cp "$ARTEX_DIR/.env.example" "$ARTEX_DIR/.env"
  PG_PASS="$(openssl rand -hex 18 2>/dev/null || python3 -c 'import secrets;print(secrets.token_hex(18))')"
  sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$PG_PASS|" "$ARTEX_DIR/.env"
  rm -f "$ARTEX_DIR/.env.bak"
  sed -i.bak "s|^ARTEX_BIND_ADDR=.*|ARTEX_BIND_ADDR=127.0.0.1|" "$ARTEX_DIR/.env"
  rm -f "$ARTEX_DIR/.env.bak"
  chmod 600 "$ARTEX_DIR/.env"
  ok ".env အသစ် (postgres password ဆောက်ပြီ)"
else
  ok ".env ရှိပြီးသား — အတိုင်း ထား"
fi

# newer upstream compose requires ARTEX_RUNNER_TOKEN (empty value = compose refuses to start)
if grep -qE '^ARTEX_RUNNER_TOKEN=$' "$ARTEX_DIR/.env" 2>/dev/null; then
  RUNNER_TOK="$(openssl rand -hex 24 2>/dev/null || python3 -c 'import secrets;print(secrets.token_hex(24))')"
  sed -i.bak "s|^ARTEX_RUNNER_TOKEN=.*|ARTEX_RUNNER_TOKEN=$RUNNER_TOK|" "$ARTEX_DIR/.env"
  rm -f "$ARTEX_DIR/.env.bak"
  chmod 600 "$ARTEX_DIR/.env"
  ok "ARTEX_RUNNER_TOKEN ဆောက်ပြီ"
fi
# worker 0.7.1 ships without /app/skills, /opt/wordlists or ffuf, so the bundled
# skills (api-recon …) ask the operator for wordlist files that do not exist in
# the sandbox. The 0.7.2 worker image carries them and runs fine under the 0.7.1
# engine, so default the worker image to 0.7.2 when nothing is set.
if ! grep -q '^ARTEX_WORKER_IMAGE=' "$ARTEX_DIR/.env" 2>/dev/null; then
  echo "ARTEX_WORKER_IMAGE=ghcr.io/baarai/artex-worker:0.7.2" >> "$ARTEX_DIR/.env"
  ok "ARTEX_WORKER_IMAGE → worker 0.7.2 (skills + wordlists ပါ)"
fi
mkdir -p "$ARTEX_DIR/data" "$ARTEX_DIR/keys"

# ---- low-CPU hosts: runner CPU patch --------------------------------------
# The published runner asks Docker for 2 CPUs per worker container, and Docker
# refuses any --cpus above the host's CPU count ("range of CPUs is from 0.01
# to 1.00, as there are only 1 CPUs available") — every task then pauses with
# "runner unavailable". Clamp the quota to the host CPU count (override with
# ARTEX_WORKER_CPUS), build a local runner image and point compose at it.
#
# The image MUST be built from the same release tag as the published engine and
# worker images (ARTEX_IMAGE_TAG): a runner from a newer checkout passes flags
# (e.g. --landlock=...) that an older worker's artex-exec-wrap rejects with
# "usage: artex-exec-wrap ..." on every Bash call.
HOST_CPUS="$(nproc 2>/dev/null || echo 2)"
if [[ "${HOST_CPUS:-2}" -lt 2 ]]; then
  step "3b/6  runner CPU patch (host ${HOST_CPUS} vCPU)"
  TAG="$(grep -E '^ARTEX_IMAGE_TAG=' "$ARTEX_DIR/.env" 2>/dev/null | cut -d= -f2 | tr -d '[:space:]')"
  TAG="${TAG:-0.7.1}"
  RUNNER_IMG="artex-runner:${TAG}-local"

  # compose: allow ARTEX_RUNNER_IMAGE to override the runner image
  python3 - "$ARTEX_DIR/docker-compose.ghcr.yml" <<'PY_COMPOSE' || warn "compose patch မ ရ"
import sys
p = sys.argv[1]
try:
    s = open(p).read()
except OSError:
    raise SystemExit(0)
old = "    image: ghcr.io/baarai/artex-runner:${ARTEX_IMAGE_TAG:-0.7.1}"
new = "    image: ${ARTEX_RUNNER_IMAGE:-ghcr.io/baarai/artex-runner:${ARTEX_IMAGE_TAG:-0.7.1}}"
if old in s and "ARTEX_RUNNER_IMAGE" not in s:
    s = s.replace(old, new, 1)
anchor = "      ARTEX_WORKER_MEMORY_MIB: ${ARTEX_WORKER_MEMORY_MIB:-}\n"
if "ARTEX_WORKER_CPUS" not in s and anchor in s:
    s = s.replace(anchor, anchor + "      ARTEX_WORKER_CPUS: ${ARTEX_WORKER_CPUS:-}\n", 1)
open(p, "w").write(s)
PY_COMPOSE
  grep -q '^ARTEX_RUNNER_IMAGE=' "$ARTEX_DIR/.env" 2>/dev/null || echo "ARTEX_RUNNER_IMAGE=$RUNNER_IMG" >> "$ARTEX_DIR/.env"

  if ! docker image inspect "$RUNNER_IMG" >/dev/null 2>&1; then
    RSRC="$(mktemp -d /tmp/artex-runner-src.XXXXXX)"
    if git clone -q --depth 1 --branch "v${TAG}" https://github.com/BaaRai/ARTEX.git "$RSRC" 2>/dev/null; then
      python3 - "$RSRC" <<'PY_SRC' || warn "runner source patch မ ရ"
import os, sys
root = sys.argv[1]
helper = """
// workerCPUNanos returns the CPU quota for a new sandbox container: 2 CPUs by
// default, clamped to the CPUs this host actually has (Docker rejects a
// --cpus value above the host count) and overridable via ARTEX_WORKER_CPUS.
func workerCPUNanos() int64 {
	cpus := 2.0
	if n := runtime.NumCPU(); n > 0 && float64(n) < cpus {
		cpus = float64(n)
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_WORKER_CPUS")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 0.01 {
			cpus = f
		}
	}
	return int64(cpus * 1e9)
}
"""
for rel in ("sandbox/docker.go", "sandbox/docker_mcp.go"):
    p = os.path.join(root, rel)
    if not os.path.exists(p):
        continue
    s = open(p).read()
    if "workerCPUNanos" in s:
        continue
    if rel.endswith("docker.go"):
        if '"runtime"' not in s:
            s = s.replace('\t"path/filepath"\n', '\t"path/filepath"\n\t"runtime"\n', 1)
        s = s.replace('"NanoCpus":       int64(2_000_000_000),', '"NanoCpus":       workerCPUNanos(),')
        s += helper
    else:
        s = s.replace('"NanoCpus": int64(2_000_000_000)', '"NanoCpus": workerCPUNanos()')
    open(p, "w").write(s)
PY_SRC
      (cd "$RSRC" && docker build -f Dockerfile.runner -t "$RUNNER_IMG" \
          --build-arg ARTEX_VERSION="${TAG}-local" . >/dev/null) || warn "runner build မ ရ"
    else
      warn "ARTEX v${TAG} source clone မ ရ — runner image မ build နိုင်"
    fi
    rm -rf "$RSRC"
  fi
  if docker image inspect "$RUNNER_IMG" >/dev/null 2>&1; then
    ok "runner image — $RUNNER_IMG (worker CPU ≤ ${HOST_CPUS})"
  else
    warn "runner image မ ရ — task run တဲ့အခါ CPU error ထွက်နိုင်တယ်"
  fi
fi

step "4/6  build + start (ပထမအကြိမ်ဆို မိနစ်အနည်းငယ် ကြာတယ်)"
cd "$ARTEX_DIR"

# 1 GB VPS: building the image from source needs >15 GB disk and OOMs even with
# swap. The repo ships docker-compose.ghcr.yml, which runs the published images.
COMPOSE=(-f "$ARTEX_DIR/docker-compose.yml")
if [[ -f "$ARTEX_DIR/docker-compose.ghcr.yml" && "${ARTEX_USE_GHCR:-auto}" != "0" ]]; then
  if [[ "${ARTEX_USE_GHCR:-auto}" == "1" || "${MEM_MB:-0}" -lt 2000 ]]; then
    COMPOSE=(-f "$ARTEX_DIR/docker-compose.ghcr.yml")
    ok "GHCR image သုံးမယ် (source build မ လုပ် — disk/RAM သက်သာ)"
  fi
fi

if [[ "${COMPOSE[*]}" == *ghcr* ]]; then
  docker compose "${COMPOSE[@]}" --profile build-only pull
  docker compose "${COMPOSE[@]}" up -d
else
  docker compose "${COMPOSE[@]}" up -d --build
fi

step "5/6  ready စောင့်နေတယ်"
READY=""
for i in $(seq 1 120); do
  if curl -sf -m 2 "http://127.0.0.1:$ARTEX_PORT/api/ready" >/dev/null 2>&1; then
    READY=1; break
  fi
  sleep 2
done
if [[ -n "$READY" ]]; then
  ok "http://127.0.0.1:$ARTEX_PORT/api/ready → 200"
else
  warn "ready မ ဖြစ်သေး — log: docker compose -f $ARTEX_DIR/docker-compose.yml logs -n 60 artex"
fi

step "6/6  admin password + MHT Lab ချိတ်ဆက်"
ARTEX_BASE="http://127.0.0.1:$ARTEX_PORT"

# ---- admin password (non-interactive first boot) -------------------------
# auth/status -> {"initialized":bool}. false = no password yet, and the server
# printed a one-time setup token to its console (docker logs).
if curl -sf -m 5 "$ARTEX_BASE/api/auth/status" | grep -q '"initialized":true'; then
  ok "admin password ရှိပြီးသား"
else
  # log line: "... Setup token for the /setup page: <32 hex>" — take the hex, not the prose
  SETUP_TOKEN="$(docker compose -f "$ARTEX_DIR/docker-compose.yml" logs artex 2>&1 \
      | grep -i 'Setup token' | grep -oE '[0-9a-f]{32}' | tail -1 || true)"
  if [[ -z "$SETUP_TOKEN" ]]; then
    warn "setup token မ တွေ့ — log ကို စစ်ပါ: docker compose -f $ARTEX_DIR/docker-compose.yml logs artex | grep -i 'setup token'"
  else
    if [[ -z "${ARTEX_PASSWORD:-}" ]]; then
      ARTEX_PASSWORD="Artex-$(openssl rand -hex 7 2>/dev/null || python3 -c 'import secrets;print(secrets.token_hex(7))')"
      ok "admin password အသစ် ဆောက်ပြီ (Artex-…)"
    fi
    INIT_BODY="$(printf '{"password":"%s","setup_token":"%s"}' "$ARTEX_PASSWORD" "$SETUP_TOKEN")"
    if curl -sf -m 10 -X POST "$ARTEX_BASE/api/auth/init" -H "Content-Type: application/json" -d "$INIT_BODY" >/dev/null 2>&1; then
      ok "admin password သတ်မှတ်ပြီ (username: ARTEX)"
    else
      warn "auth/init မ အောင်ဘူး — ARTEX UI /setup မှာ ကိုယ်တိုင် သတ်မှတ်ပါ"
    fi
  fi
fi

# ---- login check ---------------------------------------------------------
LOGIN_OK=0
if [[ -n "${ARTEX_PASSWORD:-}" ]]; then
  LOGIN_BODY="$(printf '{"username":"ARTEX","password":"%s"}' "$ARTEX_PASSWORD")"
  if curl -sf -m 10 -X POST "$ARTEX_BASE/api/auth/login" -H "Content-Type: application/json" -d "$LOGIN_BODY" \
      | grep -q '"token"'; then
    LOGIN_OK=1; ok "login စစ်ပြီ — token ရတယ်"
  else
    warn "login မ ရ — password ကို စစ်ပါ"
  fi
fi

ENV_FILE="$APP_DIR/mhtlab.env"
if [[ -d "$APP_DIR" ]]; then
  touch "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  grep -q '^ARTEX_URL=' "$ENV_FILE" || echo "ARTEX_URL=$ARTEX_BASE" >> "$ENV_FILE"
  if [[ -n "${ARTEX_PUBLIC_URL:-}" ]]; then
    grep -q '^ARTEX_PUBLIC_URL=' "$ENV_FILE" \
      && sed -i "s|^ARTEX_PUBLIC_URL=.*|ARTEX_PUBLIC_URL=$ARTEX_PUBLIC_URL|" "$ENV_FILE" \
      || echo "ARTEX_PUBLIC_URL=$ARTEX_PUBLIC_URL" >> "$ENV_FILE"
    ok "ARTEX_PUBLIC_URL → $ENV_FILE"
  fi
  if [[ -n "${ARTEX_PASSWORD:-}" ]]; then
    grep -q '^ARTEX_PASSWORD=' "$ENV_FILE" \
      && sed -i "s|^ARTEX_PASSWORD=.*|ARTEX_PASSWORD=$ARTEX_PASSWORD|" "$ENV_FILE" \
      || echo "ARTEX_PASSWORD=$ARTEX_PASSWORD" >> "$ENV_FILE"
    ok "ARTEX_URL + ARTEX_PASSWORD → $ENV_FILE"
  else
    grep -q '^ARTEX_PASSWORD=' "$ENV_FILE" || echo "ARTEX_PASSWORD=" >> "$ENV_FILE"
    warn "ARTEX_PASSWORD မထည့်ရသေး — MHT Lab ရဲ့ [ artex ] tab မှာ login လုပ်ပါ (သို့) $ENV_FILE မှာ ထည့်ပါ"
  fi
  if [[ -f "/etc/systemd/system/$SVC.service" ]]; then
    systemctl restart "$SVC" 2>/dev/null || true
    ok "mhtlab restart"
  fi
else
  warn "$APP_DIR မ ရှိ — MHT Lab ကို setup.sh နဲ့ အရင်တင်ပါ"
fi

cat <<EOF

────────────────────────────────────────────
  ✓ ARTEX stack တက်ပြီ

  console : http://127.0.0.1:$ARTEX_PORT   ← loopback only (tunnel နဲ့ပဲ ဖွင့်ပါ)
  folder  : $ARTEX_DIR
  login   : username ARTEX · password ${ARTEX_PASSWORD:-<mhtlab.env ထဲမှာ ကြည့်ပါ>}
  logs    : docker compose -f $ARTEX_DIR/docker-compose.yml logs -f artex
  stop    : docker compose -f $ARTEX_DIR/docker-compose.yml down

  MHT Lab [ artex ] tab ကို ဖွင့်ကြည့်ပါ — engine status က online / authenticated
  ဖြစ်နေရမယ်။

  LLM မရှိသေးရင် ARTEX UI → System → LLM မှာ ANTHROPIC_API_KEY / OPENAI_API_KEY
  (သို့မဟုတ် local Ollama) ထည့်ပါ — မရှိရင် task တွေ worker မ run နိုင်ပါ.
────────────────────────────────────────────
EOF
