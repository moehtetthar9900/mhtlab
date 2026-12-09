#!/usr/bin/env bash
# ============================================================
#  MHT Lab — start dashboard + tunnel together
#  Ctrl-C နှိပ်ရင် နှစ်ခုလုံး ရပ်သွားမယ်
# ============================================================
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-8080}"
APP="$APP_DIR/MHTLab.py"
TOKEN_FILE="$APP_DIR/.lab_token"
DOMAIN="lab.blackpink.bond"

say() { printf "\n\033[1;36m▶ %s\033[0m\n" "$*"; }
die() { printf "\n\033[1;31m✗ %s\033[0m\n" "$*"; exit 1; }

[ -f "$APP" ] || die "MHTLab.py မတွေ့ဘူး — ဒီ script ကို MHTLab.py ရှိတဲ့ folder ထဲ ထားပါ။"
command -v cloudflared >/dev/null 2>&1 || die "cloudflared မရှိဘူး။ setup.sh ကို အရင် run ပါ။"

# ---------- token ----------
if [ ! -f "$TOKEN_FILE" ]; then
  openssl rand -hex 16 > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  printf "\033[1;33m  token အသစ် ဆောက်ပြီ — ဒါကို dashboard ရဲ့ token ကွက်လပ်မှာ ထည့်ပါ:\033[0m\n\n"
  printf "  \033[1m%s\033[0m\n\n" "$(cat "$TOKEN_FILE")"
fi
TOKEN="$(cat "$TOKEN_FILE")"

# ---------- python env ----------
if [ ! -d "$APP_DIR/.venv" ]; then
  say "venv ဆောက်နေတယ်"
  python3 -m venv "$APP_DIR/.venv"
  "$APP_DIR/.venv/bin/pip" -q install --upgrade pip
fi
"$APP_DIR/.venv/bin/python" -c "import flask, requests" 2>/dev/null \
  || { say "flask / requests install နေတယ်"; "$APP_DIR/.venv/bin/pip" -q install flask requests; }

# ---------- port free? ----------
if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  die "port $PORT ကို တခြား process က ကိုင်ထားတယ်။ ရပ်ပြီး ပြန် run ပါ:\n   lsof -nP -iTCP:$PORT -sTCP:LISTEN"
fi

# ---------- start flask ----------
say "dashboard စတင်နေတယ် (127.0.0.1:$PORT)"
LAB_TOKEN="$TOKEN" "$APP_DIR/.venv/bin/python" "$APP" >"$APP_DIR/.mhtlab.log" 2>&1 &
FLASK_PID=$!

cleanup() {
  printf "\n\033[1;33m  ရပ်နေတယ်...\033[0m\n"
  kill "$FLASK_PID" 2>/dev/null || true
  wait "$FLASK_PID" 2>/dev/null || true
  printf "  ပြီးပါပြီ။\n"
}
trap cleanup EXIT INT TERM

# wait for flask to answer
for _ in $(seq 1 25); do
  if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; then break; fi
  sleep 0.3
done
curl -fsS -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null \
  || { printf "\033[1;31m✗ dashboard မတက်ဘူး။ log:\033[0m\n"; tail -20 "$APP_DIR/.mhtlab.log"; exit 1; }
printf "  \033[1;32m✓\033[0m http://127.0.0.1:%s\n" "$PORT"

# Mac ကို အိပ်မသွားအောင် ထိန်း
if command -v caffeinate >/dev/null 2>&1; then
  caffeinate -i -w "$FLASK_PID" >/dev/null 2>&1 &
fi

# ---------- start tunnel ----------
printf "\n\033[1;36m▶ tunnel ဖွင့်နေတယ်\033[0m\n"
printf "  \033[1;32m→  https://%s\033[0m\n" "$DOMAIN"
printf "  \033[1m   token: %s\033[0m\n" "$TOKEN"
printf "  (ရပ်ဖို့ Ctrl-C)\n\n"

cloudflared tunnel run mhtlab
