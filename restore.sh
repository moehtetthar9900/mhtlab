#!/usr/bin/env bash
# restore.sh — bring this project back to life on a fresh machine.
#
#   ./restore.sh            set up, print the token, start the app
#   ./restore.sh --setup    set up only (no start)
#   ./restore.sh --token    print the existing token
#
# Works on macOS and Debian/Ubuntu. Creates .venv/ next to this file.

set -euo pipefail
cd "$(dirname "$0")"

GREEN=$'\033[1;32m'; YELLOW=$'\033[1;33m'; RED=$'\033[1;31m'; DIM=$'\033[2m'; RST=$'\033[0m'
ok()   { printf "  ${GREEN}✓${RST} %s\n" "$*"; }
warn() { printf "  ${YELLOW}!${RST} %s\n" "$*"; }
die()  { printf "  ${RED}✗${RST} %s\n" "$*" >&2; exit 1; }

MODE="start"
case "${1:-}" in
  --setup) MODE="setup" ;;
  --token) MODE="token" ;;
  --help|-h) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
esac

TOKEN_FILE=".lab_token"

print_token() {
  if [ -f "$TOKEN_FILE" ]; then
    printf "  token: ${GREEN}%s${RST}\n" "$(cat "$TOKEN_FILE")"
  else
    warn "token မ ရှိသေးဘူး — ./restore.sh --setup run ပါ"
  fi
}

if [ "$MODE" = "token" ]; then print_token; exit 0; fi

printf "\n${DIM}MHT Lab · restore${RST}\n\n"

[ -f MHTLab.py ] || die "MHTLab.py မ တွေ့ဘူး — repo ထဲမှာ run ပါ"

# ---- 1. python ----------------------------------------------------------
command -v python3 >/dev/null 2>&1 || die "python3 မ ရှိဘူး — https://www.python.org/downloads/"
PYV="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
ok "python $PYV"

# ---- 2. venv ------------------------------------------------------------
if [ ! -d .venv ]; then
  python3 -m venv .venv 2>/dev/null || die "venv မ ဆောက်နိုင်ဘူး — Debian/Ubuntu ဆိုရင်: sudo apt install -y python3-venv"
  ok "venv ဆောက်ပြီ"
else
  ok "venv ရှိပြီးသား"
fi

# shellcheck disable=SC1091
source .venv/bin/activate

# ---- 3. deps ------------------------------------------------------------
python -c 'import flask, requests' 2>/dev/null || {
  printf "  ${DIM}flask + requests တင် နေတယ်…${RST}\n"
  pip install -q --upgrade pip
  pip install -q -r requirements.txt || die "pip install မ အောင်ဘူး"
}
ok "flask $(python -c 'import importlib.metadata as m;print(m.version("flask"))') · requests $(python -c 'import importlib.metadata as m;print(m.version("requests"))')"

# ---- 4. token -----------------------------------------------------------
if [ ! -f "$TOKEN_FILE" ]; then
  python -c 'import secrets;print(secrets.token_hex(16))' > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  ok "token အသစ် ဆောက်ပြီ (.lab_token, chmod 600)"
else
  ok ".lab_token ရှိပြီးသား"
fi

# ---- 5. port ------------------------------------------------------------
PORT="${PORT:-8080}"
if command -v lsof >/dev/null 2>&1 && lsof -ti:"$PORT" >/dev/null 2>&1; then
  warn "port $PORT ကို တခြား process က ကိုင်ထားတယ် — PORT=8090 ./restore.sh နဲ့ စမ်းပါ"
fi

print_token

if [ "$MODE" = "setup" ]; then
  printf "\n  ပြီးပါပြီ။ စရန်:  ${GREEN}./restore.sh${RST}\n\n"
  exit 0
fi

printf "\n  ${GREEN}http://127.0.0.1:%s${RST}  ${DIM}(Ctrl-C နဲ့ ရပ်)${RST}\n\n" "$PORT"
export LAB_TOKEN="$(cat "$TOKEN_FILE")"
exec python MHTLab.py
