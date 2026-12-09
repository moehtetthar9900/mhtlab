#!/usr/bin/env bash
# MHTLab — VPS setup (Ubuntu 22.04 / 24.04)
# Usage:  sudo ./setup.sh
# Needs:  MHTLab.py in the same folder as this script

set -euo pipefail

APP_DIR=/opt/mhtlab
SVC=mhtlab

ok()   { printf "  \033[1;32m✓\033[0m %s\n" "$*"; }
warn() { printf "  \033[1;33m!\033[0m %s\n" "$*"; }
step() { printf "\n\033[1;36m▶ %s\033[0m\n" "$*"; }
die()  { printf "  \033[1;31m✗\033[0m %s\n" "$*"; exit 1; }

[[ $EUID -eq 0 ]] || die "sudo နဲ့ run ပါ:  sudo ./setup.sh"
[[ -f ./MHTLab.py ]] || die "MHTLab.py ကို ဒီ folder ထဲ ထည့်ပါ (setup.sh နဲ့ အတူ)"

step "1/6  package သွင်းနေတယ်"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip curl ca-certificates >/dev/null
ok "python3 $(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')"

step "2/6  app folder ပြင်နေတယ်"
mkdir -p "$APP_DIR"
install -m 644 ./MHTLab.py "$APP_DIR/MHTLab.py"
ok "$APP_DIR/MHTLab.py"

step "3/6  venv + dependency"
if [[ ! -x "$APP_DIR/venv/bin/python" ]]; then
  python3 -m venv "$APP_DIR/venv"
fi
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q flask requests
ok "flask $(  "$APP_DIR/venv/bin/python" -c 'import importlib.metadata as m;print(m.version("flask"))')"
ok "requests $(  "$APP_DIR/venv/bin/python" -c 'import importlib.metadata as m;print(m.version("requests"))')"

step "4/6  token"
if [[ -f "$APP_DIR/.lab_token" ]]; then
  TOKEN="$(cat "$APP_DIR/.lab_token")"
  ok "token ရှိပြီးသား — အတိုင်း ထား"
else
  TOKEN="$(openssl rand -hex 16 2>/dev/null || python3 -c 'import secrets;print(secrets.token_hex(16))')"
  printf '%s' "$TOKEN" > "$APP_DIR/.lab_token"
  chmod 600 "$APP_DIR/.lab_token"
  ok "token အသစ် ဆောက်ပြီ"
fi

cat > "$APP_DIR/mhtlab.env" <<EOF
PORT=8080
LAB_TOKEN=$TOKEN
PYTHONUNBUFFERED=1
EOF
chmod 600 "$APP_DIR/mhtlab.env"
ok "env ဖိုင် — $APP_DIR/mhtlab.env"

step "5/6  systemd service"
cat > "/etc/systemd/system/$SVC.service" <<EOF
[Unit]
Description=MHTLab dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/mhtlab.env
ExecStart=$APP_DIR/venv/bin/python $APP_DIR/MHTLab.py
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SVC" >/dev/null 2>&1 || true
systemctl restart "$SVC"
ok "service ဖွင့်ပြီ — LimitNOFILE=65535"

step "6/6  စမ်းနေတယ်"
CODE=""
for i in $(seq 1 20); do
  sleep 0.5
  CODE="$(curl -s -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:8080/ 2>/dev/null || true)"
  [[ "$CODE" == "200" ]] && break
done

if [[ "$CODE" == "200" ]]; then
  ok "http://127.0.0.1:8080 → 200"
else
  warn "200 မ ရဘူး (code=$CODE) — log ကြည့်ပါ:  journalctl -u $SVC -n 40 --no-pager"
fi

IP="$(curl -s -m 5 https://ifconfig.me 2>/dev/null || echo '?')"

cat <<EOF

────────────────────────────────────────────
  ✓ ပြီးပါပြီ

  local   : http://127.0.0.1:8080
  public  : http://$IP:8080   ← အပြင်က ပိတ်ထားတယ် (လုံခြုံ)

  token   : $TOKEN

  status  : systemctl status $SVC
  log     : journalctl -u $SVC -f
  stop    : systemctl stop $SVC

  နောက်ဆင့် — tunnel ချိတ်ဖို့:
    ./tunnel.sh
────────────────────────────────────────────
EOF
