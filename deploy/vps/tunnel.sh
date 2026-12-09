#!/usr/bin/env bash
# MHTLab — Cloudflare Tunnel on the VPS
# Usage:  sudo ./tunnel.sh
# Needs:  ~/.cloudflared/ ထဲမှာ config.yml + <ID>.json + cert.pem ရှိရမယ်
#         (Mac ကနေ: scp -r ~/.cloudflared root@<IP>:/root/)

set -euo pipefail

SRC=/root/.cloudflared
DST=/etc/cloudflared

ok()   { printf "  \033[1;32m✓\033[0m %s\n" "$*"; }
warn() { printf "  \033[1;33m!\033[0m %s\n" "$*"; }
step() { printf "\n\033[1;36m▶ %s\033[0m\n" "$*"; }
die()  { printf "  \033[1;31m✗\033[0m %s\n" "$*"; exit 1; }

[[ $EUID -eq 0 ]] || die "sudo နဲ့ run ပါ:  sudo ./tunnel.sh"

step "1/5  စစ်ဆေးနေတယ်"
[[ -f "$SRC/config.yml" ]] || die "$SRC/config.yml မ ရှိဘူး — Mac ကနေ scp လုပ်ပါ"
ok "config.yml"

CRED="$(grep -E '^\s*credentials-file:' "$SRC/config.yml" | head -1 | sed 's/.*credentials-file:\s*//' | tr -d '"' || true)"
[[ -n "$CRED" ]] || die "config.yml ထဲမှာ credentials-file: မ ပါဘူး"
CRED_BASE="$(basename "$CRED")"
[[ -f "$SRC/$CRED_BASE" ]] || die "$SRC/$CRED_BASE မ ရှိဘူး (credentials json)"
ok "credentials — $CRED_BASE"

step "2/5  cloudflared သွင်းနေတယ်"
if command -v cloudflared >/dev/null 2>&1; then
  ok "ရှိပြီးသား — $(cloudflared --version 2>/dev/null | head -1)"
else
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64)  BIN=cloudflared-linux-amd64 ;;
    aarch64) BIN=cloudflared-linux-arm64 ;;
    *) die "ဒီ architecture ($ARCH) ကို မ ပံ့ပိုးဘူး" ;;
  esac
  curl -fsSL -o /usr/local/bin/cloudflared \
    "https://github.com/cloudflare/cloudflared/releases/latest/download/$BIN"
  chmod +x /usr/local/bin/cloudflared
  ok "$(cloudflared --version 2>/dev/null | head -1)"
fi

step "3/5  config ကို /etc/cloudflared ဆီ ကူးနေတယ်"
mkdir -p "$DST"
install -m 600 "$SRC/$CRED_BASE" "$DST/$CRED_BASE"
[[ -f "$SRC/cert.pem" ]] && install -m 600 "$SRC/cert.pem" "$DST/cert.pem" || true

# credentials-file path ကို Mac path → VPS path ပြောင်း
sed -E "s#^(\s*credentials-file:).*#\1 $DST/$CRED_BASE#" "$SRC/config.yml" > "$DST/config.yml"
chmod 600 "$DST/config.yml"
ok "$DST/config.yml"
printf "     %s\n" "$(grep 'credentials-file:' "$DST/config.yml" | sed 's/^ *//')"

step "4/5  service install"
if systemctl list-unit-files | grep -q '^cloudflared\.service'; then
  systemctl restart cloudflared
  ok "ရှိပြီးသား — restart လုပ်ပြီ"
else
  cloudflared service install >/dev/null 2>&1 || true
  systemctl enable cloudflared >/dev/null 2>&1 || true
  systemctl restart cloudflared
  ok "service တင်ပြီ"
fi

step "5/5  စမ်းနေတယ်"
sleep 4
if systemctl is-active --quiet cloudflared; then
  ok "cloudflared active"
else
  warn "cloudflared မ run ဘူး — journalctl -u cloudflared -n 40 --no-pager"
fi

HOSTS="$(grep -E '^\s*-\s*hostname:' "$DST/config.yml" | sed 's/.*hostname:\s*//' | tr -d '"' || true)"

cat <<EOF

────────────────────────────────────────────
  ✓ tunnel ပြီးပါပြီ

  hostname:
$(printf "     https://%s\n" $HOSTS)

  status : systemctl status cloudflared
  log    : journalctl -u cloudflared -f
  stop   : systemctl stop cloudflared

  ⚠️  Mac ရဲ့ cloudflared ကို ရပ်ထားပါ —
      နှစ်ခု တစ်ချိန်တည်း run ရင် Cloudflare က
      အလှည့်ကျ ပို့မယ် (တစ်ခါ Mac၊ တစ်ခါ VPS)
────────────────────────────────────────────
EOF
