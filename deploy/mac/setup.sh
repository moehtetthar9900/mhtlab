#!/usr/bin/env bash
# ============================================================
#  MHT Lab — Cloudflare Tunnel setup (run ONCE)
#  Creates the tunnel + DNS record + config for lab.blackpink.bond
# ============================================================
set -euo pipefail

DOMAIN="lab.blackpink.bond"
TUNNEL="mhtlab"
LOCAL_PORT="${PORT:-8080}"
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
CFG_DIR="$HOME/.cloudflared"
CFG="$CFG_DIR/config.yml"

say() { printf "\n\033[1;36m▶ %s\033[0m\n" "$*"; }
ok()  { printf "  \033[1;32m✓\033[0m %s\n" "$*"; }
die() { printf "\n\033[1;31m✗ %s\033[0m\n" "$*"; exit 1; }

printf "\033[1m================================================\033[0m\n"
printf "\033[1m  MHT Lab  →  https://%s\033[0m\n" "$DOMAIN"
printf "\033[1m================================================\033[0m\n"

# ---------- 1. cloudflared installed? ----------
say "1/5  cloudflared ရှိမရှိ စစ်နေတယ်"
if ! command -v cloudflared >/dev/null 2>&1; then
  printf "  မရှိသေးဘူး။ brew နဲ့ install လုပ်မယ်...\n"
  if command -v brew >/dev/null 2>&1; then
    brew install cloudflared
  else
    die "Homebrew မရှိဘူး။ https://brew.sh ကနေ အရင် install လုပ်ပါ၊ ပြီးမှ ဒီ script ပြန် run ပါ။"
  fi
fi
ok "$(cloudflared --version 2>/dev/null | head -1)"

# ---------- 2. login ----------
say "2/5  Cloudflare account ချိတ်နေတယ်"
if [ -f "$CFG_DIR/cert.pem" ]; then
  ok "cert.pem ရှိပြီးသား — login လုပ်ပြီးသား"
else
  printf "  browser ပွင့်လာမယ်။ blackpink.bond ရှိတဲ့ account ကို ရွေးပြီး Authorize နှိပ်ပါ။\n"
  cloudflared tunnel login
  [ -f "$CFG_DIR/cert.pem" ] || die "login မအောင်ဘူး။ ပြန် run ကြည့်ပါ။"
  ok "login အောင်ပြီ"
fi

# ---------- 3. create tunnel ----------
say "3/5  tunnel '$TUNNEL' ဆောက်နေတယ်"
TID="$(cloudflared tunnel list 2>/dev/null | awk -v n="$TUNNEL" '$2==n {print $1; exit}' || true)"

if [ -n "$TID" ]; then
  ok "tunnel ရှိပြီးသား — ID: $TID"
else
  OUT="$(cloudflared tunnel create "$TUNNEL" 2>&1 || true)"
  TID="$(printf '%s' "$OUT" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)"
  [ -n "$TID" ] || { printf '%s\n' "$OUT"; die "tunnel ဆောက်မရဘူး။"; }
  ok "tunnel အသစ် ဆောက်ပြီ — ID: $TID"
fi

CRED="$CFG_DIR/$TID.json"
[ -f "$CRED" ] || die "credentials ဖိုင် မတွေ့ဘူး: $CRED"

# ---------- 4. config.yml ----------
say "4/5  config.yml ရေးနေတယ်"
mkdir -p "$CFG_DIR"
if [ -f "$CFG" ]; then
  cp "$CFG" "$CFG.bak.$(date +%s)"
  printf "  ဖိုင်အဟောင်းကို backup လုပ်ထားတယ်\n"
fi

cat > "$CFG" <<YAML
# MHT Lab — generated $(date '+%Y-%m-%d %H:%M')
tunnel: $TID
credentials-file: $CRED

ingress:
  - hostname: $DOMAIN
    service: http://127.0.0.1:$LOCAL_PORT
  - service: http_status:404
YAML

ok "~/.cloudflared/config.yml"
cloudflared tunnel ingress validate 2>&1 | sed 's/^/  /' || true

# ---------- 5. DNS ----------
say "5/5  DNS record ချိတ်နေတယ် ($DOMAIN)"
DNS_OUT="$(cloudflared tunnel route dns "$TUNNEL" "$DOMAIN" 2>&1 || true)"

# အမှား ၁ — တခြား zone ထဲ ထည့်သွားတယ် (ဥပမာ lab.blackpink.bond.moethetthar.bond)
if printf '%s' "$DNS_OUT" | grep -qF "$DOMAIN."; then
  printf '%s\n' "$DNS_OUT" | sed 's/^/  /'
  die "မှားယွင်းတဲ့ zone ထဲ ထည့်သွားတယ် — cert.pem က တခြား domain အတွက် ဖြစ်နေတယ်။

   ဖြေရှင်းနည်း:
     rm ~/.cloudflared/cert.pem
     ./setup.sh

   browser ပွင့်လာရင် '$DOMAIN' ရဲ့ zone ကို ရွေးပါ။
   (မှားတဲ့ zone ကို မ ရွေးပါနဲ့ — အဲဒါကြောင့် ဒီ error တက်တာ)"
fi

if printf '%s' "$DNS_OUT" | grep -qiE 'already exists|already configured'; then
  ok "DNS record ရှိပြီးသား"
elif printf '%s' "$DNS_OUT" | grep -qiE 'error|failed|denied|forbidden'; then
  printf '%s\n' "$DNS_OUT" | sed 's/^/  /'
  die "DNS record မ ဆောက်နိုင်ဘူး။

   Cloudflare dashboard → $DOMAIN → DNS → Records → Add record:
     Type:   CNAME
     Name:   lab
     Target: $TID.cfargotunnel.com
     Proxy:  Proxied (လိမ္မော်ရောင်)"
else
  ok "CNAME $DOMAIN → $TID.cfargotunnel.com"
fi

# အတည်ပြု — record တကယ် ရှိမရှိ
sleep 2
if command -v dig >/dev/null 2>&1; then
  CHK="$(dig @1.1.1.1 +short "$DOMAIN" 2>/dev/null | head -1 || true)"
  if [ -n "$CHK" ]; then
    ok "DNS ဖြေပြီ — $CHK"
  else
    printf "  \033[1;33m!\033[0m DNS မ ဖြေသေးဘူး — ၁ မိနစ်လောက် စောင့်ပြီး စစ်ပါ: dig @1.1.1.1 +short %s\n" "$DOMAIN"
  fi
fi

# ---------- done ----------
printf "\n\033[1;32m================================================\033[0m\n"
printf "\033[1;32m  Setup ပြီးပါပြီ\033[0m\n"
printf "\033[1;32m================================================\033[0m\n"
cat <<NEXT

  နောက်တစ်ဆင့်:

    ./up.sh

  ပြီးရင် browser မှာ ဖွင့်ပါ:

    https://$DOMAIN

  (ပထမဆုံး ဖွင့်တဲ့အခါ ၁-၂ မိနစ် စောင့်ရနိုင်တယ် — DNS propagate)

NEXT
