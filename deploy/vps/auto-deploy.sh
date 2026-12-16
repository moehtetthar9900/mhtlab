#!/usr/bin/env bash
# ============================================================
#  MHT Lab — GitHub → VPS auto-deploy
#
#  GitHub မှာ MHTLab.py ကို edit → commit လုပ်ရင်
#  ဒီ script က ၁ မိနစ်အတွင်း ဆွဲယူပြီး service ကို restart လုပ်တယ်။
#
#  cron:  * * * * * /srv/mhtlab/deploy/vps/auto-deploy.sh
# ============================================================
set -uo pipefail

REPO="/srv/mhtlab"
APP="/opt/mhtlab"
PY="$APP/venv/bin/python"
SVC="mhtlab"
LOG="/var/log/mhtlab-deploy.log"
BRANCH="main"

log() { echo "$(date -Is) $*" >> "$LOG"; }

cd "$REPO" || { log "ERROR repo မ ရှိ"; exit 1; }

git fetch --quiet origin "$BRANCH" || { log "ERROR git fetch"; exit 1; }

LOCAL=$(git rev-parse HEAD)
REMOTE=$(git rev-parse "origin/$BRANCH")
[ "$LOCAL" = "$REMOTE" ] && exit 0

# ---- 1. syntax check (မကောင်းရင် မ deploy) ----
if ! git show "origin/$BRANCH:MHTLab.py" > /tmp/mhtlab.candidate.py 2>/dev/null; then
  log "ERROR MHTLab.py ကို repo ထဲ မ တွေ့"; exit 1
fi
if ! "$PY" -c "import ast,sys;ast.parse(open('/tmp/mhtlab.candidate.py').read())" 2>/dev/null; then
  log "ERROR syntax မှားနေတယ် — deploy မ လုပ်ဘူး ($REMOTE)"
  exit 1
fi

# ---- 2. deploy ----
git merge --quiet --ff-only "origin/$BRANCH" || { log "ERROR merge"; exit 1; }
OLD_MD5=$(md5sum "$APP/MHTLab.py" 2>/dev/null | cut -d' ' -f1)
NEW_MD5=$(md5sum "$REPO/MHTLab.py" | cut -d' ' -f1)
cp "$APP/MHTLab.py" "$APP/MHTLab.py.prev" 2>/dev/null || true
install -m 644 "$REPO/MHTLab.py" "$APP/MHTLab.py"

# helper scripts (tools/brute-run.py) — no restart needed
if [ -d "$REPO/tools" ]; then
  mkdir -p "$APP/tools"
  rsync -a --delete "$REPO/tools/" "$APP/tools/" 2>/dev/null || cp -r "$REPO/tools/." "$APP/tools/"
  chmod +x "$APP"/tools/*.py 2>/dev/null || true
fi

# docs / tools only → nothing to restart
if [ "$OLD_MD5" = "$NEW_MD5" ]; then
  log "OK $(git rev-parse --short HEAD) (code မ ပြောင်း — restart မ လုပ်) $(git log -1 --pretty=%s | head -c 60)"
  tail -n 200 "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
  exit 0
fi

systemctl restart "$SVC"
sleep 2

# ---- 3. health check + rollback ----
if systemctl is-active --quiet "$SVC" && \
   curl -sf -o /dev/null -m 5 "http://127.0.0.1:8080/"; then
  log "OK $(git rev-parse --short HEAD) $(git log -1 --pretty=%s | head -c 60)"
else
  log "FAIL restart — rollback လုပ်နေတယ် ($(git rev-parse --short HEAD))"
  [ -f "$APP/MHTLab.py.prev" ] && cp "$APP/MHTLab.py.prev" "$APP/MHTLab.py"
  systemctl restart "$SVC"
  log "ROLLED BACK"
  exit 1
fi

# log ကို ၂၀၀ ကြောင်း ပဲ ထား
tail -n 200 "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
