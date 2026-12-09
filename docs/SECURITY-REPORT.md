# socialfastmm.com — လုံခြုံရေး စစ်ဆေးမှု အစီရင်ခံစာ

**ရက်စွဲ:** 2026 ဒီဇင်ဘာ 7  
**ဆာဗာ:** nginx + PHP (Yii2) + Perfect Panel  
**Hosting:** OVH France — `152.228.155.65` / `2001:41d0:270:2e00::1`  
**စမ်းသပ်သူ:** moehtetthar5 (ပိုင်ရှင် ခွင့်ပြုချက်ဖြင့်)  
**နည်းလမ်း:** Black-box + authenticated testing (GET/POST သာ၊ destructive မရှိ)

---

## ၁။ အနှစ်ချုပ်

| အဆင့်    | အရေအတွက် | အဓိက ပြဿနာ                                                             |
| -------- | -------- | ---------------------------------------------------------------------- |
| 🔴 မြင့် | ၄        | Logout က session မဖျက်၊ Cookie Secure မပါ၊ TLS 1.0/1.1၊ WAF မရှိ       |
| 🟠 အလယ်  | ၃        | `/admin` လူမြင်နိုင်၊ CDN token မှာ delete ရ၊ Security headers အားနည်း |
| 🟡 နိမ့် | ၂        | HSTS အားနည်း၊ header ထပ်နေတာ                                           |
| ✅ ကောင်း | ၈        | CSRF၊ session rotation၊ input validation၊ invoice scoping စသဖြင့်      |

**အလုံးစုံ:** ဒီ site က "ချက်ချင်း ပြိုလဲမယ့်" အနေအထား မဟုတ်ပါ။ Framework (Yii2) ရဲ့ အခြေခံလုံခြုံရေးတွေ ကောင်းကောင်း အလုပ်လုပ်တယ်။ ဒါပေမယ့် **session နဲ့ transport layer** မှာ အားနည်းချက် ရှိတယ်။

---

## ၂။ 🔴 မြင့် — အရင်ဆုံး ပြင်ရမယ့် အချက်များ

### 2.1 Logout က Server-side Session ကို မဖျက်ဘူး

**သက်သေ:**

```
login  → PHPSESSID: dg5dc5e4ajb7...
logout → /check-auth = {"isAuth":false}      ← browser မှာ ပြီး
old cookie ပြန်သုံး → /check-auth = {"isAuth":true}   ← ဆာဗာက ခွင့်ပြုနေတယ်
```

**အန္တရာယ်:** Cookie တစ်ခု ခိုးခံရရင် (XSS၊ shared computer၊ proxy log၊ malware) မင်း logout လုပ်ပြီးတောင် အဲဒီ cookie က session သက်တမ်းကုန်တဲ့အထိ အလုပ်လုပ်နေမယ်။ "ငါ logout လုပ်လိုက်ပြီ" ဆိုတဲ့ အာမခံချက် မရှိဘူး။

**ပြင်ရန်:**

```php
// logout action မှာ
Yii::$app->user->logout();
Yii::$app->session->destroy();          // ဒါ မပါလို့ ဖြစ်နေတာ
$session->regenerateID(true);
```

ဒါ့အပြင် session table မှာ `user_id` သိမ်းပြီး Account page မှာ "Log out all devices" ထည့်။

---

### 2.2 Session Cookie တွေမှာ `Secure` Flag မပါ

**သက်သေ:**

```
Set-Cookie: PHPSESSID=...; path=/; HttpOnly
Set-Cookie: _csrf_admin=...; path=/; HttpOnly; SameSite=Lax
```

`Secure` မပါ။ `SameSite` က `_csrf` မှာသာ ပါတယ်၊ `PHPSESSID` မှာ မပါ။

**အန္တရာယ်:** HTTP request တစ်ခု (redirect အရင်ဆုံး၊ mixed-content link၊ proxy) မှာ session cookie ပါသွားရင် plaintext နဲ့ ထွက်သွားမယ်။

**ပြင်ရန်:**

```ini
session.cookie_secure = 1
session.cookie_httponly = 1
session.cookie_samesite = "Lax"
```



---

### 2.3 TLS 1.0 / 1.1 ဖွင့်ထားတယ်

**သက်သေ:**

```
tls1    OK   ← ပိတ်ရမယ်
tls1_1  OK   ← ပိတ်ရမယ်
tls1_2  OK
tls1_3  OK
```

**အန္တရာယ်:** Deprecated protocol တွေ — BEAST/POODLE အုပ်စု၊ PCI-DSS မအောင်။ Modern browser တွေ မသုံးပေမယ့် scanner တွေ report လုပ်တယ်။

**ပြင်ရန်:**

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
ssl_prefer_server_ciphers off;
```



---

### 2.4 Origin IP တိုက်ရိုက် ပေါ်နေတယ် — WAF/CDN မရှိ

**သက်သေ:** `socialfastmm.com` → `152.228.155.65` (OVH) တိုက်ရိုက်။ Cloudflare မရှိ။

**အန္တရာယ်:**

- DDoS ကာကွယ်မှု လုံးဝ မရှိ
- `/admin` ကို ဘယ်နေရာကမဆို brute-force လုပ်နိုင်
- Bot/scanner တွေ တိုက်ရိုက် ရောက်နိုင်
- Rate limiting ကို app ကပဲ လုပ်ရမယ်၊ network layer က မကာကွယ်ဘူး

**ပြင်ရန်:** Cloudflare (Free plan ရတယ်) ထည့် → origin firewall မှာ port 80/443 ကို Cloudflare IP range ပဲ ခွင့်ပြု။

---

## ၃။ 🟠 အလယ် — ပြင်သင့်တာများ

### 3.1 `/admin` က လူအများ ဝင်လို့ရနေတယ်

- `/admin` → **200 OK**၊ React SPA ကို ဆာဗာက တိုက်ရိုက် ပို့နေတယ်
- `robots.txt` က ကိုယ်တိုင် ကြော်ငြာနေတယ်:

```
Disallow: /admin/
Disallow: /admin
Disallow: /logs/
Disallow: /tmp/
```

`Disallow` က "မဝင်ပါနဲ့" မဟုတ်ဘူး — "ဒီမှာ စိန်ရှိတယ်" လို့ ကြေညာတာ။ Scanner တွေ ဒီဖိုင်ကို အရင်ဆုံး ဖတ်တယ်။

**ပြင်ရန်:** Admin ကို IP allowlist (သို့) Cloudflare Access နောက်မှာ ထား။ Login မှာ rate limit (5/နာရီ) + 2FA။ robots.txt ကနေ admin path ဖျက်။

---

### 3.2 CDN Token မှာ `delete: true` ပါတယ်

`/tickets/get-cdn-token` က ImageKit JWT ကို ပေးတယ်:

```json
{
  "applicationId": 18,
  "domain": "https://socialfastmm.com",
  "accessRules": { "delete": true, "upload": true },
  "restrictions": { "maxSize": 5242880, "mimeTypes": ["image/png","image/jpeg","image/gif","text/plain","text/csv","application/pdf"] },
  "key": "uaUrFPRTtKJyklkCuVvjEw",
  "folder": "pqf7z3"
}
```

**ပြဿနာ ၃ ခု:**

1. **`delete: true`** — user တိုင်းက site ရဲ့ asset folder (`pqf7z3` = logo, CSS, icon တွေ ရှိတဲ့ folder) ထဲက ဖိုင်တွေ ဖျက်နိုင်တယ်။ Defacement vector။
2. **Folder က အားလုံးအတူတူ** — user တစ်ယောက် တင်တဲ့ ticket attachment ကို နောက်တစ်ယောက် ဖျက်နိုင်/မြင်နိုင်။
3. **Public key ကို token ထဲ ထည့်ပေးနေတယ်** — မလိုအပ်ဘဲ ဖော်ထုတ်နေတာ။

**စမ်းသပ်မှု:** token နဲ့ တိုက်ရိုက် upload လုပ်ကြည့်တော့ `400 — missing authorization parameters`။ ဆိုတော့ signature မပါဘဲ upload မရဘူး။ ဒါပေမယ့် `delete` right က config မှာ ဖွင့်ထားတာ — သီးခြား endpoint ကနေ အလုပ်လုပ်နိုင်တဲ့ အနေအထား ရှိတယ်။

**ပြင်ရန်:** `delete` ကို ပိတ်။ User တစ်ယောက်စီအတွက် folder သီးသန့် (`/tickets/{user_id}/`)။ Upload ကို server-side proxy ကနေ လုပ်ပြီး public key မဖော်။

---

### 3.3 Security Headers အားနည်း

လက်ရှိ:

```
X-Frame-Options: sameorigin          ✓
CSP: frame-ancestors 'self'          (ဒါပဲ — script-src မရှိ)
HSTS: max-age=31536000               (includeSubDomains မပါ)
Permissions-Policy: camera=(), usb=()
```

ပျောက်နေတာ: `X-Content-Type-Options`, `Referrer-Policy`, `script-src`

**ပြင်ရန်:**

```nginx
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' https://storage.perfectcdn.com https://accounts.google.com; style-src 'self' 'unsafe-inline' https://storage.perfectcdn.com; img-src 'self' data: https://storage.perfectcdn.com; frame-ancestors 'self'" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
```



---

## ၄။ 🟡 နိမ့်

- **HSTS** မှာ `includeSubDomains`/`preload` မပါ — subdomain တစ်ခု HTTP ဖြစ်နေရင် downgrade လမ်း ဖွင့်နေတယ်။
- **Header ထပ်နေတယ်** — `X-Frame-Options` နဲ့ CSP က response တစ်ခုမှာ နှစ်ခါ ပါတယ်။ nginx layer နှစ်ခု ထပ်နေတာ။ တခြားနေရာမှာလည်း ထပ်နိုင်တယ်။
- **`Server: nginx`** — version မပါတာ ကောင်းတယ်။

---

## ၅။ ✅ ကောင်းကောင်း အလုပ်လုပ်နေတာ (ဒါတွေ ဆက်ထား)

| စမ်းသပ်မှု                   | ရလဒ်                                               |
| ---------------------------- | -------------------------------------------------- |
| Session fixation             | ✅ Login မှာ PHPSESSID အသစ် ပြောင်းတယ်              |
| CSRF                         | ✅ Form တိုင်းမှာ token ရှိ (Yii2)                  |
| Order quantity validation    | ✅ `-1000` → "less than minimal"၊ `0`/`abc` → error |
| Invoice IDOR                 | ✅ ကိုယ့် ID မဟုတ်ရင် 404                           |
| Admin API (user session)     | ✅ 405/400 — user session နဲ့ မဝင်နိုင်             |
| `.git/`, `/assets/`, `/css/` | ✅ 403                                              |
| `.env`, backup, `phpinfo`    | ✅ 404                                              |
| `TRACE`/`PUT`/`OPTIONS`      | ✅ 405                                              |

---

## ၆။ မစမ်းသပ်နိုင်သေးတာ

| အချက်                    | အကြောင်းရင်း                                          |
| ------------------------ | ----------------------------------------------------- |
| Payment callback forgery | တကယ့် ငွေပေးချေမှု မလုပ်ခဲ့ဘူး (MMQR/Binance)         |
| Child panel privilege    | ဖွင့်ရင် **$60.71** ကျသင့်တယ်                         |
| Stored XSS (ticket)      | Ticket တင်ကြည့်တာ persist မဖြစ်ဘူး — list က JS-driven |
| Mass order abuse         | Per-order check ကို bulk မှာ ကျော်နိုင်လား မစမ်းရသေး  |
| API v2 IDOR              | Key က UI မှာ mask ဖြစ်နေတယ် (`****`)                  |

**စမ်းသပ်စဉ် မဖန်တီးခဲ့တာ:** order မတင်ခဲ့၊ ငွေမဖြည့်ခဲ့၊ child panel မဖွင့်ခဲ့။ Ticket တစ်ခု ကြိုးစားခဲ့ပေမယ့် မအောင်မြင်ဘူး။

---

## ၇။ ဦးစားပေး လုပ်ရမယ့် အစီအစဉ်

| # | လုပ်ရမှာ                                                    | အချိန်   |
| - | ----------------------------------------------------------- | -------- |
| 1 | Cloudflare ထည့် + origin firewall ပိတ်                      | ၃၀ မိနစ် |
| 2 | `session.cookie_secure=1` + logout မှာ `session->destroy()` | ၁၅ မိနစ် |
| 3 | `ssl_protocols TLSv1.2 TLSv1.3`                             | ၅ မိနစ်  |
| 4 | Admin ကို IP allowlist + rate limit + 2FA                   | ၁ နာရီ   |
| 5 | CDN token က `delete` ပိတ်၊ per-user folder                  | ၁ နာရီ   |
| 6 | Security headers အပြည့်                                     | ၂၀ မိနစ် |
| 7 | robots.txt ကနေ admin path ဖျက်                              | ၂ မိနစ်  |

---

## ၈။ Hacker တစ်ယောက်ရဲ့ အမြင်

ငါ တိုက်ခိုက်သူဖြစ်ရင် ဒီလို လုပ်မယ် —

1. `robots.txt` ဖတ် → `/admin` သိ
2. Origin IP ရှာ (DNS history, SSL cert transparency, MX record) → Cloudflare ရှိရင်တောင် တိုက်ရိုက် ရောက်နိုင်
3. `/admin` ကို credential stuffing — WAF မရှိလို့ ဘယ်သူမှ မတားဘူး
4. မရရင် CDN token ကို စမ်း — `delete:true` ကို အသုံးချပြီး site asset ဖျက် (defacement) ဒါမှမဟုတ် phishing page တင်
5. Cookie ရရင် logout လုပ်ပြီးတောင် ဆက်သုံး

အခုအခြေအနေမှာ (၁) နဲ့ (၅) က အလွယ်ဆုံး။ (၂) က ခက်တယ်၊ ဒါပေမယ့် လုပ်လို့ရတယ်။
