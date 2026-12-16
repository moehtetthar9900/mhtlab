# Brute force — "အတုလား၊ တကယ်လား" စစ်နည်း

Engine က အလုပ်လုပ်ရဲ့လား ဆိုတာ **wordlist မှန်တာနဲ့ မ စစ်နိုင်ဘူး**။
စစ်လို့ ရတဲ့ တစ်ခုတည်းသော နည်းက **အဖြေ သိပြီးသား နှစ်ခု** ကို တိုက်ကြည့်တာ။

---

## ၁။ Positive control — "မှန်တဲ့ စကားဝှက် ကို HIT ပြလား"

ကိုယ့်မှာ ရှိပြီးသား အကောင့်တစ်ခု (ဥပမာ ကိုယ့် admin) ရဲ့ password ကို
wordlist ထဲ **ထိပ်ဆုံးမှာ** ထည့်ပြီး run ပါ။

```
usernames : <မင်း အကောင့်>
passwords : <မင်း တကယ့် စကားဝှက်>
            wrong1
            wrong2
```

| ရလဒ် | အဓိပ္ပာယ် |
|---|---|
| `found = admin:realpass` | ✅ engine တကယ် အလုပ်လုပ်တယ် |
| `found = []` | 🔴 တစ်ခုခု မှားနေတယ် — အောက်က ဇယားကို ကြည့် |

## ၂။ Negative control — "မှားတဲ့ စကားဝှက် ကို HIT မ ပြဘူးလား"

wordlist မှာ **မှားတဲ့ စကားဝှက် သီးသန့်** ထားပြီး run ပါ။

| ရလဒ် | အဓိပ္ပာယ် |
|---|---|
| `found = []` | ✅ တိကျတယ် |
| `found = admin:wrong1` | 🔴 false positive — heuristic မ ကောင်းဘူး |

> ဒီ ၂ ခု ပေါင်းစပ်ရင်: **hit တစ်ခုက တကယ် ဟုတ်တယ်၊ hit မ ရှိတာက တကယ် မ ရှိတာလို့ ယုံလို့ ရပြီ**။

## ၃။ Counter တွေကို ဖတ်ပါ — ဒါက အရှင်းဆုံး သဲလွန်စ

Dashboard ရဲ့ stats မှာ `codes` နဲ့ `errors` ကို ကြည့်ပါ။

| `codes` | အဓိပ္ပာယ် | လုပ်ရမယ့် အလုပ် |
|---|---|---|
| `200` / `302` | request တကယ် ရောက်တယ် | ပုံမှန် |
| `401` | ရောက်တယ်၊ စကားဝှက် မှားတယ် | ပုံမှန် |
| **`400`** | **request ကို form ကို မ ရောက်ခင် ပယ်လိုက်တယ်** (CSRF/Referer) | 🔴 ဒါက "အတု" ရဲ့ အဓိက အကြောင်းရင်း |
| `403` / `429` / `503` | WAF / rate limit ပိတ်တယ် | `blocked` counter တက်မယ် — ခဏ ရပ်ပါ |
| `0` + `errors` | TCP/TLS မ ရောက်ဘူး | network/proxy စစ်ပါ |

`codes` မှာ `400` ချည်းပဲ ဆိုရင် **wordlist တစ်ခုလုံး ဘယ်လောက်ကြီးကြီး အသုံးမ ဝင်ဘူး** —
ဘယ် password မှ ဆာဗာ ဆီ မ ရောက်ဘူး။

---

## 2026-12-16 တွေ့ချက် — `400` ရဲ့ အကြောင်းရင်း

`socialfastmm.com` က login POST ကို **`Referer` header မ ပါရင်** ချက်ချင်း ပယ်တယ်:

```
POST /  (Referer မပါ)   → 400  40 bytes   "Unable to verify your domain submission."
POST /  (Referer ပါ)     → 401  72945 bytes  login page (စကားဝှက် မှား)
```

`_session()` က Referer မ ပို့ခဲ့လို့ attempt တိုင်း `400` ဖြစ်ပြီး **found ဘယ်တော့မှ မ ပေါ်ဘူး**။
ပြင်လိုက်တာ: `_session()` က target ရဲ့ origin ကို `Referer` + `Origin` အဖြစ် ထည့်တယ်။

စစ်ပြီးရလဒ် (မှားတဲ့ credential ၂ ခု၊ thread ၁၊ delay ၁s):

| build | attempts | codes | found |
|---|---|---|---|
| ဟောင်း (Referer မ ပါ) | 2 | `{'400': 2}` | `[]` |
| အသစ် (Referer ပါ) | 2 | `{'401': 2}` | `[]` |

`401` ဆိုတာ **ဆာဗာ က credential ကို တကယ် စစ်တယ်** ဆိုတဲ့ အထောက်အထား။

---

## စမ်းတဲ့အခါ သတိ

- **Login URL** ကို form ရဲ့ `action` အတိအကျ ထည့်ပါ။ `socialfastmm.com` ဆိုရင် action က `/` မို့
  `https://socialfastmm.com/` ပဲ။ `/site/login` စတာမျိုး မ ဟုတ်ဘူး။
- **Field name** ကို ဗလာ ထားပါ — engine က `LoginForm[username]` / `LoginForm[password]` ကို
  auto ရှာတယ် (event မှာ `fields auto: …` လို့ ပြမယ်)။
- **Threads ၁–၅** ပဲ။ 1 vCPU မို့ ၂၀ ဆို tool ကိုယ်တိုင် နှေးမယ်၊ site က rate limit လည်း ထိမယ်။
- **Auto CSRF** ဖွင့်ထားပါ (`_csrf` hidden input ကို session တစ်ခုစီ ယူတယ်)။
- `blocked` counter တက်လာရင် ရပ်ပါ — site ရဲ့ `limit_req` က မင်း IP ကို ပိတ်လိုက်တာ။
