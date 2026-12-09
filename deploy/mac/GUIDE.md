# MHT Lab — `lab.blackpink.bond` ချိတ်နည်း

ဒီလမ်းညွှန်က မင်း Mac ပေါ်က dashboard ကို `https://lab.blackpink.bond` ကနေ
ဖုန်း၊ တခြားကွန်ပျူတာ၊ ဘယ်နေရာကမဆို ဖွင့်လို့ရအောင် လုပ်တာ။

**လိုတာ:** ၁၀ မိနစ်၊ Cloudflare account (blackpink.bond ရှိပြီးသား)၊ Mac။

---

## အရင်ဆုံး — ဖိုင် ၃ ခုကို နေရာချပါ

`MHTLab.py` ရှိတဲ့ folder ထဲမှာပဲ ဒီဖိုင်တွေ ထားပါ:

```
MHTLab.py
setup.sh          ← အသစ်
up.sh             ← အသစ်
```

Terminal ဖွင့်ပြီး အဲဒီ folder ကို သွားပါ:

```bash
cd ~/Downloads
chmod +x setup.sh up.sh
```

---

## အဆင့် ၁ — setup.sh run (တစ်ခါပဲ)

```bash
./setup.sh
```

ဒါက အလုပ်တွေ အစဉ်လိုက် လုပ်သွားမယ်:

| လုပ်တာ | မင်း ဘာလုပ်ရမလဲ |
|---|---|
| cloudflared install | ဘာမှ မလုပ်ရ — အလိုအလျောက် |
| Cloudflare login | **browser ပွင့်လာမယ် → `blackpink.bond` ရှိတဲ့ account ရွေး → Authorize နှိပ်** |
| tunnel ဆောက် | ဘာမှ မလုပ်ရ |
| config.yml ရေး | ဘာမှ မလုပ်ရ |
| DNS record ချိတ် | ဘာမှ မလုပ်ရ |

အဆင်ပြေရင် အဆုံးမှာ ဒီလို ပေါ်လာမယ်:

```
================================================
  Setup ပြီးပါပြီ
================================================
  နောက်တစ်ဆင့်:  ./up.sh
```

> **မအောင်ရင်:** `cloudflared tunnel login` ကို ကိုယ်တိုင် run ကြည့်ပါ။
> browser မပွင့်ရင် terminal က ပြတဲ့ link ကို copy ယူပြီး ကိုယ်တိုင် ဖွင့်ပါ။

---

## အဆင့် ၂ — Cloudflare Access ထည့် (အရေးကြီးဆုံး)

ဒီ dashboard မှာ **site ကို တိုက်တဲ့ ခလုတ်တွေ** ပါတယ်။
Link ရတဲ့ သူတိုင်း နှိပ်လို့ရနေရင် အန္တရာယ် ရှိတယ်။ ဒါကြောင့် ကာပါ။

Cloudflare dashboard မှာ:

1. ဘယ်ဘက် menu → **Zero Trust**
2. **Access → Applications → Add an application → Self-hosted**
3. ဖြည့်ပါ:
   - Application name: `MHT Lab`
   - Session duration: `24 hours`
   - Application domain: `lab` `.blackpink.bond`
4. **Next** → Policy:
   - Policy name: `only me`
   - Action: **Allow**
   - Include → **Emails** → မင်း email ထည့်
5. **Next** → **Save**

ပြီးရင် `lab.blackpink.bond` ဖွင့်တိုင်း email OTP တောင်းမယ်။
မင်း email မဟုတ်ရင် ဘယ်သူမှ ဆက်မဝင်နိုင်ဘူး။

> Free plan မှာ user ၅၀ အထိ ရတယ်။ ပိုက်ဆံ မကုန်ဘူး။

---

## အဆင့် ၃ — up.sh run

```bash
./up.sh
```

ဒါက တစ်ချိန်တည်းမှာ:

- token အသစ် ဆောက်တယ် (ပထမဆုံးအကြိမ်ပဲ)
- Python venv + flask/requests စစ်တယ်
- dashboard ကို `127.0.0.1:8080` မှာ ဖွင့်တယ်
- Mac ကို အိပ်မသွားအောင် `caffeinate` နဲ့ ထိန်းတယ်
- tunnel ဖွင့်တယ်

Terminal မှာ ဒီလို ပေါ်လာမယ်:

```
▶ dashboard စတင်နေတယ် (127.0.0.1:8080)
  ✓ http://127.0.0.1:8080
▶ tunnel ဖွင့်နေတယ်
  →  https://lab.blackpink.bond
     token: 3f9a2c7e18b40d5a6e2f9c1b7d4a8e03
  (ရပ်ဖို့ Ctrl-C)
```

**အဲဒီ token ကို မှတ်ထားပါ** (ဖိုင်ထဲမှာ သိမ်းထားတယ်: `.lab_token`။ ပြန်ကြည့်ချင်ရင် `cat .lab_token`)

---

## အဆင့် ၄ — browser မှာ ဖွင့်

```
https://lab.blackpink.bond
```

1. Cloudflare Access က email OTP တောင်းမယ် → ထည့်ပါ
2. Dashboard ပေါ်လာမယ်
3. ညာဘက်အပေါ်က **token ကွက်လပ်** မှာ အပေါ်က token ကို paste လုပ်ပါ
4. **Save** ဖြစ်သွားမယ် (localStorage မှာ သိမ်းထားတယ် — နောက်တစ်ခါ ပြန်မထည့်ရဘူး)

ပြီးပါပြီ။ အခု ဖုန်းကနေ၊ ကော်ဖီဆိုင်က လက်ပ်တော့ကနေ ဖွင့်လို့ရပြီ။

---

## နေ့စဉ် အသုံးပြုပုံ

```bash
cd ~/Downloads
./up.sh
```

ရပ်ချင်ရင် terminal မှာ **Ctrl-C**။ dashboard ရော tunnel ပါ ရပ်သွားမယ်။

---

## ပြဿနာ ဖြေရှင်းဇယား

| မြင်ရတာ | အကြောင်းရင်း | ဖြေရှင်းနည်း |
|---|---|---|
| `502 Bad Gateway` | tunnel run မနေဘူး | `./up.sh` ကို run ထားရဲ့လား စစ်ပါ |
| `1033 Tunnel error` | tunnel ပြတ်နေတယ် | terminal မှာ `cloudflared tunnel run mhtlab` ပြန် run |
| `401 unauthorized` | token မှားနေတယ် | `cat .lab_token` နဲ့ ပြန်ယှဉ်ပါ |
| Dashboard ပေါ်ပေမယ့် ဂဏန်း မရွေ့ | API ခေါ်မရ | token ကွက်လပ်ကို ပြန် paste လုပ် |
| `port 8080 ကို တခြား process က ကိုင်ထားတယ်` | dashboard တစ်ခု run နေတယ် | `lsof -nP -iTCP:8080 -sTCP:LISTEN` → `kill <PID>` |
| Domain မပွင့်သေးဘူး | DNS propagate နေတယ် | ၁–၂ မိနစ် စောင့်ပါ |
| Mac အိပ်သွားရင် ပြတ်တယ် | `caffeinate` မအလုပ်လုပ်ဘူး | `caffeinate -i ./up.sh` နဲ့ run ပါ |

---

## လုံးဝ မလုပ်ရမယ့် အချက် ၃ ချက်

1. **`blackpink.bond` ရဲ့ root DNS record ကို မထိပါနဲ့။**
   အဲဒါက မင်း တကယ့် website ကို ညွှန်နေတယ်။ ထိလိုက်ရင် site ပျက်မယ်။
   `lab.` subdomain ပဲ သုံးပါ။

2. **`MHTLab.py` ထဲက `host="127.0.0.1"` ကို `0.0.0.0` မပြောင်းပါနဲ့။**
   Tunnel က `127.0.0.1` ကို လှမ်းချိတ်တယ်။ `0.0.0.0` ပြောင်းရင်
   WiFi အတူတူရှိတဲ့ ဘယ်သူမဆို (café, ဟိုတယ်) ဝင်နိုင်တဲ့ အပေါက် ဖြစ်သွားမယ်။

3. **တခြားသူရဲ့ site ကို ဒီ tool နဲ့ မတိုက်ပါနဲ့။**
   `blackpink.bond` က တူညီတဲ့ Cloudflare account ပေါ်မှာ ရှိတယ်။
   Abuse report တစ်ခု ဝင်လာရင် **account တစ်ခုလုံး** (မင်း site အပါ) ပိတ်ခံရနိုင်တယ်။

---

## သိထားရမယ့် အချက်

- **Load test traffic က tunnel ကနေ မသွားဘူး။** flood/brute request တွေက မင်း Mac ရဲ့
  IP ကနေ target ဆီ တိုက်ရိုက် သွားတယ်။ Tunnel က dashboard UI ကို ကြည့်ဖို့ သက်သက်။
- **Cloudflare timeout ၁၀၀ စက္ကန့်။** တစ်ခုတည်းသော request က ၁၀၀s ကျော်ရင် 524 တက်မယ်။
  (`api_probe` က 12s timeout မို့ မပြဿနာဘူး)
- **Tunnel က အပြင်ကို ထွက်တယ်၊ အပြင်က မဝင်ဘူး။** ဒါကြောင့် router မှာ port ဖွင့်ဖို့
  မလိုဘူး၊ public IP လည်း မလိုဘူး။ ဒါက port forward ထက် ပိုလုံခြုံတဲ့ အကြောင်းရင်း။
