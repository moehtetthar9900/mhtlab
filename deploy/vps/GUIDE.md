# MHTLab — VPS နဲ့ Mac ကြား ပြောင်းသုံးနည်း

## မင်း VPS အခြေအနေ

| အချက် | တန်ဖိုး |
|---|---|
| IP | `139.180.146.74` |
| Plan | `vc2-1c-1gb` (1 vCPU · 1 GB · 25 GB) |
| Location | Singapore, SG |
| OS | Ubuntu 24.04 LTS x64 |
| သက်တမ်း | 9 Jan 2027 အထိ |
| ဈေး | 27,500 Ks / လ |
| Bandwidth | 1 TB / လ |

---

## အဓိကအချက် — Tunnel က နေရာမ ကပ်ဘူး

`lab.blackpink.bond` ကို ဘယ်စက်က ဖြေမလဲဆိုတာ **cloudflared ဘယ်မှာ run နေလဲ** ကပဲ ဆုံးဖြတ်တယ်။

```
Mac မှာ run   →  lab.blackpink.bond  →  Mac
VPS မှာ run   →  lab.blackpink.bond  →  VPS
```

DNS record က မ ပျက်ဘူး၊ Access policy လည်း မ ပျက်ဘူး။ **ကူးရုံပဲ။**

> ⚠️ **နှစ်ခု တစ်ချိန်တည်း မ run ပါနဲ့။** Cloudflare က အလှည့်ကျ ပို့မယ် — တစ်ခါ Mac၊ တစ်ခါ VPS။ ဒါကြောင့် တစ်ခုကို ရပ်မှ တစ်ခု ဖွင့်ပါ။

---

## ၁။ VPS မှာ ပထမ တစ်ခါ တင်နည်း

**Mac မှာ:**

```bash
cd ~/Downloads
scp MHTLab.py setup.sh tunnel.sh root@139.180.146.74:/root/
scp -r ~/.cloudflared root@139.180.146.74:/root/
```

**VPS မှာ:**

```bash
ssh root@139.180.146.74
cd /root && chmod +x setup.sh tunnel.sh
./setup.sh      # app + service + token
./tunnel.sh     # cloudflared + service
```

ပြီးရင် `https://lab.blackpink.bond` ဖွင့်ကြည့်။ Token ကို `./setup.sh` က ပြမယ် (ဒါမှမဟုတ် `cat /opt/mhtlab/.lab_token`).

---

## ၂။ Mac ကို ပြန်ပြောင်းနည်း

**VPS မှာ:**

```bash
systemctl stop cloudflared
```

**Mac မှာ:**

```bash
cd ~/Downloads
./up.sh
```

ဒါပဲ။ DNS ကို ဘာမှ မ ထိရဘူး။

---

## ၃။ VPS ကို ပြန်ပြောင်းနည်း

**Mac မှာ:**

```bash
# up.sh ကို Ctrl-C
```

**VPS မှာ:**

```bash
ssh root@139.180.146.74
systemctl start cloudflared
systemctl start mhtlab
```

---

## ၄။ ပိုက်ဆံ မ ကုန်အောင် ရပ်နည်း — ၃ မျိုး

### နည်း A — ဒီအတိုင်း ထား (အလွယ်ဆုံး)

27,500 Ks/လ ဆက်ကုန်မယ်။ ဘာမှ မ လုပ်ရဘူး။ ပြန်လာချင်တဲ့အခါ ချက်ချင်း ရ။

### နည်း B — Snapshot ယူပြီး Destroy

```
Overview → Power → Snapshot   (disk ပုံ သိမ်း)
        → Power → Destroy    (ပိုက်ဆံ ရပ်)
```

ပြန်လာချင်ရင် — အဲဒီ snapshot ကနေ server အသစ် ဆောက်။

| ကောင်း | ဆိုး |
|---|---|
| setup အားလုံး အတိုင်း ပြန်ရ | Snapshot storage ပိုက်ဆံ ကုန်နိုင် |
| | **IP ပြောင်းသွားမယ်** (139.180.146.74 မ ရတော့) |
| | Reseller panel မှာ snapshot ကျန်မကျန်မှာ မသေချာ |

### နည်း C — Destroy ပြီး နောက်မှ အသစ် ဆောက် (ငါ အကြံပြုတာ)

**ဘာလို့လဲဆို့တော့ MHTLab မှာ သိမ်းစရာ ဘာမှ မ ရှိဘူး:**

```
MHTLab.py        ← ဖိုင် ၁ ခု
flask, requests  ← pip install ၂ ခု
systemd unit     ← setup.sh က ဆောက်တယ်
tunnel config    ← ~/.cloudflared (Mac မှာ ရှိပြီးသား)
```

**ဒါကြောင့် `setup.sh` ရှိရင် ဘယ်အချိန် ပြန်လာလာ ၁၀ မိနစ်ပဲ ကြာတယ်။**

```bash
# နောက်တစ်ခါ VPS အသစ် ဝယ်ပြီးရင်
scp MHTLab.py setup.sh tunnel.sh root@<IP>:/root/
scp -r ~/.cloudflared root@<IP>:/root/
ssh root@<IP> 'cd /root && chmod +x *.sh && ./setup.sh && ./tunnel.sh'
```

ပြီးပါပြီ။

---

## ၅။ ဘယ်နည်း ရွေးမလဲ

| မင်း အခြေအနေ | ရွေး |
|---|---|
| ၁–၂ လအတွင်း ပြန်သုံးမယ် | **A** — ဒီအတိုင်း ထား |
| ၃–၆ လ ရပ်မယ် | **C** — Destroy + script |
| Data ရှိလို့ အတိအကျ ပြန်လိုချင်တယ် | **B** — Snapshot |

> **ငါ့ အကြံ:** ဒီနေ့ **C** ကို ရွေးပါ။ `setup.sh` ကို သိမ်းထား၊ VPS ကို destroy။ ပြန်လာချင်တဲ့အခါ ၁၀ မိနစ်နဲ့ ပြန်ရမယ်။ ပိုက်ဆံ မ ကုန်ဘူး။

---

## ၆။ သတိထားရမယ့် အချက်

1. **`~/.cloudflared/` ကို backup ထားပါ** — `cert.pem` နဲ့ `<ID>.json` မရှိရင် tunnel ကို ပြန် login လုပ်ရမယ်။
2. **`.lab_token` ကို မှတ်ထားပါ** — VPS destroy ရင် ပျက်မယ်။ `cat /opt/mhtlab/.lab_token`.
3. **Destroy လုပ်ရင် ချက်ချင်း ပျက်တယ်** — ပြန်လို့ မ ရဘူး။ Snapshot အရင် ယူပါ။
4. **Renew ကို မ နှိပ်ရင်** သက်တမ်းကုန်တဲ့အထိ run မယ်၊ ပြီးရင် ရပ်မယ်။ (Destroy လို ချက်ချင်း မ ဟုတ်ဘူး)
