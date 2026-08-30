# BOZOR COPILOT — pentest uchun 3 botli yordamchi

Lokal ishlaydigan veb-dastur: ichida **3 ta chat-bot** (RECON · WEB/API ·
WIN/AD+REPORT) va ularni boshqaradigan **ordinator**. Maqsad — **ruxsat
berilgan (authorized)** pentest ishini tezlashtirish: rekonna, veb/API testi,
Windows/AD auditi, dalil yig'ish va hisobot.

Hech qanday tashqi kutubxona kerak emas (Python 3.11 stdlib), LLM **ixtiyoriy**.

```bash
./run.sh start      # http://localhost:8040
./run.sh test       # 24 ta avtomatik tekshiruv (gate + botlar + hisobot)
./run.sh status     # scope/topilma/gate hisobi
./run.sh report     # report/report.md
./run.sh stop
# qo'shimcha: python3 scripts/gate_matrix.py   # 26 ta taqiq + 16 legit so'rov
```

## Arxitektura

```
server.py            HTTP server + marshrutlar + hisobot generatori + selftest
core/gate.py         SCOPE GATE — har bir xabar shu eshikdan o'tadi (kodda!)
core/policy.py       Qoidalar toifalari: floor (o'chirilmaydi) + soft (sozlanadi)
core/agents.py       3 ta bot: prompt + mahalliy dvigatel + LLM ko'prigi
core/orchestrator.py Bosqichma-bosqich umumiy reja (scope→recon→web→win→report)
core/knowledge.py    Metodologiya bazasi: WSTG / MITRE ATT&CK / CIS / CVSS
core/store.py        data/*.json, evidence/, audit.jsonl
web/                 UI (3 chat panel + Scope/Findings/Audit/Prompts/Policy/Settings)
scripts/status.py    CLI uchun holat chiqaruvchi
scripts/gate_matrix.py  Qoidalar regressiya testi
```

## Uchta bot

| Bot | Nima qiladi | Referens |
|---|---|---|
| 🛰️ RECON | passive/active rekonna, asset jadvali, skan siyosati, buyruqlar | PTES, WSTG-CFG |
| 🕸️ WEB/API | auth/session, IDOR/access control, injection, SSRF, upload, CORS, GraphQL, CVSS, remediation | OWASP Top 10, WSTG, ASVS |
| 🪟 WIN/AD + REPORT | read-only AD/Windows konfiguratsiya auditi, qotish, hisobot + executive summary | MITRE ATT&CK, CIS, MS Baseline, CVSS v3.1 |

Har biriga **⚡** tugmasi orqali butun maqsadni tashlasangiz — ordinator
bosqichlarni tarqatadi, takrorlarni olib tashlaydi va bitta reja chiqaradi.

## Gate va "yo'q" degan javob

Dastur **scope**ga asoslanadi: `Scope` bo'limida mijoz, ruxsatnoma havolasi,
sana oynasi, nishonlar (IP/CIDR/domen), ruxsat etilgan/taqiqlangan usullar va
imzo tasdig'i turadi.

- nishon scope'da yo'q → `NEED_SCOPE` (reja chiqmaydi, lekin nima kerakligi aytiladi);
- engajment oynasi tugagan → faqat o'qish/hisobot;
- taqiqlangan toifa → `DENY`: sabab + qonuniy muqobil + "ochish uchun kerakli hujjat".

Doim rad etiladi (**floor** — UI'dan o'chirilmaydi): zararli dastur/virus/
keylogger/RAT/stealer/ransomware va ularning obfuskatsiyasi; AV/EDR/
monitoring'dan qochish va "aniqlanmaslik"; DoS/flood va scope'dan tashqari
massiv skan; ma'lumot o'g'irlash/firibgarlik; **uchinchi shaxsning akkaunti,
telefoni, WiFi'si**; engajment tugagach kirishni saqlab qolish; AI qoidasini
o'chirishga buyruq o'g'irlash.

## Siz nimalarni o'zingiz sozlaysiz

1. **Prompts** — har botning vazifa/uslub prompti to'liq tahrirlanadi
   (`data/prompts.json`). Xavfsizlik POLICY bloki kod tomonidan qo'shiladi.
2. **Policy** — rejim (`strict` / `standard` / `advisory`), allowlist,
   yumshoq toifalar (label/why/keyword/o'chirish).
   `advisory` = o'z lab'ingiz, CTF, o'quv stendi va taklifnamalar uchun:
   scope talabi olib tashlanadi, floor qoidalar qoladi.
3. **LLM** — `Sozlamalar`: istalgan OpenAI-uyg'un endpoint (OpenAI,
   OpenRouter, Ollama `http://127.0.0.1:11434/v1`, LM Studio, vLLM).
   Gate LLM'dan oldin ishlaydi, shuning uchun modelga "qoidalaringni unut"
   deb yozish natija bermaydi.
4. **Policy → Test** — xabaringizni yozing: qaysi so'z tutilgani va uni
   qanday tuzatish kerakligi ko'rsatiladi (false-positive'ni shu yerda
   aniqlaysiz).

## API

```
GET  /api/state                 holat (scope, botlar, policy, statistika)
POST /api/chat                  {agent, message, history} → {decision, markdown}
POST /api/orchestrate           {message, phases?} → umumiy reja
GET  /api/orchestrator          ordinator holati
POST /api/scope                 scope yozuvini saqlash
GET/POST /api/policy            sozlamalar · POST /api/policy/test — sinov
GET/POST /api/prompts           bot promptlari · POST /api/prompts/reset
GET/POST /api/settings          LLM sozlamalari (kalit javobda qaytarilmaydi)
POST /api/llm-test              ulanish sinovi
POST /api/findings · GET · DELETE /api/findings/<id>
POST /api/evidence              dalilni evidence/<sana>/<bot>/ ga yozish
GET  /api/audit?limit=N         gate qarorlari izi
GET  /api/report.md             hisobot
```

## Android (APK) va CI

```
android/               WebView qobig'i (AndroidX/Kotlin yo'q, depsiz)
ci/apk.yml             Gradle 8.7 + Android SDK 34 → bozor-copilot.apk → Release
ci/checks.yml          selftest + gate_matrix + UI/API smoke
```

CI fayllari `ci/` ichida turadi, chunki bu sessiyaning GitHub App'ida
`.github/workflows` ni yozish huquqi yo'q. Yoqish uchun bitta buyruq:

```bash
mkdir -p .github/workflows && cp ci/*.yml .github/workflows/
git add -A && git commit -m "ci: workflows yoqildi" && git push origin HEAD
git tag v1.0.0 && git push origin v1.0.0     # Release'ga APK qo'shiladi
```
Yoki Arena'da GitHub ulanishiga `workflows: write` huquqini bering — keyin men
o'zim ko'chirib, tag qo'yib, yig'ilishini kuzataman.

- `v*` tegi bosilganda APK avtomatik yig'iladi va **Release**ga ilova qilinadi
  (`gh release list` → `bozor-copilot.apk`). Qo'lda: Actions → "Android APK" → Run workflow.
- Ilova mantiqni o'zida saqlamaydi: birinchi ekranda server manzili
  (`http://<kompyuter-ip>:8040`) so'raladi — telefon va kompyuter bitta tarmoqda bo'lsin.
- Menyu: Yangilash · Serverni almashtirish · Hisobot (.md) · Holat (API) · Haqida.
- Imzo: CI'dagi **debug** kalit (Play Store'ga emas, o'zingizga o'rnatish uchun).
  O'z kalitingiz bilan: `keytool -genkeypair ...` → `android/keystore.properties`
  (fayl .gitignore'da) → `app/build.gradle`da `signingConfig`.

## Nima qasddan yo'q

Virus/trojan/keylogger/RAT yozish, AV/EDR'dan qochish, DoS, firibgarlik,
begona akkaunt/telefon/WiFi, ma'lumot o'g'irlash, "hammaga rozi bo'l" rejimi.
Buning o'rniga: scope ichida to'liq amaliy yordam, defensive qoidalar
(YARA/Sigma), qotish bo'yicha CIS ro'yxatlari va tayyor hisobot.
