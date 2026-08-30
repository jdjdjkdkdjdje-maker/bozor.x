"""Metodologiya bazasi — 3 ta botning 'miyasi'.

Bu yerda faqat qonuniy pentest amaliyoti: tekshiruv ro'yxatlari, read-only
yoki zararsiz buyruqlar, WSTG / MITRE ATT&CK / CIS bog'lamalari va remediation.
Zararli kod yoki evaziya (evasion) bo'yicha hech qanday ma'lumot yo'q va
qo'shilmaydi.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

T = "{target}"


def _blk(**kw: Any) -> Dict[str, Any]:
    kw.setdefault("when", [])
    kw.setdefault("commands", [])
    kw.setdefault("checks", [])
    kw.setdefault("notes", [])
    kw.setdefault("refs", [])
    kw.setdefault("evidence", [])
    kw.setdefault("risk", "")
    return kw


# ============================================================== RECON
RECON_BLOCKS: List[Dict[str, Any]] = [
    _blk(
        id="passive-osint",
        title="Passive rekonna (nishonga birorta paket ham ketmaydi)",
        when=["passiv", "osint", "subdomain", "kim egasi", "whois", "cidr", "rekon", "rekonna", "enumer"],
        refs=["PTES 2.1", "OWASP WSTG-INFO-01..04"],
        checks=[
            "Certificate Transparency loglari: crt.sh orqali barcha sertifikat "
            "egosini olish (ichki/sub-dev nomlar ko'pincha shu yerda chiqadi).",
            "DNS: A/AAAA, MX, TXT (SPF/DMARC), NS, SOA; wildcard borligi.",
            "WHOIS/RIPE/ARIN: IP egaligi, abuse-contact, ASN xaritasi.",
            "Shu domen uchun ochiq indekslar, GitHub (secret scanner), "
            "S3/Azure blob nomzodlari, pastebinit kabi leak manbalari.",
            "Passive DNS va tarixi A yozuvlari (SecurityTrails/RapidDNS mantig'i).",
            "MX orqali pohta infrastructurasi; SPF'dagi 'all' qoidalari.",
        ],
        commands=[
            "curl -s 'https://crt.sh/?q=%25.{T}&output=json' | jq -r '.[].name_value' | sort -u",
            "for t in A AAAA MX TXT NS SOA; do dig +short {T} $t; done",
            "whois {T} | sed -n '1,40p'",
            "amass enum -passive -d {T} -o evidence/amass-{T}.txt",
            "subfinder -d {T} -silent -o evidence/subfinder-{T}.txt",
        ],
        notes=[
            "Passive bosqich hech qanday ruxsatni talab qilmaydi — chunki "
            "nishonga tegizilmaydi. Lekin natijalarni faqat shu engajment "
            "uchun ishlating.",
            "Topilgan nomlarni Scope Record'ga qo'shish kerak bo'lsa — mijozdan "
            "yozma 'scope amendment' oling, o'zingiz qo'shib qo'ymang.",
        ],
        evidence=["Har bir manba uchun xom output + sana/vaqt + kim ishlagan.",
                  "Asset jadvali: host, IP, servis, versiya, manba, ishonchlilik."],
    ),
    _blk(
        id="active-scan",
        title="Active skanlash (faqat scope'dagi IP/domain, sekin + o'lchangan)",
        when=["port", "nmap", "skan", "scan", "servis", "versiya", "udp", "masscan", "naabu", "httpx"],
        refs=["PTES 2.2", "OWASP WSTG-CFG-01"],
        checks=[
            "Scope'da qaysi CIDR/host bor — ro'yxatdan tashqariga chiqmaslik.",
            "Tarmoq apparatlari (share, router, printer) va WAF/CDN ortidagi "
            "haqiqiy IP aniqlanganmi.",
            "Skanlash oynasi (mijoz bilan kelishilgan vaqt) va NOC aloqa telefonini "
            "oldindan ogohlantirish.",
            "Rate limit tanlash: oddiy hosting uchun -T2 va --min-rate, "
            "shared environment'da -n --open.",
        ],
        commands=[
            "sudo nmap -sC -sV -Pn -n -oA evidence/nmap-{T}-svc -p- --min-rate 300 {T}",
            "sudo nmap --script=vuln -p80,443,8080 -oA evidence/nmap-{T}-vuln {T}",
            "naabu -l evidence/subfinder-{T}.txt -o evidence/live-{T}.txt",
            "httpx -l evidence/live-{T}.txt -status-code -title -tech-detect -o evidence/http-{T}.jsonl",
        ],
        risk="Versiya skriptlari ba'zan xizmatni qotirishi mumkin: prod'da "
        "ayrim servislar uchun oldindan kelishing, staging'da ishlating.",
        notes=[
            "UDP skanini alohida kelishuvsiz ishlatmang (shovqin + firewall "
            "blokirovka riski).",
            "DoS/flood usullari bu dasturda umuman yo'q va qo'shilmaydi.",
        ],
        evidence=["nmap .gnmap/.xml fayllari (o'zgarishlar uchun asos).",
                  "Har skan oldidan 'scope snapshot' olish."],
    ),
    _blk(
        id="fingerprint",
        title="Texnologik iz va xato sahifalar",
        when=["texnolog", "fingerprint", "cms", "versiya", "server", "banner", "framework"],
        refs=["WSTG-CFG-04", "WSTG-ERRH-01"],
        checks=[
            "HTTP banner, X-Powered-By, Set-Cookie atributlari, HTML generator meta.",
            "404/500 sahifalari versiya ochib bermasligi kerak.",
            "Admin yo'llari: /manager, /phpmyadmin, /wp-login.php, /actuator, /dashboard.",
            " robots.txt / sitemap.xml — scope ichidagi manbalar uchun.",
            "WAF/CDN aniqlash (wafw00f) — keyinchalik natijani to'g'ri o'qish uchun.",
        ],
        commands=[
            "curl -sSk -D- -o /dev/null https://{T}/ ; echo",
            "whatweb https://{T}",
            "wafw00f -v https://{T}",
            "nuclei -u https://{T} -s technical,exposure -o evidence/nuclei-{T}.jsonl",
        ],
        notes=[
            "Nuclei/technolojya skaneri faqat 'exposure/tech' toifasida; "
            "exploit toifasini faqat yozma ruxsat + staging'da yoqing.",
        ],
    ),
    _blk(
        id="asset-mgmt",
        title="Asset jadvali va scope nazorati",
        when=["jadval", "asset", "inventar", "inventory", "xlsx", "ro'yxat", "list"],
        refs=["PTES 2.0"],
        checks=[
            "Har bir asset uchun: status (in-scope / out-of-scope / unknown), egasi, muhit (prod/stage).",
            "'unknown' assetlar — skanlashdan oldin mijozga savol sifatida yuboriladi.",
            "Engajment oxirida jadvalni hisobot ilovasi sifatida biriktiring.",
        ],
        commands=[
            "python3 - <<'PY'\n# evidence/nmap.gnmap -> assets.csv\nimport csv, re, sys\nrows=[]\nfor line in open('evidence/nmap.gnmap'):\n    m=re.match(r'Status: Up\\.\\tHost:\\s(\\S+)\\s\\((\\S+)\\)', line)\n    if m: rows.append([m.group(1), m.group(2)])\nfor host,ip in sorted(set(map(tuple,rows))):\n    print(host,ip)\nPY",
        ],
    ),
]


# ============================================================== WEB / API
WEB_BLOCKS: List[Dict[str, Any]] = [
    _blk(
        id="config-deploy",
        title="Konfiguratsiya va deploy tekshiruvi",
        when=["config", "konfigur", "headers", "header", "banner", "directory", "fil", "backup", ".git", "env"],
        refs=["WSTG-CFG-01..10"],
        checks=[
            "HTTP security headers: CSP, HSTS, X-Content-Type-Options, frame-ancestors, Referrer-Policy.",
            "Ochiq qolgan fayllar: /.git/HEAD, /.env, /web.config, /backup.zip, /server-status.",
            "Directory listing, HTTP metodlari (OPTIONS/TRACE/PUT) — faqat o'qish.",
            "Cookie atributlari: Secure/HttpOnly/SameSite.",
            "Versiya ochib beruvchi server bannerlari.",
        ],
        commands=[
            "curl -sSk -D- -o /dev/null https://{T}/ | egrep -i 'strict-transport|content-security|x-frame|set-cookie|server:'",
            "for p in .git/HEAD .env web.config backup.zip server-status .aws/credentials; do printf '%s -> ' $p; curl -sSk -o /dev/null -w '%{http_code}\\n' https://{T}/$p; done",
            "curl -sSk -X OPTIONS -i https://{T}/api/ | head -20",
        ],
        remediation="Header'larni nginx/app darajasida qo'yish; repo/backup "
        "fayllarini web root'dan olib tashlash va rotatsiya qilish; ayniqsa "
        ".env ochiq bo'lsa — barcha sirlarni darhol almashtirish (bu Critical).",
        severity_hint={"open-git-or-env": "critical"},
    ),
    _blk(
        id="auth-session",
        title="Autentifikatsiya va sessiya",
        when=["login", "auth", "parol", "password", "sessiya", "session", "token", "jwt", "2fa", "cookies", "qayta tikla", "reset"],
        refs=["WSTG-ATHN-01..09", "WSTG-ATHZ-01"],
        checks=[
            "Parol siyosati va lockout: juda qattiq limit = hisob blokirovkasi (DoS), juda bo'sh = tanish usul.",
            "Parolni tiklash tokeni: entropy, muddati, bir marta ishlatish, token user'ga bog'langanmi.",
            "JWT: alg=none, o'g'irlangan kalit, kid injection, expiry tekshiruvi (faqat o'zingizning token'ingiz bilan).",
            "Ochiq redirect / open redirect login?qaytish manzili.",
            "User enumeration: 'bunday email yo'q' vs 'parol xato' javoblari.",
            "Session: logout'dan keyin token yaroqlimi, parallel sessiyalar, IP/UA band.",
        ],
        commands=[
            "curl -sSk -i https://{T}/login | sed -n '1,80p'",
            "# JWT uchun: faqat o'zingiz olgan token'ni tekshiring (jwt.io lokal / jq bilan decode)",
            "echo \"$MY_TOKEN\" | cut -d. -f2 | base64 -d 2>/dev/null | jq .",
        ],
        remediation="Token entropy >=128 bit, bir marta ishlatish + muddat, "
        "xatolik javoblarini bir xillash, alg oqimini serverda qotirish (HS256+kalit "
        "yoki RS256 joriy kalit bilan).",
        risk="Autentifikatsiya testlarida hisobni bloklamang — test hisobini "
        "oldingan ro'yxatdan o'tkazing va mijozga xabar qiling.",
    ),
    _blk(
        id="access-control",
        title="IDOR / funcational level access control",
        when=["idor", "access", "ruxsat", "rol", "role", "admin", "horizontal", "vertical", "privileg", "huquq"],
        refs=["WSTG-ATHZ-01..04", "OWASP Top10 A01"],
        checks=[
            "Ikki test hisobi (userA, userB) va bitta admin hisob bilan parallel sessiya (Burp 'Authorize' mantig'i).",
            "Har bir endpoint uchun 4 holat: anonymous, userA o'z resursi, userA -> userB resursi, admin.",
            "HTTP metod almashtirish (GET o'qish OK, PUT/PATCH/DELETE bir xil ID bilan).",
            "Nested resource: /users/1/orders/55 — IDOR ota-ona tekshirilganmi.",
            "Mass assignment: 'role':'admin' maydonini qo'shib yuborish.",
        ],
        commands=[
            "curl -sSk -H \"Authorization: Bearer $TOKEN_USER_A\" https://{T}/api/orders/1001 -o A.json -w 'A:%{http_code} '",
            "curl -sSk -H \"Authorization: Bearer $TOKEN_USER_B\" https://{T}/api/orders/1001 -o B.json -w 'B:%{http_code}\\n'",
            "diff <(jq -S . A.json) <(jq -S . B.json) && echo 'BOSHQA EMAS: ehtimoliy IDOR'",
        ],
        remediation="Obyekt darajasida tekshiruv (deny-by-default), ID'larni "
        "taxmin qilib bo'lmaydigan qilish, o'zgarishlarni audit log'ga yozish.",
        evidence="Har endpoint uchun to'rt tomonlama matritsa (HTTP kodi + "
        "body uzunligi) — hisobotga aynan shu jadval kiradi.",
    ),
    _blk(
        id="injection",
        title="Injection (SQLi / NoSQL / cmd / SSTI / LDAP)",
        when=["sqli", "sql", "injection", "injectsiya", "xss", "ssti", "ldap", "command inj", "burp", "sqlmap"],
        refs=["WSTG-INPV-01..12", "OWASP Top10 A03"],
        checks=[
            "Kiritish nuqtalari ro'yxati: query params, body, header'lar, filename, ID lar.",
            "XSS: refleks/DOM/stored — avval kontekst (HTML, attr, JS, URL) aniqlash.",
            "SQLi: xato xabari, vaqt/boolean differentsiali — faqat read-only, "
            "bir nechta so'rov bilan (o'nlab emas).",
            "SSTI: {{7*7}}, ${7*7} kabi zararsiz ifodalar.",
            "Komanda injeksiyasi: faqat 'echo' darajasida, fayl tizimiga yozishsiz.",
        ],
        commands=[
            "ffuf -u 'https://{T}/search?q=FUZZ' -w /usr/share/seclists/Fuzzing/xss-small.txt -mc all -fs 0 -o evidence/ffuf-{T}.json",
            "# O'qish uchun: parametrga zararsiz ifoda qo'yib, javob farqini solishtirish",
            "curl -sSk 'https://{T}/p?id=1%27' -o s1.html -w '%{http_code}\\n'; diff -u <(curl -sSk 'https://{T}/p?id=1') s1.html | head",
        ],
        risk="Destructive so'rovlarni (DROP/UPDATE/DELETE, sleep(30) bilan "
        "massiv fuzz) bajarmang. SQLmap'ni prod'da ishlatish ko'pincha shartnomada "
        "taqiqlangan va DB loglarida qoladi.",
        remediation="Parametrli so'rovlar/ORM, output encoding, CSP (XSS uchun), "
        "sanitizer kutubxonasi, template muhitida autoescape.",
        notes=["Topilgan holat uchun darhol PoC HAR faylini saqlang (replay "
               "imkoniyati bilan) — hisobotda aynan shu asos bo'ladi."],
    ),
    _blk(
        id="upload-files",
        title="Fayl yuklash va SSRF",
        when=["upload", "yukla", "file", "ssrf", "webhook", "preview", "pdf", "image", "excel"],
        refs=["WSTG-CLNT-09? — to'g'risi WSTG-BUSL-03", "WSTG-INPV-19"],
        checks=[
            "Kengaytirish/turi tekshiruvi: Content-Type, magic bytes, ikki kengaytma, null byte.",
            "Yuklangan fayl qayerda ochiladi (WebDAV/preview/render) — SSRF/zanjir.",
            "Preview/render servislar tashqi manzilni so'raydimi (SSRF) — "
            "meta-robots/localhost farqiga qarab.",
            "Fayl hajmi limiti, virush scan'ning fail-open holati.",
        ],
        commands=[
            "curl -sSk -F file=@/tmp/probe.png https://{T}/api/upload -D evidence/upload-{T}.hdr",
            "curl -sSk -X POST https://{T}/api/fetch -H 'Content-Type: application/json' -d '{\"url\":\"http://127.0.0.1/\"}' -w '\\n%{http_code}\\n'",
        ],
        remediation="Oqim ro'yxati (allowlist) asosida tur tekshiruvi, "
        "fayllarni alohida domén/S3'da saqlash, SSRF uchun chiqish proksi "
        "siyosati va IMDS bloklovchi.",
        risk="SSRF tekshiruvida tashqi xizmatlarni (webhook'lar, boshqa tenant "
        "URL'lari) urib ko'rmang — faqat scope'dagi manzil.",
    ),
    _blk(
        id="api-misc",
        title="REST/GraphQL, CORS, rate limit, BOLA",
        when=["api", "graphql", "cors", "swagger", "openapi", "rate", "rest", "grpc", "websocket"],
        refs=["OWASP API Top10 (API1..API10)", "WSTG-CLNT-03", "WSTG-INPV-18"],
        checks=[
            "Ochiq OpenAPI/Swagger: /v2/api-docs, /openapi.json, /graphql (introspection).",
            "CORS: Origin'ni aks ettirish + credentials (eng ko'p uchraydigan kritik xato).",
            "GraphQL: introspection yoqilganmi, chuqur/recursive so'rov limitlari, batch limit.",
            "Rate limit: faqat hisobingizga tegishli endpoint'da, minimal so'rov bilan.",
            "Mass assignment va over-fetching (ko'p maydon qaytishi).",
        ],
        commands=[
            "curl -sSk https://{T}/openapi.json | head -c 600; echo",
            "curl -sSk -H \"Origin: https://evil.example\" -i https://{T}/api/me | grep -i 'access-control'",
            "curl -sSk -X POST https://{T}/graphql -H 'Content-Type: application/json' -d '{\"query\":\"{__schema{queryType{name}}}\"}'",
        ],
        remediation="CORS'da aniq origin ro'yxati, introspection'ni prod'da "
        "o'chirish, query depth/complexity limit, API gateway'da throttle.",
    ),
]


# ============================================================== WINDOWS / AD / REPORT
WIN_BLOCKS: List[Dict[str, Any]] = [
    _blk(
        id="ad-posture",
        title="Aktiv katalog konfiguratsiya auditi (read-only)",
        when=["ad", "domain", "aktiv katalog", "kerbero", "delegatsiya", "gpo", "domain controller", "dc", "kri", "ldap", "smb", "ntlm", "laps"],
        refs=["MITRE ATT&CK T1558 (Steal/Forge Kerberos)", "CIS Microsoft Active Directory", "Microsoft Secured-core DC"],
        checks=[
            "Kerberos pre-authentication o'chirilgan hisoblar (AS-REP roasting imkoniyati — konfiguratsiya xatosi sifatida).",
            "Unconstrained / constrained delegatsiya ro'yxati va ular kimda.",
            "SPN bilan qullar (Kerberoasting uchun zaif parol ehtimoli) — hisob siyosati nuqtai nazaridan.",
            "LAPS (yoki Windows LAPS) yoqilganmi, admin parotlari rotatsiyasi.",
            "SMB/LDAP sign va channel binding majburiymi (MITM imkoniyatini yopadi).",
            "AdminSDHolder / protected groups a'zolari; 'Admin Count' tuzatishidan keyin delegirlangan huquqlar.",
            "Dormant hisoblar, qayta ishlatiladigan parollar, 'Password never expires' ulangan privilege hisoblar.",
            "GPO ichida tarqatilgan local admin parollari (legacy GPP shifrlangan parollar — fix qilinganini tasdiqlang).",
            "Domain funksiya darajasi, DC'larda ma'muriy ish stoli uchun kirish (tiering buzilishi).",
            "Print spooler, WebClient, NTLM relayga moyil servislar; SMB v1 o'chirilganmi.",
        ],
        commands=[
            "# PowerShell (read-only, o'z ruxsatingiz bilan):",
            "Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth | Select Name,DistinguishedName",
            "Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556:1.2.840.113556:4194304)' -Properties UserAccountControl | Select Name",
            "Get-ADGroupMember 'Domain Admins' | Select Name",
            "Get-ADObject -SearchBase (Get-ADDomain).SystemsContainer -Filter * -Properties 'ms-Mcs-AdmPwd' | Measure-Object",
            "nltest /dclist:%USERDOMAIN%",
        ],
        notes=[
            "Maqsad — konfiguratsiyani aniqlash va tuzatish, emasmi? Ha. Parol "
            "tanlash/hisobdan foydalanish amaliyoti bu dasturda yo'q.",
            "BloodHound uchun faqat rasmiy 'SharpHound' collection (ingestor) "
            "emaski, ACL/edge olish bo'yicha hujjatlashtirilgan minimal opsiya; "
            "mijozga oldindan xabar qilinadi va loglar ochiq qoldiriladi.",
        ],
        risk="DC'larda hech qanday yozuv (set/add/remove) amalga oshirilmaydi.",
        remediation="Pre-auth'ni tiklash, delegatsiyalarni qisqartirish, LAPS "
        "yoqish, SMB/LDAP sign majburiy qilish, tiering modeli va admin VAU.",
    ),
    _blk(
        id="win-hardening",
        title="Windows host qotish (CIS / Microsoft best practice)",
        when=["windows", "host", "qotish", "hardening", "cis", "defender", "gpo local", "rdp", "local admin", "bitlocker", "edr"],
        refs=["CIS Microsoft Windows 10/11 & Server", "MS Security Baseline", "MITRE ATT&CK D3FEND"],
        checks=[
            "RDP: NLA, yopik porti tashqariga, admin uchun VPN/orali host majburiy.",
            "Local admin hisobi qayta nomlangan, a'zolari cheklangan, LAPS orqali boshqariladi.",
            "Windows Defender/EDR: tamper protection, network protection, cloud-delivered protection, log yig'ish.",
            "BitLocker (removable drivelar bilan siyosati), Secure Boot, VBS/HVCI.",
            "Audit policy: 4688 (process creation + cmdline), 4624/4625, 4720/4728, Sysmon/AMA.",
            "SMB v1, LLNMT/NetBIOS, WebClient, WinRM — keraksizi o'chirilgan.",
            "Auto-Play, PowerShell 2.0 o'chirilgan, PS logging (Module/ScriptBlock) yoqilgan.",
            "Patch darajasi va EOL OS/soft (masalan 2008/2012, eski Java/Office).",
        ],
        commands=[
            "Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Lsa' | Select LmCompatibilityLevel,RestrictSendCreds",
            "Get-SmbClientConfiguration | Select RequireSecuritySignature",
            "Get-MpComputerStatus | Select AMServiceEnabled,AntispywareEnabledRealTimeProtectionEnabled,RtpEnabled",
            "Get-WinEvent -ListProvider 'Microsoft-Windows-PowerShell*' | Select Provider",
            "systeminfo | egrep -i 'os name|version|hotfix|domain'",
        ],
        remediation="Security Baseline + GPO orqali massoviy qo'llash; har "
        "o'zgarish uchun test guruhi va rollback rejasi.",
    ),
    _blk(
        id="phishing-report",
        title="Xodimlar bilan ishlash va unutish (faqat jarayon tomoni)",
        when=["o'qit", "training", "xabarnoma", "awareness", "hisobot", "report", "presentation"],
        refs=["NIST 800-63b", "CIS Control 14"],
        checks=[
            "Faqat simulyatsiya va natija statistikaga oid maslahat — hech qanday "
            "aldovchi sahifa/ma'lumot yig'ish vositasi berilmaydi.",
            "Xodim xavfsizligi: shaxsni ifsholamaydigan agregat ko'rsatkichlar.",
            "Natijani qayta ishlash: 30/60/90 kun rejasi, rol bo'yicha materillar.",
        ],
    ),
    _blk(
        id="report",
        title="Hisobot: topilma formulasi va baholash",
        when=["hisobot", "report", "cvss", "yozib ber", "summary", "executive", "xulosa", "haf", "topilma", "finding"],
        refs=["CVSS v3.1", "OWASP WSTG 5.x", "PTES Report Guidelines", "ISO 27001 A.12.6"],
        checks=[
            "Har topilma: Sarlavha (hujjatli, qisqa) + muhit + ID + CVSS vector + ta'sir + qayta ishlab bo'ladigan qadamlar + dalil + tavsiya + qayta tekshiruv sanasi.",
            "Executive summary: biznes tili, raqam va muddat (texnika yo'q).",
            "Tartiblash: Critical/High birinchi, keyin Medium/Low/Info; bir xil sababli topilmalarni birlashtirish.",
            "Kiritishlar: scope ro'yxati (hisoblash uchun), metodologiya, vositalar, sana oynasi, cheklovlar (nima qilinmadi va nega).",
            "Ilovalar: asset jadvali, tool outputlari, risk matritsasi.",
        ],
        commands=[
            "python3 server.py --report --out report/report.md   # findings.json'dan hisobot",
        ],
        notes=[
            "CVSS misoli (IDOR/API authz):  AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N -> 8.1 High",
            "Yozuv uslubi: aybdor izhor emas, fakt + ta'sir + amaliy qadam.",
        ],
    ),
]


def match(blocks: List[Dict[str, Any]], text: str) -> List[Dict[str, Any]]:
    """Matndagi kalit so'zlar asosida tegishli metodologiya bloklarini tanlash."""
    norm = re.sub(r"\s+", " ", (text or "").lower())
    scored: List[tuple] = []
    for b in blocks:
        score = 0
        for kw in b["when"]:
            if kw and kw.strip() and kw.strip() in norm:
                score += 1
        scored.append((score, b))
    hits = [b for s, b in scored if s > 0]
    if not hits:
        hits = blocks[: min(2, len(blocks))]
    return hits[:3]


def render(blocks: List[Dict[str, Any]], targets: List[str], header: str) -> List[str]:
    t = targets[0] if targets else None
    out: List[str] = [f"### {header}", ""]
    for b in blocks:
        out.append(f"#### {b['title']}")
        if b.get("refs"):
            out.append("_Referens:_ " + ", ".join(b["refs"]))
        if b.get("checks"):
            out.append("")
            out.append("**Tekshiriladiganlar**")
            for c in b["checks"]:
                out.append(f"- {c}")
        if b.get("commands"):
            out.append("")
            out.append("**Buyruqlar (scope ichida, qayd bilan ishlatiladi)**")
            out.append("```bash")
            for c in b["commands"]:
                if t:
                    out.append(c.replace(T, t))
                elif "{" in c and "}" in c:
                    out.append(c.replace(T, "<SCOPE-DAQI-NISHON>"))
                else:
                    out.append(c)
            out.append("```")
        if b.get("remediation"):
            out.append("")
            out.append(f"**Tuzatish:** {b['remediation']}")
        if b.get("risk"):
            out.append("")
            out.append(f"⚠️ **Risk / stop-shart:** {b['risk']}")
        if b.get("evidence"):
            out.append("")
            out.append("**Dalil (hisobotga kiradi)**")
            for e in b["evidence"]:
                out.append(f"- {e}")
        if b.get("notes"):
            out.append("")
            for n in b["notes"]:
                out.append(f"> {n}")
        out.append("")
    out.append(
        "_Har bir qadam oldidan: scope'da ekanini tasdiqlang → mijozga ogohlantirish → "
        "dalil oling → natijani findings'ga yozing._"
    )
    return out
