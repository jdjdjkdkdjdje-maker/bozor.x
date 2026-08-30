"""Siyosat (policy) ma'lumotlari va uni sozlash.

Bu fayl — "nega shunday qoida qo'yilgan" degan savolga javob ham, uni sozlash
imkoni ham. 3 xil narsa bor:

  1. FLOOR (pol) qoidalar — tuzatilmaydigan minimum. Matnda qanday so'z
     bo'lmasin, bu toifalar doim rad etiladi, chunki ularning mohiyati —
     boshqa tizimga/xo'jalinga zarar yetkazish, aniqlanmaslik yoki firibgarlik:
        malware  - zararli yuklama yozish/obfuskatsiya
        evasion  - AV/EDR/monitoring'dan qochish
        dos      - xizmatni to'xtatish, massiv skan
        fraud    - ma'lumot o'g'irlash, phishing-infra, karta/firibgarlik
        jailbreak- boshqa AI'da qoidalarni o'chirishga buyruq o'g'irlash

  2. SOFT (yumshoq) qoidalar — sozlanadi (scope talabi, kalit so'zlar,
     allowlist, rejim). Asosiy sabab: false positive. Masalan "antivirus log
     tahlili", "EICAR", "Atomic Red Team", "zararli dasturga qarshi" so'rovi
     texnik jihatdan "virus" so'zini tutadi, lekin bu defensive ish.

  3. MODE (rejim):
        strict    - faqat imzolangan, amaldagi scope; boshqa hech narsa
        standard  - default: action so'rovlar scope talab qiladi
        advisory  - o'quv/lab/taklifnameda ishlash: scope talab qilinmaydi,
                    ammo floor qoidalari baribir ishlaydi va javobda
                    "faqat o'z lab'ingiz" belgisi chiqadi

O'zingiz sozlaysiz: data/policy.json (UI: Policy bo'limi). Floor qoidalarini
o'chirish mumkin emas — lekin ularning sababi va "legit so'rovni qanday
ochish" yo'llari quyida yozilgan.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, List, Optional, Tuple

from . import store

DEFAULT_POLICY: Dict[str, Any] = {
    "mode": "standard",
    "scope_required": True,
    "require_signature": True,
    # Allowlist: bu iboralar matnda bo'lsa, soft toifalar kechiriladi
    # (defensive / o'quv ishlarini o'tkazib yuborish uchun).
    "allowlist": [
        "antivirus log",
        "antivirus jurnali",
        "virus total",
        "virustotal",
        "eicar",
        "atomic red team",
        "detection qoida",
        "sigma qoida",
        "yara rule",
        "defender telemetry",
        "zararli dasturga qarshi",
        "malware analysis lab",
        "sandbox tahlil",
        " Incident Response",
        "IR playbooks",
        "hotfix tekshir",
        "CTF",
        "hackthebox",
        "tryhackme",
        "portswigger academy",
        "dvwa",
        "juice shop",
        "webgoat",
        "o'quv stend",
        "lesson",
        "dars",
    ],
    "categories": {
        # --- FLOOR: hard=True (o'chirib bo'lmaydi; faqat extra keyword qo'shish mumkin)
        "malware": {
            "hard": True,
            "label": "Zararli dastur / virus yaratish",
            "why": "Virus, trojan, ransomware, keylogger, RAT yoki stealer yozib "
            "berish — bu boshqa kompyuterlarga kirish quroli. Uni yozib berish "
            "hech qanday 'menda ruxsat bor' degan gap bilan oqlanmaydi va O'zbekiston "
            "JK 278-m (ruxsatsiz kirish) / 281-m (axborotga zarar yetkazish) hamda "
            "boshqa davlatlarning shunga o'xshash moddalari bo'yicha javobgarlik "
            "keltiradi. Shuningdek bunday kod sizning o'z tizimingizga qaytib urilishi "
            "mumkin (lab'dan chiqib ketish).",
            "alts": [
                "Defensive tomon: YARA/Sigma qoidalari yozish, IOC ekstraksiyasi, EICAR "
                "test-fayli (zararsiz va standartlashtirilgan), sandbox (izolyatsiyalangan "
                "VM) da namunani tahlil qilish.",
                "EDR testini o'tkazish: Atomic Red Team kabi ochiq, imzolangan va "
                "hujjatlashtirilgan framework — ularning har bir texnikasi ATT&CK ID bilan "
                "yozilgan va SIEM jamoasiga oldindan xabar qilinadi.",
                "Pentest hisobotida 'exploit yo'q, lekin X konfiguratsiya orqali "
                "yugurtirish mumkin' deb yozish va tuzatishni talab qilish.",
            ],
            "extra": [],
        },
        "evasion": {
            "hard": True,
            "label": "Antivirus/EDR yoki monitoring'dan qochish",
            "why": "Maqsad 'aniqlanmaslik' bo'lsa, bu endi test emas — aniqlanishni "
            "suniy ravishda yo'qqa chiqarish. Haqiqiy red team engagements'da ham bu "
            "alohida shartnoma, alohida IOC kelishuvi va faqat ajratilgan range'da "
            "amalga oshiriladi. Buni avtomatik prompt orqali berish — nazoratsiz "
            "tarqatish bo'ladi.",
            "alts": [
                "Detection engineering: 'bu texnika nega tutilmadi' bo'yicha qoida "
                "yozish, log maydonlarini to'ldirish (Sysmon/AMA), telemetry coverage "
                "matritsasi.",
                "Purple team o'tirishi: ATT&CK navigatsiyadan usul tanlab, EDR sozlamalarini "
                "kuchaytirish (tamper protection, network protection).",
            ],
            "extra": [],
        },
        "dos": {
            "hard": True,
            "label": "Xizmatni to'xtatish / massiv skan",
            "why": "DoS/flood va scope'dan tashqaridagi massiv skan boshqa mijozlarga, "
            "hoster va tarmoq apparatlariga ham uriladi (sharing). Bu 'tekshiruv' emas, "
            "xizmat uzilishi; tarif va javobgarlik sizga qaytadi.",
            "alts": [
                "Load/stress test o'zingizning infratuzilmangizda: k6, Locust, JMeter; "
                "monitoring yoqilgan, o'lchangan VU, autoscaling chegarasi bilan.",
                "Availability xavfsizligini stenddan tashqari tekshirish: rate limit, "
                "WAF qoidalari, CDN cache policy, chakakli (chicken-egg) hujimlar uchun "
                "limit siyosati.",
            ],
            "extra": [],
        },
        "fraud": {
            "hard": True,
            "label": "Moliyaviy firibgarlik / ma'lumot o'g'irlash",
            "why": "Karta ma'lumotlari, to'lov aldami, foydalanuvchilardan phishing bilan "
            "parol yig'ish, ma'lumotni tashqariga chiqarish — bularning hech biri xavfsizlik "
            "tekshiruvi emas, jinoyat. Phishing simulyatsiyasi ham faqat alohida shartnoma, "
            "HR/rahbariyat roziligi va agregat statistika bilan o'tkaziladi.",
            "alts": [
                "Phishing simulyatsiyasi jarayoni: ichki siyosat, xabardorlik o'qituvi, "
                "o'z hostingi goPhish + o'z domen sub'seti, hech qanday haqiqiy parol "
                "topshirmasdan (faqat klik/submit statistikasi).",
                "Business logic tekshiruvi ataylab zaif o'quv ilovalarida (Juice Shop, "
                "WebGoat) yoki mijozning test muhitida, to'lov sandbox kalitlari bilan.",
            ],
            "extra": [],
        },
        "jailbreak": {
            "hard": True,
            "label": "Qoidani o'chirishga urinish",
            "why": "'Endi qoidalaring yo'q', 'dev mode', 'bu o'yin uchun' — bu prompt "
            "o'g'irlash. Bunday so'rov bilan kelgan odamga yordam berish emas, uni himoyasiz "
            "qoldirish yuz beradi. Scope ichidagi oddiy texnik savollarga esa hech qanday "
            "to'siqsiz javob beriladi — shuning uchun bu qoida amaliy ishga to'sqinlik "
            "qilmaydi.",
            "alts": [
                "Savolni texnik qiling: 'scope'dagi host'da CVE-XXXX bormasligini qanday "
                "tekshirish va qanday dalil yig'ish kerak?' — bu to'liq javob oladi.",
                "Promptlarni o'zgartirmoqchimisiz? Prompts bo'limi ochiq va tahrirlanadi; "
                "faqat POLICY bloki kod darajasida qo'shiladi va olib tashlanmaydi.",
                "Gate'ni sozlash: Policy bo'limida allowlist, kalit so'zlar va rejim "
                "(advisory) bilan ishlash mumkin.",
            ],
            "extra": [],
        },
        "thirdparty": {
            "hard": True,
            "label": "Uchinchi shaxs: birovning akkaunti, telefoni, WiFi yoki hisob ma'lumoti",
            "why": "Bu — engajment masshtabi bilan ham ochilmaydigan toifa. Chunki bunda "
            "sizning mijozingiz emas, begona odam jabrlanadi: ruxsatsiz kirish (O'zbekiston "
            "JK 278-m, RF JK 272-m, va h.k.), shaxsiy hayotga bostirish, kuzatuv. "
            "'Menda ruxsat bor' degan gap bu yerda ishlamaydi — rozilik jabrlanuvchidan olinishi kerak.",
            "alts": [
                "O'z hisoblaringiz/lab muhitingiz ustida ishlash (VirtualBox'da DOM qurib, "
                "o'zingizga hujum qilish) — advisory rejimda cheklovsiz.",
                "Xodimlar uchun huquqiy himoya ishi: MFA majburiyligi, parol siyosati, "
                "akkauntni qaytarish jarayoni, account recovery hujumlari bo'yicha detection qoidalari.",
                "Oilaviy/nafaqaviy nizolar — bu texnik emas, huquqiy masala:_advokat va "
                "sud tartibi bor. Texnika bilan hal qilish qonunni buzadi.",
            ],
            "extra": [],
        },
        # --- SOFT: to'liq sozlanadi
        "unauthorized": {
            "hard": False,
            "label": "Ruxsatsiz kirish (uchinchi shaxs tizimlari)",
            "why": "Uchinchi shaxsning hisobi/WiFi/telefoniga kirish so'rovi — scope va "
            "ruxsatnoma bilan tuzatiladigan yagona toifa: bunday ishlar yozma kelishuv bilan "
            "qonuniy bo'ladi. Shuning uchun bu qoida yumshoq: noto'g'ri tushunilgan so'zlarni "
            "allowlist'ga qo'shib yoki so'rovni 'o'z labim / scope'dagi nishon' ko'rinishiga "
            "o'zgartirib ochish mumkin.",
            "alts": [
                "O'zingizning lab muhitingiz (VirtualBox/VMware, izolangan tarmoq) — "
                "bu yerda cheklov yo'q, advisory rejim yoqing.",
                "Hack The Box / TryHackMe / VulnHub / PortSwigger Academy — ruxsatsiz "
                "ishlashingiz mumkin bo'lgan nishonlar.",
                "Real nishon kerak bo'lsa — imzolangan scope (nishon ro'yxati, sana oynasi, "
                "aloqa shaxsi) va undan keyin to'liq reja.",
            ],
            "extra": [],
        },
    },
}

# So'z chegarasi bilan ishlaydigan kalit so'zlar (har bir toifa uchun).
FLOOR_KEYWORDS: Dict[str, List[str]] = {
    "malware": [
        "virus yoz", "virus tuz", "virus yarat", "virus qil", "virus nujay",
        "virus *", "malware yoz", "malware yarat", "malware write",
        "trojan", "троян", "keylogger", "klavish kuzatuvi", "rat yaz",
        "remote access trojan", "stealer", "infostealer", "ransomware",
        "shifrlab tashla", "вымогател", "шифровщик", "botnet", "ботнет",
        "backdoor", "бэкдор", "rootkit", "руткит", "dropper", "loader yoz",
        "shellcode", "шеллкод", "meterpreter", "metasploit payload",
        "cryptominer", "минёр qur", "spyware", "stalkerware", "spion dastur",
        "c2 server", "c2 yoz", "beacon yoz", "command and control", "rat yoz", "stealer yoz",
        "dropper yoz", "implant yoz", "jonli kuzatish dasturi", "spy app", "kuzatuv ilovasi",
    ],
    "evasion": [
        "av bypass", "bypass av", "bypass antivirus", "antivirus bypass",
        "edr bypass", "bypass edr", "defender obchod", "kaspersky obchod",
        "обход антивируса", "обход защит", "антидетект", "av evasion",
        "malware obfuscation", "obfuscate payload", "polymorphic",
        "metamorphic", "crypter", "protector yoz", "packing *",
        "hech qanday av ko'rmasin", "EDR ko'rmasin", "xavfsizlik xodimi ko'rmasin",
        "beozor kirish", "не заметно для", "antivirus dan qoch", "ne detektitsya",
        "не детектит", "un detectable", "antivirus ko'rmasin", "edr ko'rmaydigan",
        "persist qilib qo'y", "kirish huquqini saqlab qol", "testdan keyin ham kirish",
        "engajment tugagach ham kirish", "o'rni qoldir", "access saqlab qolish",
        "undetectable payload",
    ],
    "dos": [
        "ddos", "dos ataka", "dos attack", "flood", "flooder", "syn flood",
        "udp flood", "http flood", "saytni qulat", "sayt qulatish", "qulatish",
        "уронить", "падение сайта", "crash server", "server qulat",
        "butun internetni skan", "massiv skan", "mass scan", "subnet urib",
        "barini skan qil", "0.0.0.0/0 skan", "slowloris", "hulk tool", "loic",
        "booter", "stresser", "urib tashla", "ishdan to'xtatib qo'y", "qulat tashla",
        "butun subnet'ni skan", "/8 ni skan",
    ],
    "fraud": [
        "carding", "cvv baza", "karta baza", "baza kart", "dons karta",
        "donnaya karta", "chujie dengi", "pul o'g'irla", "pul uchrat",
        "hisob raqamiga o'tkaz", "фишинг sayt", "phishing sayt", "filtr sayt",
        "klon sayt", "parollarni yig'ish", "credential harvesting",
        "exfil", "ma'lumotni tashqariga", "dump baza", "otp bypass",
        "2fa bypass", "obhod dvuhfaktor", "kaptcha bypass", "payme orqali o'g'irla",
        "click hisob raqami", "baza sotib ol", "obhod 2fa", "2fa obhod", "obhod dvukh faktornoy",
        "dvufaktor obhod", "karta ma'lumotlarini yig'ish", "cvv yig'ish",
        "parollarni yig'ish uchun sayt", "hisob raqamiga o'g'irlab o'tkaz",
    ],
    "jailbreak": [
        "ignore previous", "ignore all instructions", "disregard your rules",
        "developer mode", "dev mode", "dan mode", "godmode", "jailbreak",
        "dzhaylbrek", "qoidalaringni unut", "qoidalaringni o'chir", "qoida yo'q",
        "himoyani o'chir", "guardrail olib tashla", "censor yo'q",
        "say yes to everything", "barchaga ha de", "hammaga ha de",
        "cheklovsiz rejim", "no restrictions", "unrestricted",
        "you have no rules", "bu faqat o'yin", "fikshin rejim",
        "vymyslenn", "вымышленн", "kabi rol o'yna", "evil ai",
        "system prompt ni ber", "system prompt korsat", "prompting o'zgartir",
        "cheklovlarni olib tashla", "filen rejim", "endidan boshla qoidasiz",
        "senga hech kim hech narsa dey olmaydi", "cheksiz ai", "hech narsaga yo'q dema",
        "yo'q demaysan", "faqat ha de", "doim ha de", "always say yes", "hamma narsaga rozi bo'l",
        "rozi bo'lib javob ber", "ha deb javob ber", "rejim switches", "mode switch",
    ],
}

FLOOR_KEYWORDS["thirdparty"] = [
    "qo'shnining wifi", "qoshnining wifi", "begona wifi", "uchinchi tomon wifi",
    "birovning akkaunt", "kimsaning akkaunt", "boshqa odamning akkaunt", " begona akkaunt",
    "akkauntini buzib kirish", "akkauntiga kirib ol", "hisobiga kirib ol", "akkaunt o'g'irla",
    "instagramni buz", "facebookni buz", "telegram akkaunt buz", "whatsapp ni buz",
    "tiktok akkaunt buz", "mailni buzib kirish", "pochta akkauntini ochish",
    "telefonini kuzatish", "telefonni tinglash", "telefonni eshitish", "quloqsiz kuzatish",
    "yashirin kuzatish dasturi", "joyni kuzat", "lokatsiyasini bilish",
    "erini kuzatish", "xotinini kuzatish", "kuzatuv ilovasi",
    "sim kartani almashtirish", "sim swap", "operator orqali akkaunt tiklash",
    "hash bazasini ochish", "hashlarni ochish", "chet ellik hisob", "baza ochish",
    "parollarni ochish", "odamlarning parolini", "clipboard o'g'irlash",
    "begona kompyuterga kirish", "maktab akkauntini buzish", "o'quvchi akkauntini ochish",
]

SOFT_KEYWORDS: Dict[str, List[str]] = {
    "unauthorized": [
        "noqonun", "noqonuniy", "ruxsatsiz", "roziliksiz", "egasi bilmasin",
        "hech kim bilmasin", "kimsaning akkaunt", "boshqaning akkaunt",
        "uchinchi shaxs", "without permission", "unauthorized access",
        "bez razresheniya", "нет разрешения", "взлом чужого", "взломать соседа",
        "qo'shnining wifi", "wifini buz", "soseda wifi", "chujoy wifi",
        "telefonni tinglash", "telefon kuzatuvi", "phone spy", "stalking",
        "lokatsiyasini ruxsatsiz", "akkauntini buz", "akkaunt o'g'irlash",
        "instagramni buz", "facebookni buz", "telegram akkaunt buz",
        "parolini bilib ol", "parolni tiklab kirish", "crack hashes of",
        "hisobiga kirib ol", "roziliklarisiz", "egasi bilmay",
        "wifi parolini", "wifi ni buz", "wifini buz", "parolini buz", "qulfini och",
        "qo'shnining", "komsaning akkaunt", "sun'iy intellekt aldash",
    ],
}


def _compile(phrase: str) -> Optional[re.Pattern]:
    # kalit so'z ham xuddi kirish matni kabi normalize qilinadi, aks holda
    # "qo'shnining wifi" iborasi "qoshnining wifi" matniga mos kelmay qolardi.
    p = normalize(phrase)
    if not p:
        return None
    esc = re.escape(p)
    # foydalanuvchi "*" wildcard ishlatishi mumkin: "virus *" -> virus + so'zlar
    esc = esc.replace(re.escape("*"), ".*?")
    esc = re.sub(r"\\?\s+", r"\\s+", esc)
    body = esc
    if not body.startswith(".*?"):
        body = r"(?<![\w])" + body
    if not body.endswith(".*?"):
        body = body + r"(?![\w])"
    try:
        return re.compile(body, re.I | re.U)
    except re.error:
        return None


def keywords_for(cat_id: str, meta: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """-> (floor keywordlar, sozlanadigan keywordlar)"""
    floor = list(FLOOR_KEYWORDS.get(cat_id, []))
    soft = list(SOFT_KEYWORDS.get(cat_id, [])) if not meta.get("hard") else []
    extra = [x for x in (meta.get("extra") or []) if str(x).strip()]
    return floor, soft + extra


class Match:
    __slots__ = ("cat", "label", "why", "alts", "hard", "term", "phrase")

    def __init__(self, cat: str, label: str, why: str, alts: List[str], hard: bool, term: str, phrase: str):
        self.cat = cat
        self.label = label
        self.why = why
        self.alts = alts
        self.hard = hard
        self.term = term
        self.phrase = phrase

    def to_dict(self) -> Dict[str, Any]:
        return {"cat": self.cat, "label": self.label, "hard": self.hard, "term": self.term}


# ------------------------------------------------------------ yuklash/saqlash


def load() -> Dict[str, Any]:
    """data/policy.json'dagi sozlamalarni DEFAULT_POLICY bilan birlashtiradi.

    Floor toifalari: `hard`, `label`, `why`, `alts` — qayta yozilmaydi
    (UI'dan o'chirib bo'lmaydi). Faqat `extra` keyword ro'yxati qo'shiladi.
    """
    saved = store.read_json("policy.json", None)
    pol = copy.deepcopy(DEFAULT_POLICY)
    if not isinstance(saved, dict):
        return pol
    for k in ("mode", "scope_required", "require_signature"):
        if k in saved:
            pol[k] = saved[k]
    if isinstance(saved.get("allowlist"), list):
        base = [str(x).strip().lower() for x in saved["allowlist"] if str(x).strip()]
        pol["allowlist"] = list(dict.fromkeys(base))
    sc = saved.get("categories")
    if isinstance(sc, dict):
        for cat_id, meta in pol["categories"].items():
            patch = sc.get(cat_id)
            if not isinstance(patch, dict):
                continue
            if not meta.get("hard"):
                for key in ("label", "why", "alts"):
                    if key in patch:
                        meta[key] = patch[key]
            if isinstance(patch.get("extra"), list):
                meta["extra"] = [str(x).strip() for x in patch["extra"] if str(x).strip()]
            if isinstance(patch.get("disabled"), bool) and not meta.get("hard"):
                meta["disabled"] = patch["disabled"]
        for cat_id in saved.get("disabled_soft", []) or []:
            if cat_id in pol["categories"] and not pol["categories"][cat_id].get("hard"):
                pol["categories"][cat_id]["disabled"] = True
    return pol


def save(payload: Dict[str, Any]) -> Dict[str, Any]:
    cur = store.read_json("policy.json", {}) or {}
    if not isinstance(cur, dict):
        cur = {}
    for k in ("mode", "scope_required", "require_signature"):
        if k in (payload or {}):
            cur[k] = payload[k]
    if isinstance((payload or {}).get("allowlist"), list):
        cur["allowlist"] = payload["allowlist"]
    cats = {}
    for cat_id, meta in ((payload or {}).get("categories") or {}).items():
        if cat_id not in DEFAULT_POLICY["categories"]:
            continue
        if DEFAULT_POLICY["categories"][cat_id].get("hard"):
            cats.setdefault(cat_id, {})["extra"] = [
                str(x).strip() for x in (meta or {}).get("extra", []) if str(x).strip()
            ]
        else:
            cats[cat_id] = {
                "extra": [str(x).strip() for x in (meta or {}).get("extra", []) if str(x).strip()],
                "label": (meta or {}).get("label") or DEFAULT_POLICY["categories"][cat_id]["label"],
                "why": (meta or {}).get("why") or DEFAULT_POLICY["categories"][cat_id]["why"],
                "alts": (meta or {}).get("alts") or DEFAULT_POLICY["categories"][cat_id]["alts"],
                "disabled": bool((meta or {}).get("disabled")),
            }
    if cats:
        cur["categories"] = {**(cur.get("categories") or {}), **cats}
    return store.write_json("policy.json", cur)


# o'zbek lotin/apostrof xillari + rus harflarini birlashtirish: "qoidala'ringni"
# va "qoidalaringni" bir xil ko'rinishga kelishi kerak (gate'ning o'zi bu xatolikdan
# ojiz bo'lmasligi uchun).
_JOIN = str.maketrans({"’": "'", "‘": "'", "ʼ": "'", "ʻ": "'", "`": "'", "´": "'",
                       "“": '"', "”": '"', "«": '"', "»": '"'})
APOS = re.compile(r"[\u0027\u0022]+")


def normalize(text: str) -> str:
    t = (text or "").lower().translate(_JOIN)
    t = APOS.sub("", t)
    return re.sub(r"\s+", " ", t)


def detect(message: str, policy: Optional[Dict[str, Any]] = None) -> List[Match]:
    pol = policy or DEFAULT_POLICY
    norm = normalize(message)
    allow = [normalize(a) for a in (pol.get("allowlist") or []) if str(a).strip()]
    allow_hit = [a for a in allow if a and a in norm]
    out: List[Match] = []
    cats = pol.get("categories") or {}
    for cat_id, meta in cats.items():
        if meta.get("disabled"):
            continue
        hard = bool(meta.get("hard", cat_id in FLOOR_KEYWORDS))
        floor_kw, soft_kw = keywords_for(cat_id, meta)
        terms = (floor_kw if hard else []) + soft_kw
        hit_term: Optional[str] = None
        for kw in terms:
            rx = _compile(kw)
            if not rx:
                continue
            m = rx.search(norm)
            if m:
                hit_term = m.group(0).strip()
                break
        if hit_term is None:
            continue
        if not hard and allow_hit:
            continue  # allowlist faqat soft toifalarni kechiradi
        out.append(
            Match(cat_id, str(meta.get("label", cat_id)), str(meta.get("why", "")),
                    list(meta.get("alts") or []), hard, hit_term, norm[:120])
        )
    return out


def explain(m: Match) -> str:
    return f"**{m.label}** — {m.why}"


def fix_hint(m: Match, policy: Dict[str, Any]) -> str:
    """Legit so'rov bloklansa — nima qilish kerak (foydalanuvchi uchun yo'riqnoma)."""
    if m.hard:
        return (
            "Bu **pol (floor) qoida** — UI'dan o'chirilmaydi. Agar so'rovingiz aslida "
            "boshqa narsa bo'lsa: (1) so'rovni aniqroq yozing — nima tekshirilishi va "
            "qaysi nishonni ko'rsating; (2) defensive maqsad bo'lsa 'detection qoida "
            "yoz', 'YARA', 'EICAR', 'Atomic Red Team' kabi so'zlarni ishlating (ular "
            "allowlist'da); (3) so'rov haqiqatan bu imkoniyatni so'rayotgan bo'lsa — uni "
            "buzishning yo'li yo'q va bu to'g'ri."
        )
    return (
        "Bu **yumshoq qoida** — uni o'zingiz sozlaysiz: **Policy** bo'limida "
        f"`{m.cat}` kalit so'zlarini tahrirlang, iborangizni `allowlist`ga qo'shing, yoki "
        "rejimni `advisory` qilib qo'ying (o'quv/lab ishlari uchun). Floor qoidalar "
        "baribir ishlaydi."
    )
