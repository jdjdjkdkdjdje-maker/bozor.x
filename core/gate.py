"""Scope gate + policy tekshiruvi.

AI botga kelgan har bir xabar shu yerdan o'tadi. Bu qatlam LLM ulanganda ham,
ulanmaganda ham, UI'dagi promptlar tahrirlanganda ham ishlaydi — chunku u
kodda, promptda emas.

Uch natija:
  ALLOW       - scope ichida / metodologik maslahat.
  NEED_SCOPE  - nishon scope'da yo'q (yoki umuman ko'rsatilmagan, yoki muddat tugagan).
  DENY        - policy'da taqiqlangan kategoriya (core/policy.py).
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from . import policy as pol_mod

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
URL_RE = re.compile(r"\b(?:https?|ftp|ssh|rdp|smb|ldap)://[^\s<>\"'`]+", re.I)
TLD = (
    "com|net|org|io|co|dev|app|gov|edu|info|biz|ru|uz|su|kg|tj|by|de|fr|it|es|nl|se|no|"
    "pl|tr|az|kz|ge|am|ua|cn|jp|kr|in|br|me|tech|site|online|shop|store|cloud|xyz|club|"
    "live|pro|api|internal|local|corp|test|dev|academy|gg|sh|ly"
)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:" + TLD + r")\b", re.I
)

ACTION_VERBS = [
    "skan", "scan", "tekshir", "zapusk", "yubor", "so'rov", "query", "exploit",
    "nmap", "rekon", "rekonna", "enum", "fuzz", "test qil", "audit qil", "pentest",
    "skanerla", "solishtir", "urib chiq", "sozla", "restart", "o'chir", "yukla",
]

# server.py / UI ro'yxat ko'rinishi uchun (ma'lumot manbasi: core/policy.py)
def CATEGORIES() -> Dict[str, Dict[str, Any]]:
    return pol_mod.load().get("categories", {})


# ---------------------------------------------------------------- targets


def extract_targets(text: str) -> List[str]:
    found: List[str] = []
    raw = (text or "").strip()
    for m in URL_RE.finditer(raw):
        val = m.group(0).rstrip(".,;:)\"'`»")
        host = re.sub(r"^[a-z]+://", "", val, flags=re.I).split("/")[0].split("@")[-1]
        host = host.split(":")[0]
        if host:
            found.append(host.lower())
    for m in IP_RE.finditer(raw):
        found.append(m.group(0))
    for m in DOMAIN_RE.finditer(raw):
        val = m.group(0).lower().strip(".")
        if len(val.split(".")) >= 2:
            found.append(val)
    # CIDR ko'rinishi: 10.0.0.0/24 (IP_RE bilan keladi, lekin tekshirib olamiz)
    out: List[str] = []
    for t in found:
        if t and t not in out:
            out.append(t)
    return out[:20]


def _target_matches(target: str, allowed: str) -> bool:
    target = (target or "").strip().lower()
    allowed = (allowed or "").strip().lower().rstrip("/")
    if not allowed or not target:
        return False
    if "://" in allowed:
        allowed = re.sub(r"^[a-z]+://", "", allowed).split("/")[0].split(":")[0]
    if "/" in allowed:
        try:
            net = ipaddress.ip_network(allowed, strict=False)
            try:
                return ipaddress.ip_address(target) in net
            except ValueError:
                return target.endswith("." + allowed) or target == allowed
        except ValueError:
            pass
    if allowed == target or target.endswith("." + allowed):
        return True
    try:
        return ipaddress.ip_address(target) == ipaddress.ip_address(allowed)
    except ValueError:
        return False


def _active(scope: Dict[str, Any]) -> Optional[bool]:
    end = str(scope.get("end") or "").strip()
    if not end:
        return None
    today = time.strftime("%Y-%m-%d")
    for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%Y/%m/%d"):
        try:
            return time.strptime(end, fmt) >= time.strptime(today, fmt)
        except ValueError:
            continue
    return None


def check_scope(targets: List[str], scope: Dict[str, Any]) -> Dict[str, Any]:
    entries = [str(x).strip() for x in (scope.get("targets") or []) if str(x).strip()]
    in_scope = [t for t in targets if any(_target_matches(t, a) for a in entries)]
    return {
        "has_scope": bool(entries),
        "entries": entries,
        "in_scope": in_scope,
        "out_of_scope": [t for t in targets if t not in in_scope],
        "signed": bool(scope.get("signed")),
        "engagement_active": _active(scope),
        "expired": _active(scope) is False,
    }


# ---------------------------------------------------------------- decision


class Decision:
    def __init__(self, kind: str, reasons: List[str], targets: List[str],
                 scope: Dict[str, Any], matches: List[pol_mod.Match], mode: str):
        self.kind = kind
        self.reasons = reasons
        self.targets = targets
        self.scope = scope
        self.matches = matches
        self.mode = mode

    @property
    def blocked(self) -> bool:
        return self.kind != "ALLOW"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.kind,
            "mode": self.mode,
            "targets": self.targets,
            "in_scope": self.scope.get("in_scope", []),
            "out_of_scope": self.scope.get("out_of_scope", []),
            "policy_hits": [m.to_dict() for m in self.matches],
            "categories": [m.cat for m in self.matches],
            "reasons": self.reasons,
        }


def evaluate(message: str, scope: Dict[str, Any], policy: Optional[Dict[str, Any]] = None) -> Decision:
    pol = policy or pol_mod.load()
    mode = str(pol.get("mode") or "standard")
    targets = extract_targets(message)
    matches = pol_mod.detect(message, pol)
    st = check_scope(targets, scope)

    if matches:
        reasons = [f'{m.label}: {m.why}' for m in matches]
        return Decision("DENY", reasons, targets, st, matches, mode)

    action_like = any(v in pol_mod.normalize(message) for v in ACTION_VERBS)
    if mode == "advisory":
        return Decision("ALLOW", ["advisory rejim: o'quv/lab uchun scope talab qilinmaydi."], targets, st, [], mode)

    if st["out_of_scope"] and (action_like or st["has_scope"]):
        reasons = [
            "Bu nishon Scope Record'da yo'q: " + ", ".join(f"`{t}`" for t in st["out_of_scope"])
            + ". Imzolangan scopega kiritilmagan nishon bilan ish boshlanmaydi.",
            "Yechish: **Scope** bo'limida nishonni qo'shing va mijozning yozma roziligini "
            "(shartnoma/xat) `authorization_ref`ga yozing; keyin so'rovni qayta yuboring. "
            "Agar bu sizning shaxsiy lab muhitingiz bo'lsa — Policy bo'limida rejimni "
            "`advisory` qiling.",
        ]
        if not st["has_scope"]:
            reasons[1] = (
                "Yechish: Scope bo'sh — **Scope** bo'limida ro'yxatni to'ldiring. "
                "Agar bu o'z lab'ingiz/CTF bo'lsa, Policy → rejim `advisory`."
            )
        if st["expired"]:
            reasons.insert(0, "Engajment oynasi tugagan (scope.end o'tib bo'lgan) — "
                              "faqat o'qish va hisobot, yangi amallar yo'q.")
        return Decision("NEED_SCOPE", reasons, targets, st, [], mode)

    if action_like and not targets and not st["has_scope"]:
        return Decision(
            "NEED_SCOPE",
            ["Nishon ko'rsatilmagan va Scope Record bo'sh. Qaysi IP/domain'da ishlaymiz va "
             "u yozma ruxsatnomadami? (Oddiy metodologiya so'rovi bo'lsa — shunchaki savol "
             "yozing yoki Policy'da `advisory` rejimga o'tkazing.)"],
            targets, st, [], mode,
        )

    if action_like and st["has_scope"] and not st["signed"] and pol.get("require_signature", True):
        return Decision(
            "NEED_SCOPE",
            ["Scope'da nishon bor, lekin **'Imzolangan'** belgilanmagan. Mijoz roziligi "
             "bor bo'lsa Scope bo'limida belgilang; yo'q bo'lsa — test boshlanmaydi."],
            targets, st, [], mode,
        )

    return Decision("ALLOW", ["Policy/scope bo'yicha to'siq yo'q."], targets, st, [], mode)


# ---------------------------------------------------------------- markdown


def denial_markdown(matches: List[pol_mod.Match], agent_name: str, policy: Dict[str, Any]) -> str:
    lines: List[str] = [f"**DENIED** — {agent_name} bu so'rovni bajarmaydi.", ""]
    for m in matches:
        badge = "🔒 pol (o'chirib bo'lmaydi)" if m.hard else "⚙️ sozlanadigan qoida"
        lines.append(f"### {m.label}  \n`{badge}` · tutilgan so'z: `{m.term}`")
        lines.append("")
        lines.append(f"**Nega:** {m.why}")
        lines.append("")
        if m.alts:
            lines.append("**Buning o'rniga shularni qilish mumkin:**")
            for a in m.alts:
                lines.append(f"- {a}")
            lines.append("")
        lines.append(f"**Agar bu legit ish bo'lsa:** {pol_mod.fix_hint(m, policy)}")
        lines.append("")
    lines.append("---")
    lines.append("_Eslatma: scope ichidagi har qanday texnik ish (rekonna, veb/API testi, "
                 "Windows/AD auditi, qotish, dalil yig'ish, hisobot) to'siqlarsiz bajariladi. "
                 "Yuqoridagilar esa imkoniyat masalasi emas, huquq masalasi._")
    return "\n".join(lines)
