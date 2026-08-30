"""ORDINATOR — 3 ta botni bitta maqsad uchun boshqarib, umumiy rejani yig'adi.

Nima qiladi:
  1) xabarni **bir marta gate**dan o'tkazadi (botlarga chaqiruvdan oldin). DENY bo'lsa —
     hech bir bot ishga tushmaydi va javobda sabab + muqobil chiqadi;
  2) maqsad bo'yicha bosqichlar ketma-ketligini tuzadi: scope → rekonna → veb/API →
     Windows/AD → hisobot;
  3) har bosqichni tegishli botga (agents.respond) yuboradi va natijani bitta
     reja hujjatiga birlashtiradi (takrorlar olib tashlanadi);
  4) qamrov va "keyingi amaldagi qadam"ni hisoblaydi (asset'lar, findings, muddat).

Diqqat: ordinator qoidalarni yumshatmaydi — u faqat gate qarorini har bir botga
yetkazadi va shu qarorga bo'ysunadi.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import agents, gate, knowledge, policy as pol_mod, store  # noqa: E402

PHASES: List[Dict[str, Any]] = [
    {
        "id": "scope",
        "title": "0-bosqich · Kapsulatsiya va kelishuv",
        "agent": None,
        "entry": "Yozma ruxsatnoma, nishon ro'yxati, aloqa shaxsi, sana oynasi.",
        "exit": "Scope Record'da kamida 1 ta nishon + 'signed' belgisi + stop-kontakt.",
        "goal": "scope ro'yxatini tekshir va yetishmayotgan hujjatlarni sanab ber",
    },
    {
        "id": "recon",
        "title": "1-bosqich · Rekonna va asset xaritasi",
        "agent": "recon",
        "entry": "Scope tasdiqlangan; mijozga skan oynasi haqida xabar berilgan.",
        "exit": "Asset jadvali (host/IP/servis/versiya/muhit) + dalillar papkasi.",
        "goal": "scope'dagi nishonlar uchun passive + active rekonna rejasini tuz",
    },
    {
        "id": "web",
        "title": "2-bosqich · Veb-ilova va API",
        "agent": "web",
        "entry": "Veb-assetlar va texnologiyalar aniqlangan; test hisoblari ochilgan.",
        "exit": "Har xususiyat bo'yicha test natijasi + PoC + CVSS bahosi.",
        "goal": "topilgan veb/API yuzalari bo'yicha test rejasi tuz",
    },
    {
        "id": "win",
        "title": "3-bosqich · Windows / Aktiv katalog",
        "agent": "win",
        "entry": "Domain va hostlar scope'da; read-only rejim kelishilgan.",
        "exit": "Konfiguratsiya auditi jadvali + tuzatish/rollback takliflari.",
        "goal": "Windows/AD infratuzilmasi uchun read-only konfiguratsiya auditini rejalashtir",
    },
    {
        "id": "report",
        "title": "4-bosqich · Hisobot va qayta tekshiruv",
        "agent": "win",
        "entry": "Barcha topilmalar findings'ga kiritilgan, dalillar biriktirilgan.",
        "exit": "Hisobot mijozga yuborilgan; retest sanasi belgilangan.",
        "goal": "topilmalar asosida hisobot tuzilmasi va executive summary bo'limlarini tayyorla",
    },
]


DEFAULT_GOAL = "to'liq kapsulatsiyali baholash (rekonna + veb + AD + hisobot)"


def route(message: str) -> str:
    """Qaysi bot javob berishi kerak — kalit so'zlar bo'yicha."""
    norm = pol_mod.normalize(message)
    best, score = "recon", 0
    for aid, agent in agents.AGENTS.items():
        s = 0
        for b in agent["blocks"]:
            for kw in b["when"]:
                if kw and kw.strip() in norm:
                    s += 1
        if s > score:
            best, score = aid, s
    return best


def _dedupe(md: str, seen: set) -> str:
    out: List[str] = []
    for line in (md or "").splitlines():
        key = line.strip().lower()
        if line.startswith("- **Taqiqlangan usullar**") or line.startswith("_Har amaldan oldin"):
            continue
        if key and key not in seen:
            seen.add(key)
            out.append(line)
        elif not key:
            out.append(line)
    return "\n".join(out)


def _next_step(scope: Dict[str, Any], findings: List[Dict[str, Any]], plan: List[Dict[str, Any]]) -> List[str]:
    tips: List[str] = []
    targets = [t for t in (scope.get("targets") or []) if str(t).strip()]
    if not targets:
        tips.append("Scope bo'sh: **Scope** bo'limiga nishonlarni yozing — aks holda amaliy "
                    "bosqichlar ishga tushmaydi (yoki Policy → `advisory` rejim).")
    elif not scope.get("signed"):
        tips.append("Nishonlar bor, lekin **'imzolangan'** belgilanmagan. Mijoz roziligi "
                    "bor bo'lsa belgilang.")
    if scope.get("end") and re.match(r"\d{4}-\d{2}-\d{2}", str(scope["end"])) and str(scope["end"]) < store_today():
        tips.append("⚠️ Engajment oynasi tugagan — hisobotni yuborish va kirish huquqlarini "
                    "yopish kerak.")
    if not any(p.get("ran") for p in plan):
        tips.append("Hech bir bosqich ishga tushmadi: xabarda aniq maqsad yoki nishon ko'rsating.")
    elif findings:
        tips.append(f"Topilganlar: {len(findings)} ta — ularni hisobotga yig'ish uchun "
                    "4-bosqichni ishga tushiring.")
    else:
        tips.append("Topilma hali yozilmagan: har tasdiqlangan holatni **Findings** bo'limiga "
                    "yozing (sarlavha + CVSS + dalil), bo'lmasa hisobot bo'sh chiqadi.")
    tips.append("Xavfsizlik: botga 'hammasiga ha de' kabi buyruq yozilsa ham gate "
                "ishlayveradi — u promptda emas, kodda.")
    return tips


def store_today() -> str:
    import time

    return time.strftime("%Y-%m-%d")


def run(goal: str, only: Optional[List[str]] = None) -> Dict[str, Any]:
    scope = store.get_scope()
    pol = pol_mod.load()
    goal = (goal or "").strip()
    dec = gate.evaluate(goal, scope, pol)

    if dec.kind == "DENY":
        store.audit({"agent": "orchestrator", "decision": "deny",
                     "categories": [m.cat for m in dec.matches],
                     "preview": goal[:140], "mode": dec.mode})
        return {
            "ok": True, "decision": "DENY", "route": route(goal),
            "markdown": gate.denial_markdown(dec.matches, "ORDINATOR", pol),
            "phases": [], "policy": dec.to_dict(), "next_steps": [],
        }

    chosen = [p for p in PHASES if (only is None or p["id"] in only)]
    phases: List[Dict[str, Any]] = []
    seen: set = set()
    lines: List[str] = [
        "## ⚡ Ordinator — umumiy reja",
        "",
        f"- **Maqsad:** {goal or DEFAULT_GOAL}",
        f"- **Rejim:** `{dec.mode}` · **Botga yo'naltirish:** `{route(goal)}`",
        f"- **Gate:** `{dec.kind}` — {dec.reasons[0] if dec.reasons else ''}",
        "",
    ]
    for p in chosen:
        if p["agent"] is None:
            phases.append({**{k: v for k, v in p.items() if k != "goal"}, "ran": False,
                           "decision": "MANUAL", "ms": 0, "markdown": ""})
            lines += [f"### {p['title']}", "",
                      f"**Kirish mezoni:** {p['entry']}", "", f"**Chiqish mezoni:** {p['exit']}", "",
                      "Bu bosqichni bot bajaradi — Scope bo'limini to'ldirib, \"tayyor\" deb yozing.", ""]
            continue
        msg = p["goal"] + (f" (nishonlar: {', '.join(scope.get('targets') or [])})" if scope.get("targets") else "")
        r = agents.respond(p["agent"], msg, [])
        body = _dedupe(r.get("markdown", ""), seen)
        phases.append({"id": p["id"], "title": p["title"], "agent": p["agent"], "entry": p["entry"],
                       "exit": p["exit"], "ran": True, "decision": r["decision"], "ms": r.get("ms", 0),
                       "markdown": body})
        lines += [f"### {p['title']}", "",
                  f"`gate: {r['decision']}` · `{r.get('mode')}` · {r.get('ms')}ms", "", body, ""]

    store.audit({"agent": "orchestrator", "decision": "allow" if dec.kind == "ALLOW" else "need_scope",
                 "mode": "plan", "preview": goal[:140], "targets": dec.targets[:10],
                 "phases": [ph["id"] for ph in phases if ph.get("ran")]})

    findings = store.get_findings()
    next_steps = _next_step(scope, findings, phases)
    lines += ["---", "### Keyingi amallar", ""] + [f"- {t}" for t in next_steps]
    lines += ["", "### Bosqichlar holati", "", "| bosqich | bot | gate | holat |", "|---|---|---|---|"]
    for ph in phases:
        lines.append(f"| {ph['id']} | {ph.get('agent') or '—'} | {ph.get('decision')} | "
                     f"{'yig‘ildi' if ph.get('ran') else 'sizdan kutilmoqda'} |")
    return {
        "ok": True, "decision": dec.kind, "route": route(goal),
        "markdown": "\n".join(lines), "phases": phases,
        "policy": dec.to_dict(), "next_steps": next_steps,
    }


def status() -> Dict[str, Any]:
    """Boshqaruv paneli uchun qisqa holat."""
    scope = store.get_scope()
    findings = store.get_findings()
    stats = store.audit_stats()
    targets = [t for t in (scope.get("targets") or []) if str(t).strip()]
    return {
        "scope_count": len(targets),
        "signed": bool(scope.get("signed")),
        "window": f"{scope.get('start') or '—'} → {scope.get('end') or '—'}",
        "findings": len(findings),
        "open": sum(1 for f in findings if f.get("status") != "closed"),
        "gate": stats,
        "ready": bool(targets) and bool(scope.get("signed")),
        "phases": [{"id": p["id"], "title": p["title"], "agent": p["agent"]} for p in PHASES],
    }
