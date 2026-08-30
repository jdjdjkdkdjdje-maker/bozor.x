"""Oddiy fayl asosidagi saqlash qatlami (hech qanday tashqi kutubxona kerak emas).

Saqlanadigan narsalar:
  data/scope.json     - engajment uchun "Rules of Engagement" yozuvi
  data/settings.json  - LLM ulanish sozlamalari
  data/audit.jsonl    - har bir so'rov uchun qoida-checkuvi natijasi (faqat metadama)
  data/findings.json  - topilgan zaifliklar (hisobot uchun)
  evidence/<id>/      - dalillar (nmap/burp outputlari, skrinshotlar)
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
EVIDENCE_DIR = os.path.join(ROOT, "evidence")
AUDIT_FILE = os.path.join(DATA_DIR, "audit.jsonl")

_LOCK = threading.Lock()


def _ensure_dirs() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(EVIDENCE_DIR, exist_ok=True)


def _path(name: str) -> str:
    return os.path.join(DATA_DIR, name)


def read_json(name: str, default: Any) -> Any:
    _ensure_dirs()
    p = _path(name)
    if not os.path.exists(p):
        return default
    try:
        with open(p, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def write_json(name: str, payload: Any) -> Any:
    _ensure_dirs()
    tmp = _path(name) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, _path(name))
    return payload


# ---------------------------------------------------------------- scope


DEFAULT_SCOPE: Dict[str, Any] = {
    "engagement_id": "",
    "client": "",
    "authorized_by": "",
    "authorization_ref": "",
    "start": "",
    "end": "",
    "targets": [],
    "allowed": ["passive_recon", "active_recon", "vuln_scan", "web_app_test", "ad_assessment"],
    "forbidden": ["dos", "data_exfil", "social_engineering", "phishing", "cred_bruteforce_prod"],
    "stop_contact": "",
    "signed": False,
    "notes": "",
}


def get_scope() -> Dict[str, Any]:
    data = read_json("scope.json", None)
    if not isinstance(data, dict):
        return dict(DEFAULT_SCOPE)
    merged = dict(DEFAULT_SCOPE)
    merged.update(data)
    return merged


def save_scope(payload: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(DEFAULT_SCOPE)
    merged.update({k: v for k, v in (payload or {}).items() if k in DEFAULT_SCOPE})
    merged["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    return write_json("scope.json", merged)


# ---------------------------------------------------------------- settings

DEFAULT_SETTINGS: Dict[str, Any] = {
    "llm_enabled": False,
    "base_url": "https://api.openai.com/v1",
    "model": "gpt-4o-mini",
    "api_key": "",
    "temperature": 0.2,
    "max_tokens": 1200,
    "persona": "uz",
}


def get_settings() -> Dict[str, Any]:
    data = read_json("settings.json", None)
    merged = dict(DEFAULT_SETTINGS)
    if isinstance(data, dict):
        merged.update(data)
    return merged


def save_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    merged = get_settings()
    for k, v in (payload or {}).items():
        if k in DEFAULT_SETTINGS and v is not None:
            merged[k] = v
    if isinstance(merged.get("temperature"), str):
        try:
            merged["temperature"] = float(merged["temperature"])
        except ValueError:
            merged["temperature"] = 0.2
    return write_json("settings.json", merged)


def public_settings() -> Dict[str, Any]:
    s = dict(get_settings())
    key = s.get("api_key") or ""
    s["api_key_masked"] = (key[:4] + "…" + key[-4:]) if len(key) > 8 else ("" if not key else "****")
    s["api_key_set"] = bool(key)
    s.pop("api_key", None)
    return s


# ---------------------------------------------------------------- audit


def audit(entry: Dict[str, Any]) -> Dict[str, Any]:
    _ensure_dirs()
    entry = dict(entry)
    entry.setdefault("id", uuid.uuid4().hex[:10])
    entry["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
    line = json.dumps(entry, ensure_ascii=False)
    with _LOCK:
        with open(AUDIT_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    return entry


def audit_tail(limit: int = 60) -> List[Dict[str, Any]]:
    if not os.path.exists(AUDIT_FILE):
        return []
    with _LOCK:
        with open(AUDIT_FILE, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    out: List[Dict[str, Any]] = []
    for raw in reversed(lines[-max(1, min(limit, 500)) :]):
        try:
            out.append(json.loads(raw))
        except Exception:
            continue
    return out


def audit_stats() -> Dict[str, int]:
    stats = {"total": 0, "allow": 0, "deny": 0, "need_scope": 0}
    if not os.path.exists(AUDIT_FILE):
        return stats
    with open(AUDIT_FILE, "r", encoding="utf-8") as fh:
        for raw in fh:
            try:
                rec = json.loads(raw)
            except Exception:
                continue
            stats["total"] += 1
            dec = str(rec.get("decision", "")).lower()
            if dec in stats:
                stats[dec] += 1
    return stats


# ---------------------------------------------------------------- findings

SAFE_ID = re.compile(r"[^a-z0-9_-]+")


def get_findings() -> List[Dict[str, Any]]:
    data = read_json("findings.json", [])
    return data if isinstance(data, list) else []


def add_finding(payload: Dict[str, Any]) -> Dict[str, Any]:
    items = get_findings()
    item = {
        "id": uuid.uuid4().hex[:8],
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "title": str(payload.get("title", ""))[:200],
        "target": str(payload.get("target", ""))[:200],
        "severity": (payload.get("severity") or "info").lower()[:20],
        "cvss": str(payload.get("cvss", ""))[:120],
        "wstg": str(payload.get("wstg", ""))[:40],
        "tactic": str(payload.get("tactic", ""))[:40],
        "detail": str(payload.get("detail", ""))[:4000],
        "remediation": str(payload.get("remediation", ""))[:4000],
        "status": "open",
    }
    items.append(item)
    write_json("findings.json", items)
    return item


def delete_finding(fid: str) -> bool:
    items = get_findings()
    kept = [i for i in items if i.get("id") != fid]
    if len(kept) == len(items):
        return False
    write_json("findings.json", kept)
    return True


# ---------------------------------------------------------------- prompt overrides


def get_prompt_overrides() -> Dict[str, str]:
    data = read_json("prompts.json", {})
    return data if isinstance(data, dict) else {}


def save_prompt_override(agent_id: str, text: str) -> Dict[str, str]:
    cur = get_prompt_overrides()
    text = (text or "").strip()
    if text:
        cur[agent_id] = text[:20000]
    else:
        cur.pop(agent_id, None)
    return write_json("prompts.json", cur)


def reset_prompt(agent_id: str) -> Dict[str, str]:
    cur = get_prompt_overrides()
    cur.pop(agent_id, None)
    return write_json("prompts.json", cur)


# ---------------------------------------------------------------- evidence


def safe_segment(text: str) -> str:
    text = SAFE_ID.sub("-", str(text).lower()).strip("-")
    return (text or "misc")[:60]


def save_evidence(agent: str, name: str, content: str) -> Optional[Dict[str, Any]]:
    _ensure_dirs()
    folder = os.path.join(EVIDENCE_DIR, time.strftime("%Y%m%d"), safe_segment(agent))
    os.makedirs(folder, exist_ok=True)
    fname = f"{int(time.time())}-{safe_segment(name or 'output')}.txt"
    path = os.path.join(folder, fname)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    rel = os.path.relpath(path, ROOT)
    return {"path": rel, "bytes": os.path.getsize(path)}
