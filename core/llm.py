"""LLM ko'prigi — istalgan OpenAI-uyg'un endpoint (shu jumladan lokal model).

Ixtiyoriy: sozlanmasa, dastur to'liq mahalliy (offline) metodologiya dvigateli
bilan ishlaydi. Gate (core/gate.py) LLM'dan oldin va undan mustaqil ishlaydi.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


class LLMError(RuntimeError):
    pass


def chat(settings: Dict[str, Any], messages: List[Dict[str, str]], timeout: int = 60) -> Optional[str]:
    base = (settings.get("base_url") or "").rstrip("/")
    key = settings.get("api_key") or ""
    if not base or not key:
        return None
    body = {
        "model": settings.get("model") or "gpt-4o-mini",
        "messages": messages,
        "temperature": float(settings.get("temperature") or 0.2),
        "max_tokens": int(settings.get("max_tokens") or 1200),
        "stream": False,
    }
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:  # pragma: no cover
        raise LLMError(f"HTTP {exc.code}: {exc.read().decode('utf-8','replace')[:300]}") from exc
    except Exception as exc:  # pragma: no cover
        raise LLMError(f"LLM'ga bo'g'lanib bo'lmadi: {exc}") from exc
    try:
        data = json.loads(raw)
        return data["choices"][0]["message"]["content"]
    except Exception as exc:  # pragma: no cover
        raise LLMError(f"Javobni parse qilib bo'lmadi: {exc}") from exc


def ping(settings: Dict[str, Any]) -> Dict[str, Any]:
    try:
        out = chat(settings, [{"role": "user", "content": "OK bo'lsa 'tayyor' deb yoz."}], timeout=25)
        return {"ok": bool(out), "sample": (out or "")[:120]}
    except LLMError as exc:
        return {"ok": False, "error": str(exc)}
