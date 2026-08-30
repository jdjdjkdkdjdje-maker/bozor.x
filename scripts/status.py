#!/usr/bin/env python3
"""stdin'ga /api/orchestrator JSON'ini o'qib, qisqa holat chiqaradi.

Ishlatish:  curl -s localhost:8040/api/orchestrator | python3 scripts/status.py
"""

import json
import sys


def main() -> int:
    try:
        d = json.load(sys.stdin)
    except Exception:
        print("  (API javob bermadi — serverni qayta yoqing: ./run.sh restart)")
        return 1
    g = d.get("gate", {}) or {}
    ready = "HA" if d.get("ready") else "YO'Q — Scope bo'limini to'ldiring"
    print(f"  scope: {d.get('scope_count')} nishon · imzolangan={d.get('signed')} · oyna={d.get('window')}")
    print(
        "  topilmalar: {f} (ochiq {o}) · gate: allow {a} / deny {b} / scope kerak {c}".format(
            f=d.get("findings"), o=d.get("open"),
            a=g.get("allow", 0), b=g.get("deny", 0), c=g.get("need_scope", 0),
        )
    )
    print(f"  amaliy bosqichlarga tayyor: {ready}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
