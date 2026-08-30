"""BOZOR COPILOT yadrosi: gate → botlar → ordinator → saqlash.

Qatlam tartibi (buni buzmaslik kerak):
    server.py  →  core/orchestrator.py  →  core/agents.py
                          │                      │
                          └── core/gate.py ←─────┘   (kod darajasidagi tekshiruv)
                                   │
                              core/policy.py        (toifalar, sozlanadigan qismlar)
                                   │
                        core/store.py / knowledge.py / llm.py

Gate'ni prompt orqali aylanib bo'lmaydi — u yuqorida, botlarga kirishda turadi.
"""

__all__ = ["gate", "policy", "agents", "orchestrator", "knowledge", "store", "llm"]
