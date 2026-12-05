#!/usr/bin/env python3
"""Baseline handover trial (交班试读) — run against the *baseline* worktree.

Usage:
    PYTHONPATH=<baseline-worktree> python3 scripts/baseline_handover_trial.py \
        <run-root> <record-json>

What it does, in the comparison worktree checked out at the baseline commit:

1. The old terminal (同一登记身份 ``zhan``) completes an electronic pairing
   normally: both sides deposit, both confirm, the pair takes effect, and the
   old terminal claims + opens the counterparty's original.
2. The same registered identity then presents the *new* tablet's published
   material (its public key) and asks the existing registry for a normal
   replacement -- at baseline the only entry point is ``register_party``.
3. We record exactly what the registry returns and whether the old device's
   basis (stored public key, effective order, recorded opens, ledger) was
   touched by that refused attempt.

The JSON record is written to <record-json>.
"""

from __future__ import annotations

import json
import os
import sys

import fair_exchange  # noqa: F401  (resolved via PYTHONPATH -> baseline worktree)
from fair_exchange.session import Session
from fair_exchange.terminal import Terminal
from fair_exchange.vault import VaultError


def main() -> int:
    run_root, record_path = sys.argv[1], sys.argv[2]
    os.makedirs(run_root, exist_ok=True)

    record = {"code_under_test": fair_exchange.__file__, "steps": {}}

    with Session(run_root) as s:
        zhan_old = s.add_party("zhan")   # 旧平板 (old tablet)
        s.add_party("dui")               # 对方
        old_pub = s.public_key("zhan")

        # -- 1. 旧端正常完成电子对件 --------------------------------------
        s.open_order("old-order", "zhan", "dui", retention_ticks=30, tick=0)
        s.deposit("old-order", "zhan", b"station original (old tablet)", tick=1)
        s.deposit("old-order", "dui", b"counterparty original", tick=1)
        s.confirm("old-order", "zhan", tick=1)
        s.confirm("old-order", "dui", tick=1)
        st = s.status("old-order")
        opened = s.claim_and_open("old-order", "zhan", tick=2)
        record["steps"]["pairing_by_old_terminal"] = {
            "state": st["state"],
            "effective_tick": st["effective_tick"],
            "opened_by": opened["party"],
            "opened_plaintext": opened["plaintext"].decode(),
            "opens_count": len(s.vault.opens("old-order")),
        }

        ledger_before = s.ledger("old-order")

        # -- 2. 同一登记身份拿新平板公示资料办理正常更换 --------------------
        new_tablet = Terminal.create("zhan")      # 新平板及其公示资料
        new_pub = new_tablet.public()
        registry_reply = None
        try:
            s.vault.register_party("zhan", new_pub)   # baseline 唯一入口
            registry_reply = {"ok": True}
        except VaultError as e:
            registry_reply = {"ok": False, "error": e.code, "message": str(e)}
        record["steps"]["replacement_attempt"] = {
            "entry_point": "register_party (baseline 唯一入口)",
            "identity": "zhan",
            "new_public_key": new_pub,
            "registry_reply": registry_reply,
        }

        # -- 3. 旧设备依据有没有被动 ---------------------------------------
        pub_after = s.public_key("zhan")
        st_after = s.status("old-order")
        ledger_after = s.ledger("old-order")
        record["steps"]["old_device_basis"] = {
            "public_key_unchanged": pub_after == old_pub,
            "stored_public_key": pub_after,
            "order_state_after_attempt": st_after["state"],
            "opens_after_attempt": len(s.vault.opens("old-order")),
            "ledger_unchanged": ledger_after == ledger_before,
            "ledger_events": len(ledger_after),
        }
        record["conclusion"] = (
            "基准登记台没有换机入口：同一身份再次登记被 PARTY_EXISTS 拒绝；"
            "旧设备的公钥、已生效订单与台账均未被动。"
            if registry_reply.get("error") == "PARTY_EXISTS"
            and record["steps"]["old_device_basis"]["public_key_unchanged"]
            and record["steps"]["old_device_basis"]["ledger_unchanged"]
            else "unexpected baseline behaviour"
        )

    with open(record_path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, ensure_ascii=False)
    print(json.dumps(record["steps"]["replacement_attempt"]["registry_reply"],
                     ensure_ascii=False))
    print(record["conclusion"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
