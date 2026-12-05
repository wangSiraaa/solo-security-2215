#!/usr/bin/env python3
"""Acceptance retry (验收): 换设备代次和插座条件重试借机, 顺带复验旧登记.

Usage:
    python3 scripts/acceptance_retry.py <run-root> <output-dir>

Writes:
    <output-dir>/acceptance_retry.json   retry matrix + old-registration re-verify
    <output-dir>/outbound_records.json   实际出库记录, keyed by 领机号
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fair_exchange.shift_scenarios import run_acceptance_retry


def main() -> int:
    run_root, out_dir = sys.argv[1], sys.argv[2]
    os.makedirs(out_dir, exist_ok=True)
    rec = run_acceptance_retry(run_root)

    retry = {k: rec[k] for k in ("swap", "retry_matrix", "return",
                                 "reverify_old_registration", "todos")}
    with open(os.path.join(out_dir, "acceptance_retry.json"), "w",
              encoding="utf-8") as f:
        json.dump(retry, f, indent=2, ensure_ascii=False)

    by_loan = {r["loan_id"]: r for r in rec["outbound_records"]}
    with open(os.path.join(out_dir, "outbound_records.json"), "w",
              encoding="utf-8") as f:
        json.dump(by_loan, f, indent=2, ensure_ascii=False)

    for r in rec["retry_matrix"]:
        print(f"retry {r['device']}: {r['result']}")
    print("reverify:", json.dumps(rec["reverify_old_registration"],
                                  ensure_ascii=False))
    for lid, r in sorted(by_loan.items()):
        print(f"{lid}: {r['device_id']} out@{r['out_tick']} back@"
              f"{r['return_tick']} slip_valid={r['slip_valid']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
