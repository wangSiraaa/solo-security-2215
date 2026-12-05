#!/usr/bin/env python3
"""Generate the staggered-shift borrow record (错峰借用记录).

Usage:
    python3 scripts/run_shift_scenario.py <run-root> <record-json>

Runs fair_exchange.shift_scenarios.run_shift_scenario and writes the JSON
record (evidence, loans, todos, deferred business, outbound log).
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fair_exchange.shift_scenarios import run_shift_scenario


def main() -> int:
    run_root, record_path = sys.argv[1], sys.argv[2]
    rec = run_shift_scenario(run_root)
    with open(record_path, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2, ensure_ascii=False)
    loans = {l["loan_id"]: l for l in rec["outbound_log"]}
    for lid, l in sorted(loans.items()):
        print(f"{lid}: {l['device_id']} -> {l['borrower_shift']} "
              f"out@{l['out_tick']} due@{l['due_tick']} back@{l['return_tick']} "
              f"late={l['late']}")
    print("open todos:", [t["kind"] for t in rec["todos"] if t["status"] == "OPEN"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
