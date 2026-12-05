"""Shift-scheduled borrow replays (错峰借用) on top of the loan desk + vault.

Timeline (拍 = tick):

* 启用前 (tick 0) -- the site defines one loan service, both shifts accept it;
  stock, the next shift's reservation, and the accepted businesses are recorded.
* 第 1 拍 -- the old terminal and the new shift's authorised handover officer
  are both on site; the only beat an *advance* confirmation can be made.  The
  single duty officer witnesses it, so the accepted calibration cannot finish
  this beat and is deferred (校准方同意次班补办).  The old terminal finishes
  its electronic pairing and the identity swaps to the new tablet.
* 第 2 拍 -- old terminal offline; the new shift borrows the *only* spare with
  the advance credential and must return it by end of beat.  The new shift's
  sample would need a new-socket machine this beat; none exists, so the sample
  is rebooked to the next shift.
* 第 3 拍 -- the old terminal finishes its original work with the *original*
  machine; neither the spare nor the new registration can take it.
* 第 4 拍 -- both ends co-present again: a co-confirmed borrow consumes the
  next shift's reservation; the deferred calibration is made up.
* 第 5 拍 -- one properly-adapted authorised borrow; then exactly one task
  handover of the new device is cancelled (the spare cannot substitute), the
  same record is restored, and a stock machine without the required socket
  stops the lending, leaving a queryable todo.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

from .loandesk import (LoanDesk, LoanError, sign_handover_confirm,
                       sign_service_accept, sign_witness)
from .session import Session
from .terminal import Terminal
from .vault import VaultError

OLD_SHIFT = "old-shift"
NEW_SHIFT = "new-shift"


def _officers() -> Dict[str, Terminal]:
    return {
        "off-old": Terminal.create("off-old"),
        "off-new": Terminal.create("off-new"),
        "duty-1": Terminal.create("duty-1"),
    }


def _setup(root: str):
    s = Session(os.path.join(root, "station"))
    zhan_old = s.add_party("zhan")          # 旧平板
    s.add_party("dui")                      # 对方
    s.open_order("old-order", "zhan", "dui", retention_ticks=30, tick=0)

    officers = _officers()
    desk = LoanDesk(os.path.join(root, "desk"), vault=s.vault, advance_beats=(1,))
    desk.register_officer("off-old", OLD_SHIFT, "HANDOVER",
                          officers["off-old"].public(), tick=0)
    desk.register_officer("off-new", NEW_SHIFT, "HANDOVER",
                          officers["off-new"].public(), tick=0)
    desk.register_officer("duty-1", OLD_SHIFT, "DUTY",
                          officers["duty-1"].public(), tick=0)
    service = {"service": "equipment-loans", "shifts": [OLD_SHIFT, NEW_SHIFT],
               "advance_beats": [1],
               "terms": "one spare; return by end of the borrow beat"}
    accepts = [
        sign_service_accept(officers["off-old"], OLD_SHIFT, service, tick=0),
        sign_service_accept(officers["off-new"], NEW_SHIFT, service, tick=0),
    ]
    desk.define_service(service, accepts, tick=0)
    desk.add_device("spare-1", socket="old-type", generation=1, tick=0)   # 仅此一台
    desk.add_device("spare-nosock", socket="none", generation=2, tick=0)  # 无规定插座
    desk.reserve(NEW_SHIFT, socket="old-type", for_beat=4, tick=0)        # 下一班预约
    desk.accept_business("cal-1", "CALIBRATION", owner="duty-1", tick=0,
                         detail="已受理校准")
    desk.accept_business("sample-1", "SAMPLE_VALIDATION", owner=NEW_SHIFT, tick=0,
                         detail="新班试样同日交验")
    return s, desk, officers, service


def run_shift_scenario(root: str) -> Dict[str, Any]:
    s, desk, officers, service = _setup(root)
    beats: Dict[int, list] = {i: [] for i in range(6)}

    def note(beat: int, msg: str) -> None:
        beats[beat].append(msg)

    # -- 第 1 拍: 旧端完成电子对件; 换机; 提前确认(唯一机会); 校准被推迟 --------
    s.deposit("old-order", "zhan", b"station original (old tablet)", tick=1)
    s.deposit("old-order", "dui", b"counterparty original", tick=1)
    s.confirm("old-order", "zhan", tick=1)
    s.confirm("old-order", "dui", tick=1)
    note(1, "旧端正常完成电子对件: old-order EFFECTIVE")
    swap_rec = s.swap_terminal("zhan", tick=1)
    note(1, "同一登记身份换机: zhan gen1 -> gen2 (有据)")

    terms1 = ("H-fetch", "T-fetch", OLD_SHIFT, NEW_SHIFT, "old-type", 1, [2, 2])
    h_fetch = desk.establish_handover(
        "H-fetch", "T-fetch", OLD_SHIFT, NEW_SHIFT,
        required_socket="old-type", required_generation=1, beat_window=[2, 2],
        confirm_out=sign_handover_confirm(officers["off-old"], OLD_SHIFT,
                                          _terms(terms1), tick=1),
        confirm_in=sign_handover_confirm(officers["off-new"], NEW_SHIFT,
                                         _terms(terms1), tick=1),
        tick=1, advance=True,
        witness=sign_witness(officers["duty-1"], "H-fetch", tick=1))
    note(1, "提前办确认: H-fetch (仅限第 1 拍, 值班员见证)")
    # 值班员被派去提前确认 -> 本拍不能完成已受理校准 -> 校准方同意次班补办
    desk.defer_business("cal-1", deferred_to="next-shift", tick=1,
                        reason="唯一值班员被派去提前确认, 本拍不能完成校准; "
                               "校准方同意次班补办")
    note(1, "cal-1 校准推迟到次班")

    # -- 第 2 拍: 旧端离线; 新班借还仅此一台的替用机; 试样改约 -----------------
    note(2, "旧端离线, 新班在场")
    s.open_order("new-order", "zhan", "dui", retention_ticks=30, tick=2)
    s.deposit("new-order", "zhan", b"station original (new tablet)", tick=2)
    s.deposit("new-order", "dui", b"counterparty original v2", tick=2)
    s.confirm("new-order", "zhan", tick=2)
    s.confirm("new-order", "dui", tick=2)
    note(2, "新端接收范围: new-order 绑定 gen2 并 EFFECTIVE")

    evidence = desk.handover_evidence("H-fetch", party="zhan", order_id="old-order")
    loan1 = desk.borrow("H-fetch", "spare-1", NEW_SHIFT, tick=2)   # 消费交接凭证
    note(2, f"借出 spare-1, 领机号 {loan1['loan_id']}, 拍末须还 (due={loan1['due_tick']})")
    # 新班试样须借第 2 拍的新口型机 -> 库存没有 -> 试样方接受改约到下一班
    desk.defer_business("sample-1", deferred_to="next-shift", tick=2,
                        reason="第 2 拍无新口型机可借, 赶不上同日交验; 试样方接受改约")
    note(2, "sample-1 试样改约到下一班")
    ret1 = desk.return_device(loan1["loan_id"], loan1["slip"], tick=2)  # 拍末归还
    note(2, f"还机 {ret1['loan_id']} @2 (读回领机号, late={ret1['late']})")

    # -- 第 3 拍: 旧端靠原机结原活 ---------------------------------------------
    opened_old = s.claim_and_open("old-order", "zhan", tick=3, generation=1)
    note(3, "旧端第 3 拍靠原机结原活: old-order 由 gen1 终端开封")
    tok = s.claim_token("old-order", "zhan")
    try:  # 新机籍不能接它
        s.record_read("old-order", "zhan", tok["id"], tok["read_ver"],
                      tok["read_digest"], b"counterparty original", tick=3,
                      generation=2)
        new_reg_verdict = "ACCEPTED (unexpected)"
    except VaultError as e:
        new_reg_verdict = f"REJECTED:{e.code}"
    note(3, f"新机籍(gen2)代读旧单 -> {new_reg_verdict}; 备机无 zhan 私钥, 也不能接")

    # -- 第 4 拍: 两端共同到场; 共同确认再借; 补办校准 ---------------------------
    terms2 = ("H-fetch2", "T-fetch-2", OLD_SHIFT, NEW_SHIFT, "old-type", 1, [4, 4])
    desk.establish_handover(
        "H-fetch2", "T-fetch-2", OLD_SHIFT, NEW_SHIFT,
        required_socket="old-type", required_generation=1, beat_window=[4, 4],
        confirm_out=sign_handover_confirm(officers["off-old"], OLD_SHIFT,
                                          _terms(terms2), tick=4),
        confirm_in=sign_handover_confirm(officers["off-new"], NEW_SHIFT,
                                         _terms(terms2), tick=4),
        tick=4)                                   # 实际借机时共同确认
    loan2 = desk.borrow("H-fetch2", "spare-1", NEW_SHIFT, tick=4)   # 消耗下一班预约
    ret2 = desk.return_device(loan2["loan_id"], loan2["slip"], tick=4)
    desk.complete_business("cal-1", tick=4)       # 次班补办
    note(4, f"共同确认再借 {loan2['loan_id']} (消耗预约), 拍内归还; cal-1 次班补办完成")

    # -- 第 5 拍: 正适配借用; 撤一项/不能代做/恢复/无插座停止出借 -----------------
    terms3 = ("H-inspect", "T-inspect", OLD_SHIFT, NEW_SHIFT, "old-type", 1, [5, 6])
    desk.establish_handover(
        "H-inspect", "T-inspect", OLD_SHIFT, NEW_SHIFT,
        required_socket="old-type", required_generation=1, beat_window=[5, 6],
        confirm_out=sign_handover_confirm(officers["off-old"], OLD_SHIFT,
                                          _terms(terms3), tick=5),
        confirm_in=sign_handover_confirm(officers["off-new"], NEW_SHIFT,
                                         _terms(terms3), tick=5),
        tick=5)
    loan3 = desk.borrow("H-inspect", "spare-1", NEW_SHIFT, tick=5)  # 正适配且已授权
    ret3 = desk.return_device(loan3["loan_id"], loan3["slip"], tick=5)
    note(5, f"正适配且已授权的借用 {loan3['loan_id']}, 拍内归还")

    terms4 = ("H-new", "T-new", OLD_SHIFT, NEW_SHIFT, "new-type", 2, [5, 6])
    desk.establish_handover(
        "H-new", "T-new", OLD_SHIFT, NEW_SHIFT,
        required_socket="new-type", required_generation=2, beat_window=[5, 6],
        confirm_out=sign_handover_confirm(officers["off-old"], OLD_SHIFT,
                                          _terms(terms4), tick=5),
        confirm_in=sign_handover_confirm(officers["off-new"], NEW_SHIFT,
                                         _terms(terms4), tick=5),
        tick=5)
    desk.cancel_handover("H-new", tick=5, reason="只撤新设备的这一项任务交接")
    note(5, "只撤 H-new 一项任务交接")
    try:  # 交接已撤: 该机不能代做 (没有有效交接凭证)
        desk.borrow("H-new", "spare-1", NEW_SHIFT, tick=5)
        cancelled_verdict = "LENT (unexpected)"
    except LoanError as e:
        cancelled_verdict = f"REJECTED:{e.code}"
    note(5, f"交接已撤, spare-1 代做 T-new -> {cancelled_verdict}")
    desk.restore_handover("H-new", tick=5)        # 恢复同样的接班记录
    note(5, "恢复同样的接班记录 H-new")
    try:  # 该机不能代做: spare-1 是 gen1, T-new 要 gen2
        desk.borrow("H-new", "spare-1", NEW_SHIFT, tick=5)
        sub_verdict = "LENT (unexpected)"
    except LoanError as e:
        sub_verdict = f"REJECTED:{e.code}"
    note(5, f"恢复后 spare-1(gen1) 代做 T-new(gen2) -> {sub_verdict}")
    try:  # 没有规定插座的库存机 -> 停止出借并保留可查待办
        desk.borrow("H-new", "spare-nosock", NEW_SHIFT, tick=5)
        stop_verdict = "LENT (unexpected)"
    except LoanError as e:
        stop_verdict = f"REJECTED:{e.code}"
    note(5, f"spare-nosock(无规定插座) 借 T-new -> {stop_verdict}; 停止出借")

    rec = {
        "service_definition": service,
        "beats": [{"beat": b, "events": ev} for b, ev in sorted(beats.items()) if ev],
        "swap": swap_rec,
        "orders": {
            "old-order": {"state": s.status("old-order")["state"],
                          "a_gen": s.status("old-order")["a_gen"],
                          "opened_by_gen1_at": opened_old["tick"]},
            "new-order": {"state": s.status("new-order")["state"],
                          "a_gen": s.status("new-order")["a_gen"]},
        },
        "normal_borrows": [desk.outbound_record(x["loan_id"])
                           for x in (loan1, loan2, loan3)],
        "staggered": {
            "advance_confirmation": h_fetch,
            "old_terminal_duty": {
                "order_id": "old-order", "finished_by": "zhan gen-1 terminal",
                "finished_at": 3, "new_registration_verdict": new_reg_verdict,
                "spare_verdict": "备机无 zhan 私钥, 结构上不能接",
            },
            "returns": [{"loan_id": ret1["loan_id"], "return_tick": ret1["return_tick"],
                         "late": ret1["late"]},
                        {"loan_id": ret2["loan_id"], "return_tick": ret2["return_tick"],
                         "late": ret2["late"]}],
        },
        "cancel_restore_stop": {
            "cancelled": "H-new", "cancelled_verdict": cancelled_verdict,
            "restored": "H-new", "substitution_verdict": sub_verdict,
            "stop_verdict": stop_verdict,
        },
        "evidence_at_beat2": evidence,
        "deferred_business": [b for b in desk.businesses() if b["state"] != "ACCEPTED"],
        "todos": desk.all_todos(),
        "outbound_log": desk.outbound_log(),
    }
    s.close()
    desk.close()
    return rec


def _terms(t):
    from .loandesk import handover_terms
    return handover_terms(t[0], t[1], t[2], t[3], t[4], t[5], t[6])


# ---------------------------------------------------------------------------
# acceptance retry (验收目录): 换设备代次和插座条件重试借机, 顺带复验旧登记
# ---------------------------------------------------------------------------

def run_acceptance_retry(root: str) -> Dict[str, Any]:
    s = Session(os.path.join(root, "station"))
    old_terminal = s.add_party("zhan")
    old_pub_digest = None
    from .crypto import key_digest
    old_pub_digest = key_digest(old_terminal.public())
    s.add_party("dui")
    s.open_order("old-order", "zhan", "dui", retention_ticks=30, tick=0)
    s.deposit("old-order", "zhan", b"station original (old tablet)", tick=1)
    s.deposit("old-order", "dui", b"counterparty original", tick=1)
    s.confirm("old-order", "zhan", tick=1)
    s.confirm("old-order", "dui", tick=1)
    swap_rec = s.swap_terminal("zhan", tick=1)

    officers = _officers()
    desk = LoanDesk(os.path.join(root, "desk"), vault=s.vault, advance_beats=(1,))
    desk.register_officer("off-old", OLD_SHIFT, "HANDOVER",
                          officers["off-old"].public(), tick=0)
    desk.register_officer("off-new", NEW_SHIFT, "HANDOVER",
                          officers["off-new"].public(), tick=0)
    service = {"service": "equipment-loans", "shifts": [OLD_SHIFT, NEW_SHIFT],
               "advance_beats": [1], "terms": "acceptance retry"}
    desk.define_service(service, [
        sign_service_accept(officers["off-old"], OLD_SHIFT, service, tick=0),
        sign_service_accept(officers["off-new"], NEW_SHIFT, service, tick=0),
    ], tick=0)
    desk.add_device("spare-1", socket="old-type", generation=1, tick=0)
    desk.add_device("spare-g2", socket="old-type", generation=2, tick=0)
    desk.add_device("spare-nosock", socket="none", generation=1, tick=0)

    terms = ("H-acc", "T-acc", OLD_SHIFT, NEW_SHIFT, "old-type", 1, [2, 6])
    desk.establish_handover(
        "H-acc", "T-acc", OLD_SHIFT, NEW_SHIFT,
        required_socket="old-type", required_generation=1, beat_window=[2, 6],
        confirm_out=sign_handover_confirm(officers["off-old"], OLD_SHIFT,
                                          _terms(terms), tick=2),
        confirm_in=sign_handover_confirm(officers["off-new"], NEW_SHIFT,
                                         _terms(terms), tick=2),
        tick=2)

    retries = []
    loan = None
    for device, expect in (("spare-g2", "GENERATION_MISMATCH"),      # 换代次
                           ("spare-nosock", "SOCKET_MISMATCH"),      # 换插座
                           ("spare-1", "OK")):                       # 条件相合
        try:
            loan = desk.borrow("H-acc", device, NEW_SHIFT, tick=2)
            retries.append({"device": device, "result": "LENT",
                            "loan_id": loan["loan_id"], "expected": expect})
        except LoanError as e:
            retries.append({"device": device, "result": f"REJECTED:{e.code}",
                            "expected": expect})
    ret = desk.return_device(loan["loan_id"], loan["slip"], tick=3)

    # 顺带复验旧登记
    hist = s.vault.terminal_history("zhan")
    gen1 = [g for g in hist["generations"] if g["generation"] == 1][0]
    opened = s.claim_and_open("old-order", "zhan", tick=3, generation=1)
    tok = s.claim_token("old-order", "zhan")
    try:
        s.record_read("old-order", "zhan", tok["id"], tok["read_ver"],
                      tok["read_digest"], b"counterparty original", tick=3,
                      generation=2)
        gen2_verdict = "ACCEPTED (unexpected)"
    except VaultError as e:
        gen2_verdict = f"REJECTED:{e.code}"
    reverify = {
        "gen1_key_digest_matches_old_terminal": gen1["key_digest"] == old_pub_digest,
        "gen1_retired_tick": gen1["retired_tick"],
        "current_generation": hist["current_generation"],
        "old_order_opened_by_gen1": opened["plaintext"].decode(),
        "gen2_receipt_on_old_order": gen2_verdict,
    }
    rec = {
        "swap": swap_rec,
        "retry_matrix": retries,
        "return": ret,
        "reverify_old_registration": reverify,
        "outbound_records": desk.outbound_log(),
        "todos": desk.all_todos(),
    }
    s.close()
    desk.close()
    return rec


if __name__ == "__main__":
    import tempfile
    base = tempfile.mkdtemp(prefix="shift-")
    print(json.dumps(run_shift_scenario(os.path.join(base, "run")),
                     indent=2, ensure_ascii=False))
