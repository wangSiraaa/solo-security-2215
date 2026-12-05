"""Tests for the spare-device loan desk (备机交接岗 / 器材台)."""

import os
import shutil
import tempfile
import unittest

from fair_exchange.loandesk import (
    LoanDesk, LoanError, handover_terms, sign_handover_confirm,
    sign_service_accept, sign_witness,
)
from fair_exchange.session import Session
from fair_exchange.terminal import Terminal

OLD, NEW = "old-shift", "new-shift"


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fx-loan-")
        self.station = Session(os.path.join(self.root, "station"))
        self.station.add_party("zhan")
        self.station.add_party("dui")
        self.desk = LoanDesk(os.path.join(self.root, "desk"),
                             vault=self.station.vault, advance_beats=(1,))
        self.off_old = Terminal.create("off-old")
        self.off_new = Terminal.create("off-new")
        self.duty = Terminal.create("duty-1")
        self.desk.register_officer("off-old", OLD, "HANDOVER",
                                   self.off_old.public(), tick=0)
        self.desk.register_officer("off-new", NEW, "HANDOVER",
                                   self.off_new.public(), tick=0)
        self.desk.register_officer("duty-1", OLD, "DUTY", self.duty.public(), tick=0)
        self.service = {"service": "equipment-loans", "shifts": [OLD, NEW],
                        "advance_beats": [1], "terms": "return by end of beat"}

    def tearDown(self):
        self.station.close()
        self.desk.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def define_service(self):
        self.desk.define_service(self.service, [
            sign_service_accept(self.off_old, OLD, self.service, tick=0),
            sign_service_accept(self.off_new, NEW, self.service, tick=0),
        ], tick=0)

    def terms(self, hid="H1", task="T1", socket="old-type", gen=1, window=(2, 2)):
        return handover_terms(hid, task, OLD, NEW, socket, gen, list(window))

    def establish(self, hid="H1", task="T1", socket="old-type", gen=1,
                  window=(2, 2), tick=1, advance=True):
        t = self.terms(hid, task, socket, gen, window)
        kw = {}
        if advance:
            kw["witness"] = sign_witness(self.duty, hid, tick=tick)
        return self.desk.establish_handover(
            hid, task, OLD, NEW, required_socket=socket, required_generation=gen,
            beat_window=list(window),
            confirm_out=sign_handover_confirm(self.off_old, OLD, t, tick=tick),
            confirm_in=sign_handover_confirm(self.off_new, NEW, t, tick=tick),
            tick=tick, advance=advance, **kw)


class TestServiceDefinition(Base):
    def test_handovers_need_defined_service(self):
        with self.assertRaises(LoanError) as cm:
            self.establish()
        self.assertEqual(cm.exception.code, "SERVICE_UNDEFINED")

    def test_both_shifts_must_accept(self):
        with self.assertRaises(LoanError) as cm:
            self.desk.define_service(self.service, [
                sign_service_accept(self.off_old, OLD, self.service, tick=0),
            ], tick=0)
        self.assertEqual(cm.exception.code, "SERVICE_ACCEPT_MISSING")

    def test_forged_acceptance_rejected(self):
        fake = Terminal.create("off-new")   # not the registered officer's key
        with self.assertRaises(LoanError) as cm:
            self.desk.define_service(self.service, [
                sign_service_accept(self.off_old, OLD, self.service, tick=0),
                sign_service_accept(fake, NEW, self.service, tick=0),
            ], tick=0)
        self.assertEqual(cm.exception.code, "SERVICE_ACCEPT_INVALID")


class TestHandoverCredential(Base):
    def setUp(self):
        super().setUp()
        self.define_service()

    def test_advance_only_on_beat_one(self):
        with self.assertRaises(LoanError) as cm:
            self.establish(tick=2, advance=True)
        self.assertEqual(cm.exception.code, "ADVANCE_WINDOW_CLOSED")

    def test_advance_needs_duty_witness(self):
        t = self.terms()
        bad_witness = sign_witness(self.off_new, "H1", tick=1)  # not a duty officer
        with self.assertRaises(LoanError) as cm:
            self.desk.establish_handover(
                "H1", "T1", OLD, NEW, required_socket="old-type",
                required_generation=1, beat_window=[2, 2],
                confirm_out=sign_handover_confirm(self.off_old, OLD, t, tick=1),
                confirm_in=sign_handover_confirm(self.off_new, NEW, t, tick=1),
                tick=1, advance=True, witness=bad_witness)
        self.assertEqual(cm.exception.code, "WITNESS_INVALID")

    def test_two_genuine_confirmations_required(self):
        t = self.terms()
        forged = Terminal.create("off-new")
        with self.assertRaises(LoanError) as cm:
            self.desk.establish_handover(
                "H1", "T1", OLD, NEW, required_socket="old-type",
                required_generation=1, beat_window=[2, 2],
                confirm_out=sign_handover_confirm(self.off_old, OLD, t, tick=1),
                confirm_in=sign_handover_confirm(forged, NEW, t, tick=1),
                tick=1)
        self.assertEqual(cm.exception.code, "HANDOVER_CONFIRM_INVALID")

    def test_co_confirm_must_be_at_current_tick(self):
        t = self.terms()
        with self.assertRaises(LoanError) as cm:
            self.desk.establish_handover(
                "H1", "T1", OLD, NEW, required_socket="old-type",
                required_generation=1, beat_window=[2, 2],
                confirm_out=sign_handover_confirm(self.off_old, OLD, t, tick=1),
                confirm_in=sign_handover_confirm(self.off_new, NEW, t, tick=1),
                tick=2)   # confirmations were signed at tick 1
        self.assertEqual(cm.exception.code, "CONFIRM_TICK_MISMATCH")


class TestBorrowReturn(Base):
    def setUp(self):
        super().setUp()
        self.define_service()
        self.desk.add_device("spare-1", "old-type", 1, tick=0)
        self.desk.add_device("spare-nosock", "none", 2, tick=0)

    def test_proper_borrow_consumes_credential_and_reads_back(self):
        self.establish()                       # advance credential from beat 1
        loan = self.desk.borrow("H1", "spare-1", NEW, tick=2)
        self.assertEqual(loan["loan_id"], "L0001")
        self.assertEqual(loan["due_tick"], 2)
        # 消费交接凭证: the same credential cannot be used twice
        with self.assertRaises(LoanError) as cm:
            self.desk.borrow("H1", "spare-1", NEW, tick=2)
        self.assertEqual(cm.exception.code, "HANDOVER_NOT_PENDING")
        # 领机号读回: the desk-signed slip is verified at return
        ret = self.desk.return_device(loan["loan_id"], loan["slip"], tick=2)
        self.assertFalse(ret["late"])
        rec = self.desk.outbound_record("L0001")
        self.assertTrue(rec["slip_valid"])
        self.assertEqual(rec["status"], "RETURNED")
        self.assertEqual((rec["out_tick"], rec["return_tick"]), (2, 2))
        # device is back in stock
        dev = [d for d in self.desk.devices() if d["device_id"] == "spare-1"][0]
        self.assertEqual(dev["status"], "IN_STOCK")

    def test_tampered_slip_does_not_read_back(self):
        self.establish()
        loan = self.desk.borrow("H1", "spare-1", NEW, tick=2)
        bad = {"payload": dict(loan["slip"]["payload"], device_id="spare-2"),
               "sig": loan["slip"]["sig"]}
        with self.assertRaises(LoanError) as cm:
            self.desk.return_device(loan["loan_id"], bad, tick=2)
        self.assertEqual(cm.exception.code, "SLIP_MISMATCH")

    def test_beat_window_enforced(self):
        self.establish(window=(3, 4))
        with self.assertRaises(LoanError) as cm:
            self.desk.borrow("H1", "spare-1", NEW, tick=2)
        self.assertEqual(cm.exception.code, "OUTSIDE_BEAT_WINDOW")

    def test_generation_mismatch_device_cannot_substitute(self):
        self.desk.add_device("spare-g2", "old-type", 2, tick=0)
        self.establish(gen=2)                  # task needs generation 2
        with self.assertRaises(LoanError) as cm:
            self.desk.borrow("H1", "spare-1", NEW, tick=2)   # spare-1 is gen 1
        self.assertEqual(cm.exception.code, "GENERATION_MISMATCH")
        kinds = [t["kind"] for t in self.desk.open_todos()]
        self.assertIn("SUBSTITUTION_REFUSED", kinds)

    def test_socket_mismatch_stops_lending_with_queryable_todo(self):
        self.establish(gen=2, socket="new-type")
        with self.assertRaises(LoanError) as cm:
            self.desk.borrow("H1", "spare-nosock", NEW, tick=2)
        self.assertEqual(cm.exception.code, "SOCKET_MISMATCH")
        todos = [t for t in self.desk.open_todos() if t["kind"] == "LENDING_STOPPED"]
        self.assertEqual(len(todos), 1)
        self.assertEqual(todos[0]["detail"]["device_id"], "spare-nosock")
        # nothing was lent
        self.assertEqual(self.desk.outbound_log(), [])

    def test_cancel_scoped_restore_same_record(self):
        self.establish(hid="H1", task="T1")
        self.establish(hid="H2", task="T2")
        self.desk.cancel_handover("H1", tick=2, reason="只撤这一项")
        # the other handover is untouched
        h2_loan = self.desk.borrow("H2", "spare-1", NEW, tick=2)
        self.assertEqual(h2_loan["task_id"], "T2")
        self.desk.return_device(h2_loan["loan_id"], h2_loan["slip"], tick=2)
        # the cancelled one refuses
        with self.assertRaises(LoanError) as cm:
            self.desk.borrow("H1", "spare-1", NEW, tick=2)
        self.assertEqual(cm.exception.code, "HANDOVER_NOT_PENDING")
        # restore the same record and borrow again
        self.desk.restore_handover("H1", tick=2)
        loan = self.desk.borrow("H1", "spare-1", NEW, tick=2)
        self.assertEqual(loan["handover_id"], "H1")
        # the cancellation todo is closed, history kept
        todos = {t["kind"]: t["status"] for t in self.desk.all_todos()}
        self.assertEqual(todos["HANDOVER_CANCELLED"], "CLOSED")

    def test_reservation_conflict_and_consume(self):
        self.desk.reserve(OLD, "old-type", for_beat=2, tick=0)   # 别人约了同一拍
        self.establish()
        with self.assertRaises(LoanError) as cm:
            self.desk.borrow("H1", "spare-1", NEW, tick=2)
        self.assertEqual(cm.exception.code, "RESERVED_CONFLICT")
        # the reserving shift itself borrows and consumes the reservation
        t = handover_terms("H3", "T3", NEW, OLD, "old-type", 1, [2, 2])
        self.desk.establish_handover(
            "H3", "T3", NEW, OLD, required_socket="old-type", required_generation=1,
            beat_window=[2, 2],
            confirm_out=sign_handover_confirm(self.off_new, NEW, t, tick=2),
            confirm_in=sign_handover_confirm(self.off_old, OLD, t, tick=2),
            tick=2)
        loan = self.desk.borrow("H3", "spare-1", OLD, tick=2)
        self.assertEqual(loan["borrower_shift"], OLD)


class TestEvidence(Base):
    def test_evidence_cites_history_confirmations_and_duties(self):
        self.define_service()
        self.desk.add_device("spare-1", "old-type", 1, tick=0)
        # an effective order whose open is still outstanding (旧订单的最后职责)
        self.station.open_order("old-order", "zhan", "dui", retention_ticks=30, tick=0)
        self.station.deposit("old-order", "zhan", b"zhan v1", tick=1)
        self.station.deposit("old-order", "dui", b"dui v1", tick=1)
        self.station.confirm("old-order", "zhan", tick=1)
        self.station.confirm("old-order", "dui", tick=1)
        self.station.swap_terminal("zhan", tick=1)   # 换机历史
        self.establish()
        ev = self.desk.handover_evidence("H1", party="zhan", order_id="old-order")
        self.assertTrue(ev["confirmations"]["out"]["valid"])
        self.assertTrue(ev["confirmations"]["in"]["valid"])
        self.assertEqual([e["event"] for e in ev["swap_history"]],
                         ["TERMINAL_REGISTERED", "TERMINAL_SWAPPED"])
        duties = ev["unfinished_original_duties"]
        self.assertEqual(len(duties), 1)
        self.assertEqual(duties[0]["required_generation"], 1)
        row = [m for m in ev["device_task_matrix"] if m["device_id"] == "spare-1"][0]
        self.assertTrue(row["can_take_task"])
        # once the old terminal opens the order, the duty disappears
        self.station.claim_and_open("old-order", "zhan", tick=3, generation=1)
        ev2 = self.desk.handover_evidence("H1", party="zhan", order_id="old-order")
        self.assertEqual(ev2["unfinished_original_duties"], [])


class TestRestart(Base):
    def test_desk_state_survives_reopen(self):
        self.define_service()
        self.desk.add_device("spare-1", "old-type", 1, tick=0)
        self.establish()
        loan = self.desk.borrow("H1", "spare-1", NEW, tick=2)
        self.desk.close()
        self.desk = LoanDesk(os.path.join(self.root, "desk"),
                             vault=self.station.vault, advance_beats=(1,))
        rec = self.desk.outbound_record(loan["loan_id"])
        self.assertEqual(rec["status"], "OUT")
        ret = self.desk.return_device(loan["loan_id"], loan["slip"], tick=2)
        self.assertFalse(ret["late"])


class TestShiftScenario(Base):
    def test_end_to_end_staggered_schedule(self):
        from fair_exchange.shift_scenarios import run_shift_scenario
        rec = run_shift_scenario(os.path.join(self.root, "run"))
        # 实际领还时刻
        loans = {l["loan_id"]: l for l in rec["outbound_log"]}
        self.assertEqual((loans["L0001"]["out_tick"], loans["L0001"]["return_tick"]),
                         (2, 2))
        self.assertFalse(any(l["late"] for l in loans.values()))
        # 原端责任: old-order finished by the gen-1 terminal at beat 3
        duty = rec["staggered"]["old_terminal_duty"]
        self.assertEqual(duty["finished_at"], 3)
        self.assertEqual(duty["new_registration_verdict"],
                         "REJECTED:BAD_RECEIPT_SIGNATURE")
        # 被推迟的业务
        biz = {b["id"]: b["state"] for b in rec["deferred_business"]}
        self.assertEqual(biz["cal-1"], "DONE")            # 次班补办完成
        self.assertEqual(biz["sample-1"], "DEFERRED")     # 改约下一班
        # 可查待办
        kinds = {t["kind"] for t in rec["todos"]}
        self.assertIn("LENDING_STOPPED", kinds)
        self.assertIn("SUBSTITUTION_REFUSED", kinds)
        # 订单代次
        self.assertEqual(rec["orders"]["old-order"]["a_gen"], 1)
        self.assertEqual(rec["orders"]["new-order"]["a_gen"], 2)


if __name__ == "__main__":
    unittest.main()
