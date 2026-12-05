"""Tests for the evidenced terminal-replacement entry point (有据的换机入口).

The compatibility contract:

* a swap needs evidence -- the old terminal authorises, the new key proves
  control, and the request is stored;
* orders bind the terminal generation that was current when they were opened
  (原生效订单需要的终端代次);
* already-paired originals are still finished by the originally authorised
  terminal (已成对交收的原版仍可由原来获准的终端办完);
* orders registered after the swap bind the new generation and must not be
  misread as the old device (登记了新机的订单不能误当成原机来读).
"""

import os
import shutil
import tempfile
import unittest

from fair_exchange.crypto import key_digest
from fair_exchange.session import Session
from fair_exchange.terminal import Terminal
from fair_exchange.vault import EFFECTIVE, VaultError


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fx-swap-")
        self.s = Session(self.root)
        self.zhan = self.s.add_party("zhan")     # 旧平板
        self.dui = self.s.add_party("dui")

    def tearDown(self):
        self.s.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def settle_old_order(self):
        """An order opened and settled *before* the swap (gen 1)."""
        self.s.open_order("old-order", "zhan", "dui", retention_ticks=30, tick=0)
        self.s.deposit("old-order", "zhan", b"zhan original (old tablet)", tick=1)
        self.s.deposit("old-order", "dui", b"dui original", tick=1)
        self.s.confirm("old-order", "zhan", tick=1)
        self.s.confirm("old-order", "dui", tick=1)
        assert self.s.status("old-order")["state"] == EFFECTIVE

    def swap(self, tick=2):
        return self.s.swap_terminal("zhan", tick=tick)


class TestSwapEvidence(Base):
    def test_unknown_identity_cannot_swap(self):
        t = Terminal.create("ghost")
        req = t.make_swap_request(Terminal.create("ghost"), request_tick=1)
        with self.assertRaises(VaultError) as cm:
            self.s.vault.swap_terminal("ghost", t.public(), req, tick=1)
        self.assertEqual(cm.exception.code, "NO_PARTY")

    def test_swap_needs_old_terminal_authorisation(self):
        new_t = Terminal.create("zhan")
        # request signed only by the *new* key, never by the old terminal
        forged = {"payload": {
            "kind": "TERMINAL_SWAP", "party": "zhan",
            "new_public_key": new_t.public(),
            "new_key_digest": key_digest(new_t.public()), "request_tick": 1},
            "sig": "00" * 128, "new_key_sig": "00" * 128}
        with self.assertRaises(VaultError) as cm:
            self.s.vault.swap_terminal("zhan", new_t.public(), forged, tick=1)
        self.assertEqual(cm.exception.code, "BAD_SWAP_SIGNATURE")
        # and the registry still shows generation 1
        self.assertEqual(self.s.vault.terminal_history("zhan")["current_generation"], 1)

    def test_swap_needs_new_key_proof_of_control(self):
        old_t = self.s.party("zhan")
        new_t = Terminal.create("zhan")
        req = old_t.make_swap_request(new_t, request_tick=1)
        req["new_key_sig"] = "00" * 128   # break the new key's co-signature
        with self.assertRaises(VaultError) as cm:
            self.s.vault.swap_terminal("zhan", new_t.public(), req, tick=1)
        self.assertEqual(cm.exception.code, "BAD_SWAP_SIGNATURE")

    def test_same_key_is_not_a_replacement(self):
        old_t = self.s.party("zhan")
        clone = Terminal("zhan", dict(old_t.key))
        req = old_t.make_swap_request(clone, request_tick=1)
        with self.assertRaises(VaultError) as cm:
            self.s.vault.swap_terminal("zhan", clone.public(), req, tick=1)
        self.assertEqual(cm.exception.code, "SAME_KEY")

    def test_swap_records_history_and_evidence(self):
        old_pub = self.s.public_key("zhan")
        rec = self.swap(tick=2)
        self.assertEqual((rec["old_generation"], rec["new_generation"]), (1, 2))
        hist = self.s.vault.terminal_history("zhan")
        self.assertEqual(hist["current_generation"], 2)
        gens = {g["generation"]: g for g in hist["generations"]}
        self.assertEqual(gens[1]["key_digest"], key_digest(old_pub))
        self.assertEqual(gens[1]["retired_tick"], 2)          # 旧机退役有记录
        self.assertIsNone(gens[1]["evidence"])
        self.assertEqual(gens[2]["registered_tick"], 2)
        # 有据: the stored evidence is the signed swap request
        ev = gens[2]["evidence"]
        self.assertEqual(ev["payload"]["kind"], "TERMINAL_SWAP")
        self.assertEqual(ev["payload"]["new_key_digest"], gens[2]["key_digest"])
        events = [e["event"] for e in hist["events"]]
        self.assertEqual(events, ["TERMINAL_REGISTERED", "TERMINAL_SWAPPED"])
        # the current registration now returns the new key
        self.assertNotEqual(self.s.public_key("zhan"), old_pub)
        self.assertEqual(self.s.public_key("zhan", generation=1), old_pub)


class TestGenerationBinding(Base):
    def test_effective_order_finished_by_original_terminal(self):
        """已成对交收的原版仍可由原来获准的终端办完."""
        self.settle_old_order()
        self.swap(tick=2)
        st = self.s.status("old-order")
        self.assertEqual(st["a_gen"], 1)   # 原生效订单需要的终端代次
        # the *old* (retired, generation-1) terminal claims and opens
        rec = self.s.claim_and_open("old-order", "zhan", tick=3, generation=1)
        self.assertEqual(rec["plaintext"], b"dui original")
        opens = self.s.vault.opens("old-order")
        self.assertEqual(len(opens), 1)
        self.assertEqual(opens[0]["party"], "zhan")

    def test_new_terminal_cannot_report_on_old_order(self):
        self.settle_old_order()
        self.swap(tick=2)
        tok = self.s.claim_token("old-order", "zhan")
        # the new tablet (gen 2) signs a receipt for the gen-1 order
        with self.assertRaises(VaultError) as cm:
            self.s.record_read("old-order", "zhan", tok["id"], tok["read_ver"],
                               tok["read_digest"], b"dui original", tick=3,
                               generation=2)
        self.assertEqual(cm.exception.code, "BAD_RECEIPT_SIGNATURE")
        self.assertEqual(self.s.vault.opens("old-order"), [])

    def test_new_order_binds_new_generation(self):
        self.swap(tick=2)
        self.s.open_order("new-order", "zhan", "dui", retention_ticks=30, tick=3)
        st = self.s.status("new-order")
        self.assertEqual(st["a_gen"], 2)   # 新端接收范围
        self.s.deposit("new-order", "zhan", b"zhan original (new tablet)", tick=4)
        self.s.deposit("new-order", "dui", b"dui original v2", tick=4)
        self.s.confirm("new-order", "zhan", tick=4)   # signed by gen-2 terminal
        self.s.confirm("new-order", "dui", tick=4)
        self.assertEqual(self.s.status("new-order")["state"], EFFECTIVE)
        rec = self.s.claim_and_open("new-order", "zhan", tick=5)
        self.assertEqual(rec["plaintext"], b"dui original v2")

    def test_old_terminal_cannot_speak_for_new_order(self):
        """登记了新机的订单不能误当成原机来读."""
        self.swap(tick=2)
        self.s.open_order("new-order", "zhan", "dui", retention_ticks=30, tick=3)
        self.s.deposit("new-order", "zhan", b"zhan original (new tablet)", tick=4)
        self.s.deposit("new-order", "dui", b"dui original v2", tick=4)
        # the retired gen-1 terminal tries to confirm the new order
        old_t = self.s.party("zhan", generation=1)
        st = self.s.status("new-order")
        va, vb = st["a_version"], st["b_version"]
        signed = old_t.make_auth("CONFIRMATION", "new-order", "dui",
                                 va["id"], vb["id"], va["digest"], vb["digest"])
        with self.assertRaises(VaultError) as cm:
            self.s.vault.submit_auth("new-order", "zhan", signed, tick=4)
        self.assertEqual(cm.exception.code, "BAD_SIGNATURE")
        # and a gen-1 receipt is not accepted for the new order either
        self.s.confirm("new-order", "zhan", tick=4)
        self.s.confirm("new-order", "dui", tick=4)
        tok = self.s.claim_token("new-order", "zhan")
        with self.assertRaises(VaultError) as cm:
            self.s.record_read("new-order", "zhan", tok["id"], tok["read_ver"],
                               tok["read_digest"], b"dui original v2", tick=5,
                               generation=1)
        self.assertEqual(cm.exception.code, "BAD_RECEIPT_SIGNATURE")

    def test_pending_order_spans_swap_with_bound_generation(self):
        """An order opened before the swap keeps generation 1 even for deposits
        and confirmations that happen after the swap."""
        self.s.open_order("span", "zhan", "dui", retention_ticks=30, tick=0)
        self.s.deposit("span", "zhan", b"zhan v1", tick=1)
        self.swap(tick=2)
        # deposit after the swap: sealed to the recipient's *order* generation
        self.s.deposit("span", "dui", b"dui v1", tick=3)
        self.s.confirm("span", "zhan", tick=3)    # session uses gen-1 terminal
        self.s.confirm("span", "dui", tick=3)
        self.assertEqual(self.s.status("span")["state"], EFFECTIVE)
        rec = self.s.claim_and_open("span", "zhan", tick=4, generation=1)
        self.assertEqual(rec["plaintext"], b"dui v1")

    def test_swap_does_not_touch_old_order_basis(self):
        """换机不动旧订单的依据: versions, tokens and ledger of the effective
        order are exactly as before the swap."""
        self.settle_old_order()
        before_status = self.s.status("old-order")
        before_ledger = self.s.ledger("old-order")
        self.swap(tick=2)
        after_status = self.s.status("old-order")
        after_ledger = self.s.ledger("old-order")
        for key in ("state", "effective_tick", "retained_until", "tokens",
                    "a_version", "b_version"):
            self.assertEqual(before_status[key], after_status[key], key)
        self.assertEqual(before_ledger, after_ledger)

    def test_swap_survives_restart(self):
        self.settle_old_order()
        self.swap(tick=2)
        self.s.close()
        self.s = Session(self.root)   # reopen from disk
        hist = self.s.vault.terminal_history("zhan")
        self.assertEqual(hist["current_generation"], 2)
        rec = self.s.claim_and_open("old-order", "zhan", tick=3, generation=1)
        self.assertEqual(rec["plaintext"], b"dui original")


if __name__ == "__main__":
    unittest.main()
