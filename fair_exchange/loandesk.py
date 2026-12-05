"""Spare-device loan desk (器材台 / 备机交接岗) for the test station.

The desk lends temporary substitute tablets (备机) to on-site testers, under
the same logical *tick* clock as the fair-exchange vault:

* the **service is defined before activation** and both shifts accept it
  (`define_service` -- 两班都接受站点在启用前定好同一套借机服务);
* a **handover credential** (交接凭证 / 接班记录) is the restricted basis for a
  borrow: it names exactly one task segment, the required socket
  (插座) and device generation (代次), and a beat window.  It needs **two
  genuine on-duty confirmations** -- one signed by each shift's registered
  handover officer.  It can be pre-established as an *advance* confirmation
  (only on the configured advance beats, witnessed by a duty officer), or
  co-confirmed on the spot at borrow time (可用事先成立的受限交接依据，或在实际
  借机时共同确认);
* a borrow **consumes** the credential, picks a stock device whose socket and
  generation match, and issues a **checkout number** (领机号) with a
  desk-signed slip that is read back when the device is returned;
* a stock machine without the required socket **stops the lending**
  (停止出借) and leaves a queryable todo (可查待办); a cancelled handover
  blocks its task until the same record is restored;
* the desk keeps **outbound records** (出库记录) queryable by checkout number,
  and can cite the vault's swap history plus an order's unfinished duty as
  evidence for which device may take which task segment.

State lives in a single SQLite file plus the desk's own signing key, so the
desk restarts cleanly.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

from .crypto import canonical_json, key_digest, sha256_hex, verify_payload
from .terminal import Terminal

# officer roles
ROLE_HANDOVER = "HANDOVER"   # 获准交接员
ROLE_DUTY = "DUTY"           # 值班员 (witness)

# business kinds (accepted work that may be deferred)
BIZ_CALIBRATION = "CALIBRATION"
BIZ_SAMPLE = "SAMPLE_VALIDATION"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS officers(
    officer_id TEXT PRIMARY KEY,
    shift TEXT NOT NULL,
    role TEXT NOT NULL,
    public_key TEXT NOT NULL,
    key_digest TEXT NOT NULL,
    registered_tick INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS service_def(
    id INTEGER PRIMARY KEY CHECK (id=1),
    definition TEXT NOT NULL,
    acceptances TEXT NOT NULL,
    defined_tick INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices(
    device_id TEXT PRIMARY KEY,
    socket TEXT NOT NULL,
    generation INTEGER NOT NULL,
    status TEXT NOT NULL,
    added_tick INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reservations(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shift TEXT NOT NULL,
    socket TEXT NOT NULL,
    for_beat INTEGER NOT NULL,
    status TEXT NOT NULL,
    made_tick INTEGER NOT NULL,
    consumed_tick INTEGER
);
CREATE TABLE IF NOT EXISTS handovers(
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    from_shift TEXT NOT NULL,
    to_shift TEXT NOT NULL,
    required_socket TEXT NOT NULL,
    required_generation INTEGER NOT NULL,
    beat_lo INTEGER NOT NULL,
    beat_hi INTEGER NOT NULL,
    confirm_out TEXT NOT NULL,
    confirm_in TEXT NOT NULL,
    witness TEXT,
    advance INTEGER NOT NULL,
    created_tick INTEGER NOT NULL,
    consumed_tick INTEGER,
    cancelled_tick INTEGER,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS loans(
    loan_id TEXT PRIMARY KEY,
    handover_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    borrower_shift TEXT NOT NULL,
    slip TEXT NOT NULL,
    out_tick INTEGER NOT NULL,
    due_tick INTEGER NOT NULL,
    return_tick INTEGER,
    late INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS business(
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    owner TEXT NOT NULL,
    state TEXT NOT NULL,
    accepted_tick INTEGER NOT NULL,
    deferred_tick INTEGER,
    deferred_to TEXT,
    done_tick INTEGER,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS todos(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    tick INTEGER NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS desk_ledger(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tick INTEGER NOT NULL,
    event TEXT NOT NULL,
    ref_id TEXT,
    detail TEXT
);
"""


class LoanError(Exception):
    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code

    def __repr__(self) -> str:
        return f"LoanError({self.code!r}, {str(self)!r})"


# ---------------------------------------------------------------------------
# signing helpers (the officers' terminals stay outside the desk)
# ---------------------------------------------------------------------------

def handover_terms(handover_id: str, task_id: str, from_shift: str, to_shift: str,
                   required_socket: str, required_generation: int,
                   beat_window: List[int]) -> Dict[str, Any]:
    return {
        "handover_id": handover_id,
        "task_id": task_id,
        "from_shift": from_shift,
        "to_shift": to_shift,
        "required_socket": required_socket,
        "required_generation": required_generation,
        "beat_window": list(beat_window),
    }


def sign_handover_confirm(terminal: Terminal, shift: str, terms: Dict[str, Any],
                          tick: int) -> Dict[str, Any]:
    """An authorised handover officer confirms the exact handover terms."""
    from .crypto import sign_payload
    payload = dict(terms)
    payload.update({"kind": "HANDOVER_CONFIRM", "officer": terminal.party_id,
                    "shift": shift, "tick": tick})
    return sign_payload(payload, terminal.key)


def sign_witness(terminal: Terminal, handover_id: str, tick: int) -> Dict[str, Any]:
    """The duty officer witnesses an advance confirmation."""
    from .crypto import sign_payload
    return sign_payload({"kind": "HANDOVER_WITNESS", "handover_id": handover_id,
                         "officer": terminal.party_id, "tick": tick}, terminal.key)


def sign_service_accept(terminal: Terminal, shift: str, definition: Dict[str, Any],
                        tick: int) -> Dict[str, Any]:
    """A shift's handover officer accepts the site's loan service definition."""
    from .crypto import sign_payload
    return sign_payload({"kind": "SERVICE_ACCEPT", "shift": shift,
                         "officer": terminal.party_id,
                         "definition_digest": sha256_hex(canonical_json(definition)),
                         "tick": tick}, terminal.key)


class LoanDesk:
    def __init__(self, root: str, vault=None, advance_beats=(1,)):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self.conn = sqlite3.connect(os.path.join(root, "loandesk.db"),
                                    isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)
        self.vault = vault
        self.advance_beats = tuple(advance_beats)
        key_path = os.path.join(root, "desk_key.json")
        if os.path.exists(key_path):
            self._desk = Terminal.load("loan-desk", key_path)
        else:
            self._desk = Terminal.create("loan-desk")
            self._desk.save(key_path)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "LoanDesk":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- small helpers -------------------------------------------------------

    @contextlib.contextmanager
    def _tx(self):
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    def _log(self, tick: int, event: str, ref_id: Optional[str] = None,
             detail: Any = None) -> None:
        self.conn.execute(
            "INSERT INTO desk_ledger(tick,event,ref_id,detail) VALUES(?,?,?,?)",
            (tick, event, ref_id,
             canonical_json(detail).decode() if detail is not None else None))

    def _todo(self, ref_id: str, kind: str, detail: Any, tick: int) -> int:
        cur = self.conn.execute(
            "INSERT INTO todos(ref_id,kind,detail,tick,status) VALUES(?,?,?,?,?)",
            (ref_id, kind, canonical_json(detail).decode(), tick, "OPEN"))
        return cur.lastrowid

    def _close_todos(self, ref_id: str, kind: str) -> None:
        self.conn.execute(
            "UPDATE todos SET status='CLOSED' WHERE ref_id=? AND kind=? AND status='OPEN'",
            (ref_id, kind))

    def _officer(self, officer_id: str) -> sqlite3.Row:
        row = self.conn.execute("SELECT * FROM officers WHERE officer_id=?",
                                (officer_id,)).fetchone()
        if row is None:
            raise LoanError("NO_OFFICER", f"unknown officer {officer_id}")
        return row

    def _handover(self, handover_id: str) -> sqlite3.Row:
        row = self.conn.execute("SELECT * FROM handovers WHERE id=?",
                                (handover_id,)).fetchone()
        if row is None:
            raise LoanError("NO_HANDOVER", f"unknown handover {handover_id}")
        return row

    def desk_public(self) -> Dict[str, Any]:
        return self._desk.public()

    # -- setup: officers, service definition, stock, reservations ------------

    def register_officer(self, officer_id: str, shift: str, role: str,
                         public_key: Dict[str, Any], tick: int) -> None:
        if role not in (ROLE_HANDOVER, ROLE_DUTY):
            raise LoanError("BAD_ROLE", role)
        with self._tx():
            if self.conn.execute("SELECT 1 FROM officers WHERE officer_id=?",
                                 (officer_id,)).fetchone():
                raise LoanError("OFFICER_EXISTS", officer_id)
            self.conn.execute(
                "INSERT INTO officers(officer_id,shift,role,public_key,key_digest,"
                "registered_tick) VALUES(?,?,?,?,?,?)",
                (officer_id, shift, role, canonical_json(public_key).decode(),
                 key_digest(public_key), tick))
            self._log(tick, "OFFICER_REGISTERED", officer_id,
                      {"shift": shift, "role": role})

    def define_service(self, definition: Dict[str, Any],
                       acceptances: List[Dict[str, Any]], tick: int) -> None:
        """Define the site's loan service *before activation*; both shifts must
        accept the same definition with genuine officer signatures."""
        shifts = list(definition.get("shifts") or [])
        if len(shifts) != 2:
            raise LoanError("BAD_SERVICE_DEF", "the service needs exactly two shifts")
        digest = sha256_hex(canonical_json(definition))
        accepted = set()
        for acc in acceptances:
            p = (acc or {}).get("payload") or {}
            if (p.get("kind") != "SERVICE_ACCEPT"
                    or p.get("definition_digest") != digest
                    or p.get("shift") not in shifts):
                raise LoanError("SERVICE_ACCEPT_INVALID",
                                "acceptance does not name this service definition")
            officer = self._officer(str(p.get("officer")))
            if officer["shift"] != p["shift"] or officer["role"] != ROLE_HANDOVER:
                raise LoanError("SERVICE_ACCEPT_INVALID",
                                "acceptance not from the shift's handover officer")
            if not verify_payload(acc, json.loads(officer["public_key"])):
                raise LoanError("SERVICE_ACCEPT_INVALID", "acceptance signature bad")
            accepted.add(p["shift"])
        if accepted != set(shifts):
            raise LoanError("SERVICE_ACCEPT_MISSING",
                            "both shifts must accept the same service definition")
        with self._tx():
            if self.conn.execute("SELECT 1 FROM service_def WHERE id=1").fetchone():
                raise LoanError("SERVICE_DEFINED", "service already defined")
            self.conn.execute(
                "INSERT INTO service_def(id,definition,acceptances,defined_tick) "
                "VALUES(1,?,?,?)",
                (canonical_json(definition).decode(),
                 canonical_json(acceptances).decode(), tick))
            self._log(tick, "SERVICE_DEFINED", None,
                      {"shifts": shifts, "definition_digest": digest})

    def _require_service(self) -> None:
        if self.conn.execute("SELECT 1 FROM service_def WHERE id=1").fetchone() is None:
            raise LoanError("SERVICE_UNDEFINED", "the loan service is not defined yet")

    def add_device(self, device_id: str, socket: str, generation: int,
                   tick: int) -> None:
        with self._tx():
            if self.conn.execute("SELECT 1 FROM devices WHERE device_id=?",
                                 (device_id,)).fetchone():
                raise LoanError("DEVICE_EXISTS", device_id)
            self.conn.execute(
                "INSERT INTO devices(device_id,socket,generation,status,added_tick) "
                "VALUES(?,?,?,?,?)",
                (device_id, socket, generation, "IN_STOCK", tick))
            self._log(tick, "DEVICE_STOCKED", device_id,
                      {"socket": socket, "generation": generation})

    def reserve(self, shift: str, socket: str, for_beat: int, tick: int) -> int:
        """下一个班的预约: a shift reserves a socket for a future beat."""
        with self._tx():
            cur = self.conn.execute(
                "INSERT INTO reservations(shift,socket,for_beat,status,made_tick) "
                "VALUES(?,?,?,?,?)", (shift, socket, for_beat, "ACTIVE", tick))
            self._log(tick, "RESERVATION_MADE", str(cur.lastrowid),
                      {"shift": shift, "socket": socket, "for_beat": for_beat})
            return cur.lastrowid

    # -- accepted business that may be deferred (校准、试样) -------------------

    def accept_business(self, business_id: str, kind: str, owner: str,
                        tick: int, detail: Any = None) -> None:
        with self._tx():
            if self.conn.execute("SELECT 1 FROM business WHERE id=?",
                                 (business_id,)).fetchone():
                raise LoanError("BUSINESS_EXISTS", business_id)
            self.conn.execute(
                "INSERT INTO business(id,kind,owner,state,accepted_tick,detail) "
                "VALUES(?,?,?,?,?,?)",
                (business_id, kind, owner, "ACCEPTED", tick,
                 canonical_json(detail).decode() if detail is not None else None))
            self._log(tick, "BUSINESS_ACCEPTED", business_id,
                      {"kind": kind, "owner": owner})

    def defer_business(self, business_id: str, deferred_to: str, tick: int,
                       reason: str) -> None:
        """被推迟的业务: defer an accepted business (e.g. 校准方同意次班补办)."""
        with self._tx():
            row = self.conn.execute("SELECT * FROM business WHERE id=?",
                                    (business_id,)).fetchone()
            if row is None:
                raise LoanError("NO_BUSINESS", business_id)
            if row["state"] != "ACCEPTED":
                raise LoanError("BUSINESS_NOT_ACCEPTED",
                                f"business is {row['state']}, cannot defer")
            self.conn.execute(
                "UPDATE business SET state='DEFERRED', deferred_tick=?, deferred_to=? "
                "WHERE id=?", (tick, deferred_to, business_id))
            kind = "DEFERRED_" + row["kind"]
            self._todo(business_id, kind,
                       {"business": business_id, "deferred_to": deferred_to,
                        "reason": reason}, tick)
            self._log(tick, "BUSINESS_DEFERRED", business_id,
                      {"deferred_to": deferred_to, "reason": reason})

    def complete_business(self, business_id: str, tick: int) -> None:
        with self._tx():
            row = self.conn.execute("SELECT * FROM business WHERE id=?",
                                    (business_id,)).fetchone()
            if row is None:
                raise LoanError("NO_BUSINESS", business_id)
            self.conn.execute(
                "UPDATE business SET state='DONE', done_tick=? WHERE id=?",
                (tick, business_id))
            self._close_todos(business_id, "DEFERRED_" + row["kind"])
            self._log(tick, "BUSINESS_DONE", business_id, None)

    # -- handover credentials (交接凭证 / 接班记录) ----------------------------

    def _check_confirmation(self, signed: Dict[str, Any], terms: Dict[str, Any],
                            expect_shift: str) -> sqlite3.Row:
        p = (signed or {}).get("payload") or {}
        if p.get("kind") != "HANDOVER_CONFIRM" or p.get("shift") != expect_shift:
            raise LoanError("HANDOVER_CONFIRM_INVALID",
                            f"confirmation is not from shift {expect_shift}")
        for k, v in terms.items():
            if p.get(k) != v:
                raise LoanError("HANDOVER_CONFIRM_INVALID",
                                f"confirmation {k} does not match the handover terms")
        officer = self._officer(str(p.get("officer")))
        if officer["shift"] != expect_shift or officer["role"] != ROLE_HANDOVER:
            raise LoanError("HANDOVER_CONFIRM_INVALID",
                            "confirmer is not the shift's registered handover officer")
        if not verify_payload(signed, json.loads(officer["public_key"])):
            raise LoanError("HANDOVER_CONFIRM_INVALID", "confirmation signature bad")
        return officer

    def establish_handover(self, handover_id: str, task_id: str,
                           from_shift: str, to_shift: str,
                           required_socket: str, required_generation: int,
                           beat_window: List[int],
                           confirm_out: Dict[str, Any], confirm_in: Dict[str, Any],
                           tick: int, advance: bool = False,
                           witness: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Record a restricted handover basis (受限交接依据).

        *advance* (提前办确认) is only allowed on the configured advance beats
        and must be witnessed by a registered duty officer; otherwise the two
        confirmations must be co-signed at the current tick (实际借机时共同确认).
        """
        self._require_service()
        terms = handover_terms(handover_id, task_id, from_shift, to_shift,
                               required_socket, required_generation, beat_window)
        off_out = self._check_confirmation(confirm_out, terms, from_shift)
        off_in = self._check_confirmation(confirm_in, terms, to_shift)
        witness_id = None
        if advance:
            if tick not in self.advance_beats:
                raise LoanError("ADVANCE_WINDOW_CLOSED",
                                f"advance confirmation only on beats {self.advance_beats}")
            wp = (witness or {}).get("payload") or {}
            if (wp.get("kind") != "HANDOVER_WITNESS"
                    or wp.get("handover_id") != handover_id):
                raise LoanError("WITNESS_INVALID", "witness does not name this handover")
            duty = self._officer(str(wp.get("officer")))
            if duty["role"] != ROLE_DUTY:
                raise LoanError("WITNESS_INVALID", "witness is not a duty officer")
            if not verify_payload(witness, json.loads(duty["public_key"])):
                raise LoanError("WITNESS_INVALID", "witness signature bad")
            witness_id = duty["officer_id"]
        else:
            for signed, tag in ((confirm_out, "outgoing"), (confirm_in, "incoming")):
                if signed["payload"].get("tick") != tick:
                    raise LoanError("CONFIRM_TICK_MISMATCH",
                                    f"{tag} confirmation was not signed at tick {tick}")
        with self._tx():
            if self.conn.execute("SELECT 1 FROM handovers WHERE id=?",
                                 (handover_id,)).fetchone():
                raise LoanError("HANDOVER_EXISTS", handover_id)
            self.conn.execute(
                "INSERT INTO handovers(id,task_id,from_shift,to_shift,required_socket,"
                "required_generation,beat_lo,beat_hi,confirm_out,confirm_in,witness,"
                "advance,created_tick,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (handover_id, task_id, from_shift, to_shift, required_socket,
                 required_generation, beat_window[0], beat_window[1],
                 canonical_json(confirm_out).decode(), canonical_json(confirm_in).decode(),
                 witness_id, 1 if advance else 0, tick, "PENDING"))
            self._log(tick, "HANDOVER_ESTABLISHED", handover_id, {
                "task_id": task_id, "advance": advance, "witness": witness_id,
                "confirmers": [off_out["officer_id"], off_in["officer_id"]],
                "required_socket": required_socket,
                "required_generation": required_generation,
                "beat_window": list(beat_window)})
        return {"handover_id": handover_id, "status": "PENDING", "advance": advance,
                "witness": witness_id, "created_tick": tick}

    def cancel_handover(self, handover_id: str, tick: int, reason: str) -> None:
        """撤一项任务交接 -- scoped to exactly this handover record."""
        with self._tx():
            h = self._handover(handover_id)
            if h["status"] != "PENDING":
                raise LoanError("HANDOVER_NOT_PENDING",
                                f"handover is {h['status']}, cannot cancel")
            self.conn.execute(
                "UPDATE handovers SET status='CANCELLED', cancelled_tick=? WHERE id=?",
                (tick, handover_id))
            self._todo(handover_id, "HANDOVER_CANCELLED",
                       {"task_id": h["task_id"], "reason": reason}, tick)
            self._log(tick, "HANDOVER_CANCELLED", handover_id, {"reason": reason})

    def restore_handover(self, handover_id: str, tick: int) -> None:
        """恢复同样的接班记录: the very same record becomes pending again."""
        with self._tx():
            h = self._handover(handover_id)
            if h["status"] != "CANCELLED":
                raise LoanError("HANDOVER_NOT_CANCELLED",
                                f"handover is {h['status']}, cannot restore")
            self.conn.execute(
                "UPDATE handovers SET status='PENDING', cancelled_tick=NULL WHERE id=?",
                (handover_id,))
            self._close_todos(handover_id, "HANDOVER_CANCELLED")
            self._log(tick, "HANDOVER_RESTORED", handover_id,
                      {"task_id": h["task_id"]})

    # -- borrow / return -----------------------------------------------------

    def _next_loan_id(self) -> str:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM loans").fetchone()
        return "L%04d" % (row["n"] + 1)

    def borrow(self, handover_id: str, device_id: str, borrower_shift: str,
               tick: int) -> Dict[str, Any]:
        """Lend one stock device against a handover credential.

        Consumes the credential, checks the beat window, the device generation
        (代次) and socket (插座), and any reservation for this beat; then issues
        the checkout number (领机号) with a desk-signed slip.  A refused borrow
        still leaves its queryable todo (可查待办) and ledger entry behind.
        """
        self._require_service()
        refusal = None
        with self._tx():
            h = self._handover(handover_id)
            if h["status"] != "PENDING":
                raise LoanError("HANDOVER_NOT_PENDING",
                                f"handover {handover_id} is {h['status']}")
            if borrower_shift != h["to_shift"]:
                raise LoanError("WRONG_BORROWER",
                                f"task {h['task_id']} is handed to {h['to_shift']}")
            if not (h["beat_lo"] <= tick <= h["beat_hi"]):
                raise LoanError("OUTSIDE_BEAT_WINDOW",
                                f"task {h['task_id']} may only be borrowed on beats "
                                f"{h['beat_lo']}-{h['beat_hi']}")
            dev = self.conn.execute("SELECT * FROM devices WHERE device_id=?",
                                    (device_id,)).fetchone()
            if dev is None or dev["status"] != "IN_STOCK":
                raise LoanError("DEVICE_UNAVAILABLE", device_id)
            if dev["generation"] != h["required_generation"]:
                # 该机不能代做: the device generation does not fit the task
                refusal = ("SUBSTITUTION_REFUSED", {
                    "handover_id": handover_id, "device_id": device_id,
                    "device_generation": dev["generation"],
                    "required_generation": h["required_generation"]},
                    LoanError("GENERATION_MISMATCH",
                              f"device {device_id} is generation {dev['generation']}, "
                              f"task needs {h['required_generation']}"))
            elif dev["socket"] != h["required_socket"]:
                # 没有规定插座的库存机 -> 停止出借并保留可查待办
                refusal = ("LENDING_STOPPED", {
                    "handover_id": handover_id, "device_id": device_id,
                    "device_socket": dev["socket"],
                    "required_socket": h["required_socket"]},
                    LoanError("SOCKET_MISMATCH",
                              f"device {device_id} has socket {dev['socket']}, "
                              f"task needs {h['required_socket']}"))
            if refusal is None:
                conflict = self.conn.execute(
                    "SELECT * FROM reservations WHERE socket=? AND for_beat=? "
                    "AND status='ACTIVE' AND shift<>?",
                    (dev["socket"], tick, borrower_shift)).fetchone()
                if conflict is not None:
                    raise LoanError("RESERVED_CONFLICT",
                                    f"socket {dev['socket']} is reserved for "
                                    f"{conflict['shift']} on beat {tick}")
                own = self.conn.execute(
                    "SELECT * FROM reservations WHERE socket=? AND for_beat=? "
                    "AND status='ACTIVE' AND shift=?",
                    (dev["socket"], tick, borrower_shift)).fetchone()
                if own is not None:
                    self.conn.execute(
                        "UPDATE reservations SET status='CONSUMED', consumed_tick=? "
                        "WHERE id=?", (tick, own["id"]))
                    self._log(tick, "RESERVATION_CONSUMED", str(own["id"]),
                              {"shift": borrower_shift, "socket": dev["socket"]})
                loan_id = self._next_loan_id()
                due_tick = h["beat_hi"]
                slip_payload = {
                    "loan_id": loan_id, "device_id": device_id,
                    "task_id": h["task_id"], "borrower_shift": borrower_shift,
                    "handover_id": handover_id, "out_tick": tick, "due_tick": due_tick,
                    "socket": dev["socket"], "generation": dev["generation"],
                }
                from .crypto import sign_payload
                slip = sign_payload(slip_payload, self._desk.key)
                self.conn.execute(
                    "INSERT INTO loans(loan_id,handover_id,device_id,task_id,"
                    "borrower_shift,slip,out_tick,due_tick,status) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (loan_id, handover_id, device_id, h["task_id"], borrower_shift,
                     canonical_json(slip).decode(), tick, due_tick, "OUT"))
                self.conn.execute("UPDATE devices SET status='LENT' WHERE device_id=?",
                                  (device_id,))
                self.conn.execute(
                    "UPDATE handovers SET status='CONSUMED', consumed_tick=? WHERE id=?",
                    (tick, handover_id))
                self._log(tick, "LOAN_ISSUED", loan_id, dict(slip_payload))
                return {"loan_id": loan_id, "slip": slip, **slip_payload}
        # refused borrows commit their todo + ledger entry, then raise
        kind, detail, error = refusal
        with self._tx():
            self._todo(h["task_id"], kind, detail, tick)
            self._log(tick, kind, handover_id, detail)
        raise error

    def return_device(self, loan_id: str, slip: Dict[str, Any],
                      tick: int) -> Dict[str, Any]:
        """Take a device back; the checkout number is *read back* from the
        desk-signed slip presented at return."""
        with self._tx():
            row = self.conn.execute("SELECT * FROM loans WHERE loan_id=?",
                                    (loan_id,)).fetchone()
            if row is None:
                raise LoanError("NO_LOAN", loan_id)
            if row["status"] != "OUT":
                raise LoanError("LOAN_NOT_OUT", f"loan {loan_id} is {row['status']}")
            stored = json.loads(row["slip"])
            if slip != stored or not verify_payload(slip, self._desk.public()):
                raise LoanError("SLIP_MISMATCH",
                                "the presented slip does not read back this checkout number")
            p = slip["payload"]
            if (p.get("loan_id") != loan_id or p.get("device_id") != row["device_id"]
                    or p.get("out_tick") != row["out_tick"]
                    or p.get("due_tick") != row["due_tick"]):
                raise LoanError("SLIP_MISMATCH", "slip payload does not match the loan")
            late = 1 if tick > row["due_tick"] else 0
            self.conn.execute(
                "UPDATE loans SET status='RETURNED', return_tick=?, late=? "
                "WHERE loan_id=?", (tick, late, loan_id))
            self.conn.execute("UPDATE devices SET status='IN_STOCK' WHERE device_id=?",
                              (row["device_id"],))
            self._log(tick, "LOAN_RETURNED", loan_id,
                      {"device_id": row["device_id"], "late": bool(late)})
            return {"loan_id": loan_id, "device_id": row["device_id"],
                    "return_tick": tick, "late": bool(late)}

    # -- queries -------------------------------------------------------------

    def outbound_record(self, loan_id: str) -> Dict[str, Any]:
        """按领机号查回的实际出库记录."""
        row = self.conn.execute("SELECT * FROM loans WHERE loan_id=?",
                                (loan_id,)).fetchone()
        if row is None:
            raise LoanError("NO_LOAN", loan_id)
        d = dict(row)
        slip = json.loads(d.pop("slip"))
        dev = self.conn.execute("SELECT * FROM devices WHERE device_id=?",
                                (row["device_id"],)).fetchone()
        h = self._handover(row["handover_id"])
        d["slip"] = slip
        d["slip_valid"] = verify_payload(slip, self._desk.public())
        d["device"] = {"socket": dev["socket"], "generation": dev["generation"]}
        d["handover"] = {"task_id": h["task_id"], "from_shift": h["from_shift"],
                         "to_shift": h["to_shift"], "advance": bool(h["advance"]),
                         "witness": h["witness"]}
        return d

    def outbound_log(self) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT loan_id FROM loans ORDER BY loan_id").fetchall()
        return [self.outbound_record(r["loan_id"]) for r in rows]

    def open_todos(self) -> List[Dict[str, Any]]:
        return self._todos("OPEN")

    def all_todos(self) -> List[Dict[str, Any]]:
        return self._todos(None)

    def _todos(self, status: Optional[str]) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM todos"
        args: tuple = ()
        if status is not None:
            sql += " WHERE status=?"
            args = (status,)
        out = []
        for r in self.conn.execute(sql + " ORDER BY id", args).fetchall():
            d = dict(r)
            d["detail"] = json.loads(d["detail"])
            out.append(d)
        return out

    def businesses(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM business ORDER BY accepted_tick, id").fetchall()]

    def desk_ledger(self) -> List[Dict[str, Any]]:
        out = []
        for r in self.conn.execute("SELECT * FROM desk_ledger ORDER BY id").fetchall():
            d = dict(r)
            if d["detail"] is not None:
                d["detail"] = json.loads(d["detail"])
            out.append(d)
        return out

    def devices(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM devices ORDER BY device_id").fetchall()]

    # -- evidence (备机交接岗) -------------------------------------------------

    def handover_evidence(self, handover_id: str,
                          party: Optional[str] = None,
                          order_id: Optional[str] = None) -> Dict[str, Any]:
        """Evidence for which device may take which task segment.

        Cites the vault's swap history (换机历史), re-checks the two on-duty
        confirmations (两个真实合法的当班接班确认), lists the original
        terminal's unfinished duties (旧订单的最后职责), and evaluates every
        stocked device against the handover's task.
        """
        h = self._handover(handover_id)
        terms = handover_terms(h["id"], h["task_id"], h["from_shift"], h["to_shift"],
                               h["required_socket"], h["required_generation"],
                               [h["beat_lo"], h["beat_hi"]])
        confirmations = {}
        for tag, stored, shift in (("out", h["confirm_out"], h["from_shift"]),
                                   ("in", h["confirm_in"], h["to_shift"])):
            signed = json.loads(stored)
            try:
                officer = self._check_confirmation(signed, terms, shift)
                confirmations[tag] = {"officer": officer["officer_id"], "shift": shift,
                                      "valid": True}
            except LoanError as e:
                confirmations[tag] = {"shift": shift, "valid": False, "error": e.code}
        matrix = []
        for dev in self.devices():
            reasons = []
            if dev["status"] != "IN_STOCK":
                reasons.append(f"status={dev['status']}")
            if dev["socket"] != h["required_socket"]:
                reasons.append(f"socket {dev['socket']} != {h['required_socket']}")
            if dev["generation"] != h["required_generation"]:
                reasons.append(f"generation {dev['generation']} != "
                               f"{h['required_generation']}")
            matrix.append({"device_id": dev["device_id"], "socket": dev["socket"],
                           "generation": dev["generation"], "status": dev["status"],
                           "can_take_task": not reasons, "reasons": reasons})
        evidence: Dict[str, Any] = {
            "handover_id": handover_id,
            "task": dict(terms),
            "status": h["status"],
            "confirmations": confirmations,
            "device_task_matrix": matrix,
        }
        if self.vault is not None and party is not None:
            evidence["swap_history"] = self.vault.terminal_history(party)["events"]
            duties = []
            if order_id is not None:
                st = self.vault.status(order_id)
                gen = self.vault.order_party_generation(order_id, party)
                opened = any(o["party"] == party for o in self.vault.opens(order_id))
                if st["state"] == "EFFECTIVE" and not opened:
                    duties.append({
                        "order_id": order_id, "party": party,
                        "duty": "open the counterparty's effective original",
                        "required_generation": gen,
                        "note": "原用机责任仍未结束: only the generation-%d terminal "
                                "of %s can finish this" % (gen, party),
                    })
            evidence["unfinished_original_duties"] = duties
        return evidence
