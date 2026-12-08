#!/usr/bin/env python3
# gen_dashboard_fixture.py — write the dashboard's golden telemetry fixture.
#
# SPDX-License-Identifier: Apache-2.0
#
# Plan item C10 needs a telemetry file whose structure is fixed, so the golden
# test in rust_cli/tests/dashboard_html.rs can assert exact counts without
# depending on the attack generator, the C gateway or a QNX target:
#
#   * COMMIT SEAMS   == gen changes                     (2 here: gen 1 -> 2 -> 3)
#   * DROP MARKS     == increases of the dropped counter (2 here, 1 + 2 frames)
#   * RAIL STOPS     == BLOCKed 0x120 lines              (5 here)
#   * axis           == "frames (sequence)"
#
# The file is generated, not hand-edited, so it can be regenerated after a
# format change instead of being patched until the test passes:
#
#   python3 fixtures/dashboard/gen_dashboard_fixture.py
#
# SHAPE. Every line is a CONTRACTS §6 record (16 fixed keys) plus the two C7
# keys, `port` and `data`, in that order. Counters (`accepted`, `blocked`,
# `dropped`, ...) are CUMULATIVE, as the gateway writes them, because the
# dashboard draws a drop at the line where the counter went up.
#
# THE STORY THE PICTURE TELLS, which is also the demo's story:
#
#   lines  1.. 9   gen 1: chassis sends steering from the road wheel. Inside the
#                        envelope, so each one reaches the delivered lane.
#   line  10       an infotainment frame on 0x120 whose bytes are well formed and
#                        inside the envelope. Under gen 1 there is no ingress
#                        rule, so it is *passed*: the spoof gets through. This is
#                        the frame the operator reacts to.
#   line  11..13   more chassis traffic, still gen 1.
#   line  14       a malformed frame: dropped, never evaluated (drop #1).
#   line  15..17   gen 1 continues.
#   line  18       POLICY CHANGE -> gen 2, new policy hash. This is seam #1.
#   line  19..22   gen 2: chassis still passes; the infotainment frame on 0x120
#                        now stops on the rail (rule 4, the ingress rule); one
#                        request is over the torque limit and stops too (rule 1).
#   line  23       two malformed frames: drop #2 (two frames, so the counter goes
#                        up by two and the page must say two).
#   line  24..26   gen 2 continues: chassis passes, another spoof is stopped.
#   line  27       POLICY CHANGE -> gen 3, the lockdown policy. Seam #2.
#   line  28..32   gen 3 blocks everything: every line is a block, no delivered
#                        marks after the seam, which is the fail-safe posture.
#
# The `data` payloads put the u16 torque value in the first two bytes, little
# endian, because that is the field the limit rule reads (`field=u16@0`).

import json
import pathlib
import sys

# The three policy identities in the story. The first is
# dbc/policies/steer_guard.spec as compiled by the golden test; the other two are
# stand-ins for later generations (the dashboard only ever compares *equality*
# against the spec hash, so a fixture value is honest as long as the test says
# which generation it stands for).
POLICY_GEN1 = 0x9FEAB53C  # steer_guard.spec after C7 added steer_from_chassis
POLICY_GEN2 = 0x8BE4D017
POLICY_GEN3 = 0x51CC0A44

CHASSIS = 1
INFOTAINMENT = 2


class Builder:
    def __init__(self) -> None:
        self.lines: list[dict] = []
        self.gen = 1
        self.policy = POLICY_GEN1
        self.accepted = 0
        self.blocked = 0
        self.dropped = 0
        self.faults = 0
        self.runs = 1

    def frame(
        self,
        cid: int,
        data: bytes,
        *,
        verdict: int,
        rule: int,
        port: int | None,
        dlc: int | None = None,
    ) -> None:
        if verdict == 0:
            self.accepted += 1
        elif verdict == 1:
            self.blocked += 1
        else:
            self.faults += 1
        rec = {
            "v": 1,
            "cid": cid,
            "dlc": len(data) if dlc is None else dlc,
            "verdict": verdict,
            "rule": rule,
            "insn": 9,
            "policy": self.policy,
            "gen": self.gen,
            "accepted": self.accepted,
            "blocked": self.blocked,
            "dropped": self.dropped,
            "faults": self.faults,
            "tamper": 0,
            "latched": 0,
            "runs": self.runs,
            "panics": 0,
        }
        if port is not None:
            rec["port"] = port
        rec["data"] = data.hex()
        self.lines.append(rec)

    def drop(self, count: int, port: int | None = INFOTAINMENT) -> None:
        """A malformed frame: counted `dropped`, never handed to the VM.

        The record still carries a block verdict and rule 0, because the gateway
        reports "blocked, no rule" for a frame it could not evaluate. Its `cid`
        is 0x120 so the test proves drops are *not* double-counted as rail stops.
        """
        self.dropped += count
        rec = {
            "v": 1,
            "cid": 0x120,
            "dlc": 3,
            "verdict": 1,
            "rule": 0,
            "insn": 0,
            "policy": self.policy,
            "gen": self.gen,
            "accepted": self.accepted,
            "blocked": self.blocked,
            "dropped": self.dropped,
            "faults": self.faults,
            "tamper": 0,
            "latched": 0,
            "runs": self.runs,
            "panics": 0,
        }
        if port is not None:
            rec["port"] = port
        rec["data"] = "0100"
        self.lines.append(rec)

    def seam(self, gen: int, policy: int, accepted_load: bool = True) -> None:
        """A generation change. The next frame carries the new identity."""
        self.gen = gen
        self.policy = policy
        if accepted_load:
            self.runs += 1


def torque(value: int) -> bytes:
    """8 payload bytes with `value` as the little-endian u16 at data[0]."""
    return value.to_bytes(2, "little") + bytes(6)


def throttle(value: int) -> bytes:
    return bytes([value]) + bytes(7)


def build() -> list[dict]:
    b = Builder()

    # --- gen 1: chassis steering inside the envelope ------------------------
    for raw in (1450, 1500, 1380, 1610, 1720, 1490, 1555, 1625, 1440):
        b.frame(0x120, torque(raw), verdict=0, rule=0, port=CHASSIS)
    # Throttle traffic, so the page is not steering-only.
    b.frame(0x130, throttle(120), verdict=0, rule=0, port=CHASSIS)

    # --- the spoof that gen 1 lets through: same bytes, infotainment path ----
    b.frame(0x120, torque(1500), verdict=0, rule=0, port=INFOTAINMENT)

    # --- gen 1 continues ----------------------------------------------------
    for raw in (1520, 1590, 1470):
        b.frame(0x120, torque(raw), verdict=0, rule=0, port=CHASSIS)
    # A malformed frame: the first increase of the dropped counter.
    b.drop(1)
    for raw in (1610, 1560, 1480):
        b.frame(0x120, torque(raw), verdict=0, rule=0, port=CHASSIS)

    # --- seam #1: the operator loads a policy with the ingress rule ---------
    b.seam(2, POLICY_GEN2)

    # --- gen 2 --------------------------------------------------------------
    for raw in (1500, 1640):
        b.frame(0x120, torque(raw), verdict=0, rule=0, port=CHASSIS)
    # Over the torque envelope: rule 1.
    b.frame(0x120, torque(2400), verdict=1, rule=1, port=CHASSIS)
    # The same spoof as before: blocked by the ingress rule (rule 4) even though
    # its bytes are inside the envelope. This is the point of the picture.
    b.frame(0x120, torque(1500), verdict=1, rule=4, port=INFOTAINMENT)

    # Two malformed frames at once: the dropped counter rises by two.
    b.drop(2)

    for raw in (1530, 1465):
        b.frame(0x120, torque(raw), verdict=0, rule=0, port=CHASSIS)
    b.frame(0x120, torque(2600), verdict=1, rule=1, port=CHASSIS)
    b.frame(0x120, torque(1650), verdict=1, rule=4, port=INFOTAINMENT)
    b.frame(0x120, torque(1490), verdict=1, rule=4, port=INFOTAINMENT)

    # --- seam #2: the lockdown policy --------------------------------------
    b.seam(3, POLICY_GEN3)

    # --- gen 3: nothing gets through ---------------------------------------
    for port, raw in ((CHASSIS, 1500), (CHASSIS, 1610), (INFOTAINMENT, 1500), (CHASSIS, 1480)):
        b.frame(0x120, torque(raw), verdict=1, rule=0, port=port)
    b.frame(0x130, throttle(110), verdict=1, rule=0, port=CHASSIS)

    return b.lines


def main() -> int:
    here = pathlib.Path(__file__).resolve().parent
    out = here / "golden-telemetry.jsonl"
    lines = build()
    text = "".join(json.dumps(rec, separators=(",", ":")) + "\n" for rec in lines)
    out.write_text(text, encoding="utf-8")

    seams = sum(
        1
        for prev, cur in zip(lines, lines[1:])
        if cur["gen"] != prev["gen"]
    )
    drops = sum(
        1
        for prev, cur in zip(lines, lines[1:])
        if cur["dropped"] > prev["dropped"]
    )
    stops = sum(1 for r in lines if r["cid"] == 0x120 and r["verdict"] == 1)
    print(
        f"WROTE {out.name} lines={len(lines)} seams={seams} drop_events={drops} "
        f"rail_stops={stops} dropped_frames={lines[-1]['dropped']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
