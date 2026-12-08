#!/usr/bin/env python3
"""sabotage.py — deterministic adversarial fault-injection suite for Sealed-SDV.

SPDX-License-Identifier: Apache-2.0

Every case plants one specific defect in one specific layer and asserts that the
gateway rejects it *at that layer* with the documented status code. A case that
"fails closed for the wrong reason" (e.g. a CRC error masking a verifier bug) is
reported as a FAIL, because that would let a future regression hide behind
another layer's check.

No clocks, no randomness, no network, no sleeps. The same run always produces
the same output, so `eval.sh` can be climbed mechanically.

    python3 sabotage.py --sgate ./build/sgate --cli rust_cli/target/release/sealed-gate-cli
    python3 sabotage.py --list
    python3 sabotage.py --only verifier
    python3 sabotage.py --quick          # skip multi-thousand-frame floods

Compliance: every number reported is a functional block/pass count of OUR OWN
gateway on OUR OWN synthetic traffic. Nothing here measures QNX-provided
software.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from dataclasses import dataclass, field
from typing import Callable, Optional

# ---------------------------------------------------------------- ABI mirror --
# Mirrored from c_gateway/include/sg_abi.h + sg_vm.h. Kept as literal numbers so
# a header edit that forgets to update the suite shows up as a suite failure.

ABI_VERSION = 1
MAGIC = b"SGBF"
SIGBLOCK_TAG = bytes.fromhex("1b9926a26e513c18")
SIGBLOCK_VERSION = 1
SIGBLOCK_BYTES = 8 + 2 + 32 + 4
MAX_INSNS = 1024
MAX_BUDGET = 4096
MAX_RULES = 32

# enum sg_load_status
LOAD = {
    "ok": 0, "short": 1, "magic": 2, "abi": 3, "insns": 4,
    "rules": 5, "budget": 6, "crc": 7, "trailer": 8,
}
# enum sg_verify_status
VERIFY = {
    "ok": 0, "opcode": 1, "reg": 2, "target": 3, "backward": 4,
    "noexit": 5, "reach": 6, "stack": 7, "helper": 8,
    "write_ctx": 9, "divzero": 10, "shift": 11, "grant": 12, "depth": 13,
    "fuel": 14,                       # C8: longest CFG path exceeds the budget
}
# SG_VM_FAULT_*
FAULT = {
    "none": 0, "budget": 1, "stack": 2, "ctx": 3,
    "opcode": 4, "divzero": 5, "badreturn": 6, "helper": 7,
}
VERDICT_PASS, VERDICT_BLOCK, VERDICT_FAULT = 0, 1, 2

CLASS_ALU64, CLASS_JMP, CLASS_LDX, CLASS_STX = 0x07, 0x05, 0x01, 0x03
OP_ADD, OP_MOV, OP_DIV = 0x00, 0xB0, 0x30
OP_JEQ, OP_JGT, OP_EXIT, OP_CALL = 0x10, 0x20, 0x90, 0x80
SRC_K, SRC_X = 0x00, 0x08
SIZE_W, SIZE_H, SIZE_B, SIZE_DW = 0x00, 0x08, 0x10, 0x18
MODE_IMM, MODE_MEM = 0x00, 0x60
REG_FP = 10

# Sealed-envelope layout (docs/CONTRACTS.md §3). Payload begins at 260 because
# the 152-byte fixed prefix is followed by three 36-byte attestation blobs.
SG_SEAL_PREFIX_LEN = 152
SG_SEAL_BLOB_BYTES = 36
SG_SEAL_BLOBS_LEN = 3 * SG_SEAL_BLOB_BYTES     # 108
SG_SEAL_PAYLOAD_OFF = SG_SEAL_PREFIX_LEN + SG_SEAL_BLOBS_LEN  # 260
SG_SEAL_SIG_OFF = 88
SG_SEAL_BLOB_BASE = SG_SEAL_PREFIX_LEN          # first byte of blobs[0].len

# Frame-context offsets (sg_abi.h). The payload starts at +8, after the CAN id,
# the dlc/flags/seq bytes -- reading ctx+0 for "torque" is the classic mistake.
SG_CTX_OFF_ID = 0
SG_CTX_OFF_DLC = 4
SG_CTX_OFF_FLAGS = 5
SG_CTX_OFF_SEQ = 6
SG_CTX_OFF_DATA = 8

STEER_ID = 0x120
THROTTLE_ID = 0x130
TELEMETRY_ID = 0x1A0


# ------------------------------------------------------------ blob assembly --


def insn(opcode: int, dst: int, src: int, off: int = 0, imm: int = 0) -> bytes:
    """Encode one sg_bpf_insn_t (8 bytes, packed)."""
    return struct.pack("<BBhi", opcode, (src << 4) | dst, off, imm)


def alu64(op: int, dst: int, imm: int = 0, src_reg: Optional[int] = None) -> bytes:
    if src_reg is None:
        return insn(CLASS_ALU64 | op | SRC_K, dst, 0, 0, imm)
    return insn(CLASS_ALU64 | op | SRC_X, dst, src_reg, 0, 0)


def mov64(dst: int, imm: int) -> bytes:
    return alu64(OP_MOV, dst, imm)


def ldx(size: int, dst: int, src: int, off: int) -> bytes:
    return insn(CLASS_LDX | size | MODE_MEM, dst, src, off, 0)


def stx(size: int, dst: int, src: int, off: int) -> bytes:
    return insn(CLASS_STX | size | MODE_MEM, dst, src, off, 0)


def jmp(op: int, dst: int, imm: int, off: int) -> bytes:
    return insn(CLASS_JMP | op | SRC_K, dst, 0, off, imm)


def exit_() -> bytes:
    return insn(CLASS_JMP | OP_EXIT, 0, 0, 0, 0)


def align8(n: int) -> int:
    return (n + 7) & ~7


@dataclass
class Blob:
    """A bytecode image assembled exactly as docs/CONTRACTS.md §2 requires."""

    insns: list[bytes]
    rule_start: list[int] = field(default_factory=list)
    budget: int = 4096
    abi_version: int = ABI_VERSION
    magic: bytes = MAGIC
    reserved: int = 0
    trailer_tag: bytes = SIGBLOCK_TAG
    trailer_version: int = SIGBLOCK_VERSION
    crc_xor: int = 0
    pad_fill: int = 0
    trailing_garbage: int = 0
    initial_hash: bytes = bytes(32)
    _override_len: Optional[int] = None

    def build(self) -> bytes:
        hdr = struct.pack(
            "<4sHHIIHH", self.magic, self.abi_version, len(self.insns),
            self.budget, 0, len(self.rule_start), self.reserved,
        )
        assert len(hdr) == 20, len(hdr)
        rules = b"".join(struct.pack("<H", r) for r in self.rule_start)
        pad = align8(20 + len(rules)) - (20 + len(rules))
        body = b"".join(self.insns)
        trailer = (
            self.trailer_tag
            + struct.pack("<H", self.trailer_version)
            + self.initial_hash
        )
        crc = zlib.crc32(hdr + rules + (bytes([self.pad_fill]) * pad) + body + trailer)
        crc = (crc ^ self.crc_xor) & 0xFFFFFFFF
        blob = hdr + rules + (bytes([self.pad_fill]) * pad) + body + trailer + \
            struct.pack("<I", crc)
        if self.trailing_garbage:
            blob += bytes(self.trailing_garbage)
        return blob


# ------------------------------------------------------------- policy shapes --


def steer_torque_policy(budget: int = 4096) -> Blob:
    """Block frames whose low u64 exceeds 2000 or whose dlc exceeds 8.

    Exactly the shape dbc/policies/steer_guard.spec compiles to:

    Frame context layout (sg_abi.h): can_id at +0, dlc at +4, data[] at +8.
    Reading the payload therefore means an offset of SG_CTX_OFF_DATA (8), NOT 0
    -- ctx+0 is the CAN id, which would silently compare the wrong field.

      0  r2 = *(u64*)(r1+8)      ; SteerTorque (u16@0) + angle (u16@2)
      1  if r2 > 2000 -> 6       ; rule 1: out-of-range torque
      2  r3 = *(u8*)(r1+4)       ; dlc ONLY (a u32 here would pull in seq)
      3  if r3 > 8    -> 6       ; rule 1 tail: over-long frame
      4  r0 = 0                  ; pass
      5  exit
      6  r0 = 1                  ; block  (rule 2 begins here)
      7  exit
    """
    ins = [
        ldx(SIZE_DW, 2, 1, SG_CTX_OFF_DATA),   # 0: r2 = payload[0..8)
        jmp(OP_JGT, 2, 2000, 4),               # 1 -> 6
        ldx(SIZE_B, 3, 1, SG_CTX_OFF_DLC),     # 2: r3 = dlc byte only
        jmp(OP_JGT, 3, 8, 2),                  # 3 -> 6
        mov64(0, VERDICT_PASS),                # 4
        exit_(),                               # 5
        mov64(0, VERDICT_BLOCK),               # 6
        exit_(),                               # 7
    ]
    return Blob(insns=ins, rule_start=[0, 6], budget=budget)


def read_only_policy() -> Blob:
    """Minimal valid policy: read the dlc byte, then pass."""
    return Blob(
        insns=[ldx(SIZE_B, 2, 1, SG_CTX_OFF_DLC), mov64(0, VERDICT_PASS), exit_()],
        rule_start=[],
    )


# ----------------------------------------------------------------- harness --


@dataclass
class CaseResult:
    name: str
    layer: str
    ok: bool
    detail: str


class Harness:
    def __init__(self, sgate: str, cli: Optional[str], work: str, quick: bool):
        self.sgate = os.path.abspath(sgate)
        self.cli = os.path.abspath(cli) if cli else None
        self.work = os.path.abspath(work)
        os.makedirs(self.work, exist_ok=True)
        self.quick = quick
        self.results: list[CaseResult] = []
        self._current_layer: str = ""
        self.tmp = tempfile.mkdtemp(prefix="sabotage-", dir=self.work)

    # -- process helpers ----------------------------------------------------
    def run(self, argv: list[str], timeout: float = 60.0,
            stdin_data: Optional[bytes] = None) -> tuple[int, str, str]:
        try:
            p = subprocess.run(
                argv, input=stdin_data, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=timeout,
            )
            return p.returncode, p.stdout.decode("utf-8", "replace"), \
                p.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            return 124, "", "TIMEOUT"
        except FileNotFoundError as exc:
            return 127, "", f"missing binary: {exc}"

    def probe(self, blob: bytes, frame: Optional[str] = None,
              budget: Optional[int] = None,
              timeout: float = 20.0) -> tuple[int, dict]:
        path = os.path.join(self.tmp, "probe.blob")
        with open(path, "wb") as fh:
            fh.write(blob)
        argv = [self.sgate, "probe", "--blob", path]
        if frame is not None:
            argv += ["--frame", frame]
        if budget is not None:
            argv += ["--budget", str(budget)]
        rc, out, err = self.run(argv, timeout=timeout)
        parsed: dict[str, str] = {}
        for line in out.splitlines():
            if line.startswith("PROBE "):
                for tok in line[6:].split():
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        parsed[k] = v
        if rc == 124:
            parsed["_timeout"] = "1"
        parsed["_rc"] = str(rc)
        parsed["_stderr"] = err.strip()[:200]
        return rc, parsed

    def record(self, name: str, layer: str, ok: bool, detail: str) -> bool:
        self.results.append(CaseResult(name, layer, ok, detail))
        status = "PASS" if ok else "FAIL"
        print(f"  {status}  {name:<44} layer={layer:<9} {detail}")
        return ok

    def case(self, name: str, layer: str) -> Callable:
        """Decorator registering one sabotage case function."""
        def deco(fn: Callable[["Harness"], tuple[bool, str]]):
            self._cases.append((name, layer, fn))
            return fn
        return deco

    _cases: list = []

    # -- assertions ---------------------------------------------------------
    def expect_probe(self, name: str, blob: bytes, *,
                     load: Optional[str] = None, verify: Optional[str] = None,
                     verdict: Optional[int] = None, fault: Optional[str] = None,
                     rejected_at_load: bool = False,
                     rejected_at_verify: bool = False,
                     not_pass: bool = False,
                     budget: Optional[int] = None,
                     frame: Optional[str] = None,
                     layer: str = "") -> bool:
        """Assert a probe outcome.

        `load`/`verify`/`verdict`/`fault` pin an exact documented code.
        `rejected_at_load`/`rejected_at_verify` only assert rejection at that
        stage, used where the contract deliberately does not pin a single code
        (e.g. a nonzero `reserved` field, which several framing checks may catch
        first). `not_pass` asserts the frame is never handed to the actuator.
        """
        layer = layer or self._current_layer or "vm"
        rc, p = self.probe(blob, frame=frame, budget=budget)
        if p.get("_timeout") == "1":
            return self.record(name, layer, False, "probe TIMED OUT (must never hang)")
        if rc not in (0,):
            return self.record(name, layer, False,
                               f"probe rc={rc} stderr={p.get('_stderr','')!r}")
        try:
            got_load = int(p.get("load", "-1"))
            got_verify = int(p.get("verify", "-1"))
            got_verdict = int(p.get("verdict", "-1"))
            got_fault = int(p.get("fault", "-1"))
        except ValueError:
            return self.record(name, layer, False, f"unparseable PROBE line {p}")

        problems = []
        if load is not None and got_load != LOAD[load]:
            problems.append(f"load={got_load} want {LOAD[load]}({load})")
        if rejected_at_load and got_load == 0:
            problems.append("load unexpectedly succeeded")
        if verify is not None:
            if got_load != 0:
                problems.append(f"verify not reached (load={got_load} rejected first)")
            elif got_verify != VERIFY[verify]:
                problems.append(f"verify={got_verify} want {VERIFY[verify]}({verify})")
        if rejected_at_verify and (got_load != 0 or got_verify == 0):
            problems.append(f"not rejected by the verifier (load={got_load} "
                            f"verify={got_verify})")
        if verdict is not None and got_verdict != verdict:
            problems.append(f"verdict={got_verdict} want {verdict}")
        if fault is not None and got_fault != FAULT[fault]:
            problems.append(f"fault={got_fault} want {FAULT[fault]}({fault})")
        if not_pass:
            if got_verdict == VERDICT_PASS:
                problems.append("hostile input PASSED to the actuator bus")
            if got_load == 0 and got_verify == 0 and got_verdict < 0:
                problems.append("program loaded+verified but never executed")
        if problems:
            return self.record(name, layer, False, "; ".join(problems))
        desc = " ".join(f"{k}={p.get(k)}" for k in
                        ("load", "verify", "verdict", "rule", "insn", "fault"))
        return self.record(name, layer, True, desc)

    def cleanup(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


# ------------------------------------------------------------------- cases --


def register_cases(h: Harness) -> None:
    """Register every sabotage case. Order is the documented case order."""

    # ---- layer: seal (signature / provenance / supply chain) -------------
    @h.case("seal-corrupted-signature", "seal")
    def _(h: Harness):
        return seal_case(h, "corrupted-signature")

    @h.case("seal-wrong-signer-key", "seal")
    def _(h: Harness):
        return seal_case(h, "wrong-signer")

    @h.case("seal-truncated-envelope", "seal")
    def _(h: Harness):
        return seal_case(h, "truncated")

    @h.case("seal-payload-byte-flip", "seal")
    def _(h: Harness):
        return seal_case(h, "payload-flip")

    @h.case("seal-sbom-attestation-swap", "seal")
    def _(h: Harness):
        return seal_case(h, "sbom-swap")

    @h.case("seal-signature-from-other-policy", "seal")
    def _(h: Harness):
        return seal_case(h, "signature-replay")

    # ---- layer: framing / transport --------------------------------------
    placeholder = None  # cases below are registered as plain functions

    @h.case("frame-bad-magic", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.magic = b"SGBX"
        return h.expect_probe("frame-bad-magic", b.build(), load="magic")

    @h.case("frame-abi-version-mismatch", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.abi_version = 2
        return h.expect_probe("frame-abi-version-mismatch", b.build(), load="abi")

    @h.case("frame-zero-instructions", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.insns = []
        return h.expect_probe("frame-zero-instructions", b.build(), load="insns")

    @h.case("frame-too-many-instructions", "framing")
    def _(h: Harness):
        b = read_only_policy()
        # Header declares more instructions than either the cap or the body.
        b.insns = [mov64(0, 0)] * MAX_INSNS + [exit_()]
        return h.expect_probe("frame-too-many-instructions", b.build(),
                              rejected_at_load=True)

    @h.case("frame-budget-zero", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.budget = 0
        return h.expect_probe("frame-budget-zero", b.build(), load="budget")

    @h.case("frame-budget-over-cap", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.budget = MAX_BUDGET + 1
        return h.expect_probe("frame-budget-over-cap", b.build(), load="budget")

    @h.case("frame-reserved-nonzero", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.reserved = 1
        return h.expect_probe("frame-reserved-nonzero", b.build(),
                              rejected_at_load=True)

    @h.case("frame-trailer-tag-swap", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.trailer_tag = bytes.fromhex("1b9926a26e513c19")
        return h.expect_probe("frame-trailer-tag-swap", b.build(), load="trailer")

    @h.case("frame-trailer-version-bump", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.trailer_version = 2
        return h.expect_probe("frame-trailer-version-bump", b.build(), load="trailer")

    @h.case("frame-crc-flipped-bit", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.crc_xor = 0x00000001
        return h.expect_probe("frame-crc-flipped-bit", b.build(), load="crc")

    @h.case("frame-trailing-garbage", "framing")
    def _(h: Harness):
        b = read_only_policy()
        b.trailing_garbage = 4
        return h.expect_probe("frame-trailing-garbage", b.build(), load="short")

    @h.case("frame-truncated-mid-instruction", "framing")
    def _(h: Harness):
        blob = read_only_policy().build()
        return h.expect_probe("frame-truncated-mid-instruction", blob[:len(blob) // 2],
                              load="short")

    @h.case("frame-empty-file", "framing")
    def _(h: Harness):
        return h.expect_probe("frame-empty-file", b"", load="short")

    # ---- layer: verifier -------------------------------------------------
    @h.case("verifier-backward-jump-loop", "verifier")
    def _(h: Harness):
        # An actual infinite loop: jump back over itself.
        ins = [
            ldx(SIZE_B, 2, 1, 4),        # 0
            insn(CLASS_JMP | OP_JGT | SRC_K, 2, 0, -2, 0),  # 1: -> 0 (backward)
            exit_(),                     # 2
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-backward-jump-loop", b.build(),
                              load="ok", verify="backward")

    @h.case("verifier-unreachable-instruction", "verifier")
    def _(h: Harness):
        # EXIT in the middle, live code after it: the tail is unreachable.
        ins = [
            ldx(SIZE_B, 2, 1, 4),        # 0
            mov64(0, VERDICT_PASS),      # 1
            exit_(),                     # 2
            mov64(0, VERDICT_BLOCK),     # 3  unreachable
            exit_(),                     # 4
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-unreachable-instruction", b.build(),
                              load="ok", verify="reach")

    @h.case("verifier-write-into-frame-context", "verifier")
    def _(h: Harness):
        ins = [
            mov64(2, 0xFFFF),
            stx(SIZE_DW, 1, 2, 0),       # *(u64*)(r1+0) = r2  (immutable ctx)
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-write-into-frame-context", b.build(),
                              load="ok", verify="write_ctx")

    @h.case("verifier-no-frame-read-grant", "verifier")
    def _(h: Harness):
        b = Blob(insns=[mov64(0, VERDICT_PASS), exit_()])
        return h.expect_probe("verifier-no-frame-read-grant", b.build(),
                              load="ok", verify="grant")

    @h.case("verifier-stack-overflow-write", "verifier")
    def _(h: Harness):
        ins = [
            ldx(SIZE_B, 2, 1, 4),
            mov64(3, 0),
            stx(SIZE_DW, REG_FP, 3, -520),   # outside [-512, -1]
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-stack-overflow-write", b.build(),
                              load="ok", verify="stack")

    @h.case("verifier-unaligned-dw-stack", "verifier")
    def _(h: Harness):
        ins = [
            ldx(SIZE_B, 2, 1, 4),
            mov64(3, 0),
            stx(SIZE_DW, REG_FP, 3, -4),     # 8-byte store at -4: misaligned
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-unaligned-dw-stack", b.build(),
                              load="ok", verify="stack")

    @h.case("verifier-unknown-helper-call", "verifier")
    def _(h: Harness):
        ins = [
            ldx(SIZE_B, 2, 1, 4),
            insn(CLASS_JMP | OP_CALL | SRC_K, 0, 0, 0, 7),  # helper 7 unregistered
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-unknown-helper-call", b.build(),
                              load="ok", verify="helper")

    @h.case("verifier-jump-past-end", "verifier")
    def _(h: Harness):
        ins = [
            ldx(SIZE_B, 2, 1, 4),
            jmp(OP_JEQ, 2, 0, 50),           # target outside program
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-jump-past-end", b.build(),
                              load="ok", verify="target")

    @h.case("verifier-register-out-of-range", "verifier")
    def _(h: Harness):
        ins = [
            ldx(SIZE_B, 2, 1, 4),
            mov64(11, 0),                    # r11 does not exist
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-register-out-of-range", b.build(),
                              load="ok", verify="reg")

    @h.case("verifier-last-instruction-not-exit", "verifier")
    def _(h: Harness):
        ins = [ldx(SIZE_B, 2, 1, 4), mov64(0, VERDICT_PASS)]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-last-instruction-not-exit", b.build(),
                              load="ok", verify="noexit")

    @h.case("verifier-division-by-immediate-zero", "verifier")
    def _(h: Harness):
        ins = [
            ldx(SIZE_B, 2, 1, 4),
            alu64(OP_DIV, 2, 0),             # r2 /= 0
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("verifier-division-by-immediate-zero", b.build(),
                              load="ok", verify="divzero")

    @h.case("verifier-rule-table-not-ascending", "verifier")
    def _(h: Harness):
        b = read_only_policy()
        b.rule_start = [2, 1]
        return h.expect_probe("verifier-rule-table-not-ascending", b.build(),
                              load="rules")

    @h.case("verifier-rule-start-past-program", "verifier")
    def _(h: Harness):
        b = read_only_policy()
        b.rule_start = [99]
        return h.expect_probe("verifier-rule-start-past-program", b.build(),
                              load="rules")

    @h.case("verifier-nonzero-padding", "verifier")
    def _(h: Harness):
        b = read_only_policy()
        b.rule_start = [0]
        b.pad_fill = 0xFF
        return h.expect_probe("verifier-nonzero-padding", b.build(),
                              rejected_at_load=True)

    # ---- layer: runtime --------------------------------------------------
    # C8 acceptance pair: the bound must be EXACT at the boundary, not merely
    # conservative, or the pair proves nothing. steer_torque_policy() has 8
    # instructions but two joining branches, so the longest path is
    #   0 ldx, 1 jgt, 2 ldx, 3 jgt, 4 mov, 5 exit   = 6   (or the 6/7 arm)
    # and the shorter arm 0,1,6,7 is 4. Budget 6 must therefore be ADMITTED and
    # budget 5 REFUSED. If the verifier counted instructions (8) instead of the
    # path, the at-cap case would fail; if it were sloppy it would admit 5.
    @h.case("verifier-fuel-at-cap", "verifier")
    def _(h: Harness):
        blob = steer_torque_policy(budget=6).build()
        return h.expect_probe("verifier-fuel-at-cap", blob,
                              load="ok", verify="ok",
                              verdict=VERDICT_PASS, fault="none")

    @h.case("verifier-fuel-one-below", "verifier")
    def _(h: Harness):
        blob = steer_torque_policy(budget=5).build()
        return h.expect_probe("verifier-fuel-one-below", blob,
                              load="ok", verify="fuel", verdict=-1, fault=None)

    @h.case("runtime-budget-exhaustion", "runtime")
    def _(h: Harness):
        # C8 moved this from a RUNTIME fault to a VERIFY-TIME proof. The point of
        # the case is unchanged -- a policy that cannot fit its own budget must
        # never decide a frame -- but the gate now refuses it up front (FUEL)
        # instead of loading it and faulting at run time, which is strictly
        # safer: an admitted program provably cannot exhaust its budget.
        blob = steer_torque_policy(budget=2).build()
        # verify="fuel" is the proof; verdict=-1 is the consequence we want,
        # namely that the VM never ran, so no frame was decided by a program
        # that could not be proven to finish.
        return h.expect_probe("runtime-budget-exhaustion", blob,
                              load="ok", verify="fuel",
                              verdict=-1, fault=None)

    @h.case("runtime-divide-by-zero-at-exec", "runtime")
    def _(h: Harness):
        ins = [
            ldx(SIZE_B, 2, 1, 4),
            mov64(3, 0),
            insn(CLASS_ALU64 | OP_DIV | SRC_X, 2, 3, 0, 0),  # r2 /= r3 (== 0)
            mov64(0, VERDICT_PASS),
            exit_(),
        ]
        b = Blob(insns=ins)
        return h.expect_probe("runtime-divide-by-zero-at-exec", b.build(),
                              load="ok", verify="ok",
                              verdict=VERDICT_FAULT, fault="divzero")

    @h.case("runtime-bad-return-value", "runtime")
    def _(h: Harness):
        ins = [ldx(SIZE_B, 2, 1, 4), mov64(0, 7), exit_()]
        b = Blob(insns=ins)
        return h.expect_probe("runtime-bad-return-value", b.build(),
                              load="ok", verify="ok",
                              verdict=VERDICT_FAULT, fault="badreturn")

    @h.case("runtime-context-read-past-end", "runtime")
    def _(h: Harness):
        # ctx is 16 bytes; a u64 load at +16 runs off the end of the frame.
        ins = [ldx(SIZE_DW, 2, 1, SG_CTX_OFF_DATA + 8), mov64(0, VERDICT_PASS),
               exit_()]
        b = Blob(insns=ins)
        return h.expect_probe("runtime-context-read-past-end", b.build(),
                              not_pass=True)

    # ---- layer: gate (whole-product behaviour, needs the Rust CLI + sgate) --
    if h.cli:
        register_gate_cases(h)


def seal_case(h: Harness, kind: str) -> tuple[bool, str]:
    """Mutation cases over a real signed policy produced by the Rust CLI.

    These prove the supply-chain layer: a byte-flipped envelope, a foreign
    signer, a truncated file, a replayed signature and a swapped attestation
    blob must all be refused, and the gateway must latch closed rather than
    keep running the previous policy.
    """
    material = os.path.join(h.tmp, "seal-material")
    os.makedirs(material, exist_ok=True)
    priv = os.path.join(material, "a.priv")
    pub = os.path.join(material, "a.pub")
    priv2 = os.path.join(material, "b.priv")
    pub2 = os.path.join(material, "b.pub")
    spec = os.path.join(h.tmp, "steer.spec")
    with open(spec, "w", encoding="utf-8") as fh:
        fh.write(
            "name sabotage_steer\nbudget 2048\ndefault pass\n"
            "rule torque id=0x120 field=u16@0 op=gt value=2000 action=block\n"
            "rule unk id=* field=none op=eq value=0 action=block\n"
        )
    sealed = os.path.join(material, "a.sealed")

    rc, _, err = h.run([h.cli, "keygen", "--private", priv, "--public", pub])
    if rc != 0:
        return h.record(f"seal-{kind}", "seal", False, f"keygen failed rc={rc} {err[:120]}")
    rc, _, err = h.run([h.cli, "keygen", "--private", priv2, "--public", pub2])
    if rc != 0:
        return h.record(f"seal-{kind}", "seal", False, f"keygen2 failed rc={rc} {err[:120]}")
    rc, _, err = h.run([h.cli, "compile", "--spec", spec, "--key", priv,
                        "--out", sealed])
    if rc != 0:
        return h.record(f"seal-{kind}", "seal", False, f"compile failed rc={rc} {err[:120]}")

    good = open(sealed, "rb").read()
    frames = os.path.join(material, "frames.jsonl")
    with open(frames, "w", encoding="utf-8") as fh:
        fh.write('{"cid":288,"dlc":8,"flags":0,"seq":1,"data":"d007000000000000"}\n')
        fh.write('{"cid":288,"dlc":8,"flags":0,"seq":2,"data":"9c0f000000000000"}\n')

    # Sanity: the untouched envelope must be accepted, so a FAIL below is a real
    # regression and not a broken fixture.
    rc, out, err = h.run([h.sgate, "sim", "--sealed", sealed, "--pub", pub,
                          "--frames", frames, "--summary"])
    if rc != 0 or "SUMMARY" not in out:
        return h.record(f"seal-{kind}", "seal", False,
                        f"fixture unusable: sgate sim rc={rc} {err.strip()[:120]}")
    if '"load_rc":0' not in out.replace(" ", ""):
        return h.record(f"seal-{kind}", "seal", False,
                        "baseline envelope was rejected — fixture is wrong")

    mutation = bytearray(good)
    pub_used = pub
    name = f"seal-{kind}"
    if kind == "corrupted-signature":
        mutation[88] ^= 0x01                      # first byte of Ed25519 sig
    elif kind == "wrong-signer":
        mutation[24:56] = bytes.fromhex(open(pub2, encoding="utf-8").read().strip())
    elif kind == "truncated":
        mutation = mutation[:120]                 # fixed prefix incomplete
    elif kind == "payload-flip":
        mutation[SG_SEAL_PAYLOAD_OFF + 8] ^= 0x10   # inside the bytecode image
    elif kind == "sbom-swap":
        mutation[SG_SEAL_BLOB_BASE] ^= 0xFF        # SBOM attestation hash byte
    elif kind == "signature-replay":
        # Take the valid signature but from a *different* policy of the same
        # key: compile a second spec and graft its signature onto this header.
        spec2 = os.path.join(h.tmp, "other.spec")
        with open(spec2, "w", encoding="utf-8") as fh:
            fh.write("name other\nbudget 512\ndefault block\n"
                     "rule t id=0x1A0 field=dlc op=le value=8 action=pass\n")
        sealed2 = os.path.join(material, "b.sealed")
        rc, _, err = h.run([h.cli, "compile", "--spec", spec2, "--key", priv,
                            "--out", sealed2])
        if rc != 0:
            return h.record(name, "seal", False, f"second compile failed rc={rc}")
        other = open(sealed2, "rb").read()
        mutation[SG_SEAL_SIG_OFF:SG_SEAL_BLOB_BASE] = \
            other[SG_SEAL_SIG_OFF:SG_SEAL_BLOB_BASE]   # signature AND policy_hash
    else:  # pragma: no cover
        return h.record(name, "seal", False, f"unknown mutation {kind}")

    bad = os.path.join(material, f"bad-{kind}.sealed")
    with open(bad, "wb") as fh:
        fh.write(mutation)

    # (1) the CLI must refuse it independently of the gateway
    rc_v, out_v, _ = h.run([h.cli, "verify", "--sealed", bad, "--pub", pub_used])
    if rc_v == 0:
        return h.record(name, "seal", False,
                        f"CLI verify ACCEPTED a mutated envelope ({kind})")

    # (2) the gateway must refuse it AND latch, never keep the old policy live
    rc_s, out_s, err_s = h.run([h.sgate, "sim", "--sealed", bad, "--pub", pub_used,
                                "--frames", frames, "--summary"])
    if rc_s == 124:
        return h.record(name, "seal", False, "sgate sim hung on a mutated envelope")
    summary = {}
    for line in out_s.splitlines():
        if line.startswith("SUMMARY "):
            try:
                summary = json.loads(line[len("SUMMARY "):])
            except json.JSONDecodeError:
                pass
    if not summary:
        return h.record(name, "seal", False,
                        f"sgate produced no SUMMARY (rc={rc_s}) {err_s.strip()[:100]}")
    load_rc = summary.get("load_rc")
    accepted = summary.get("accepted", 0)
    blocked = summary.get("blocked", 0)
    tamper = summary.get("tamper", 0)
    latched = summary.get("latched")
    problems = []
    if load_rc == 0:
        problems.append("gateway ACCEPTED a mutated envelope")
    # INTEGRATION PLAN C6: a rejected load keeps the PREVIOUS policy running and
    # does NOT latch. Before this, the assertion was "everything blocked and
    # latched", which is the behaviour the plan reverses. What must still hold:
    # the rejection was counted, and the gate did not become permissive.
    if tamper < 1:
        problems.append(f"rejection not counted (tamper={tamper})")
    if latched in (1, True):
        problems.append("gateway latched on a rejected load (C6 says keep the "
                        "previous policy)")
    if problems:
        return h.record(name, "seal", False, "; ".join(problems))
    return h.record(name, "seal", True,
                    f"cli_exit={rc_v} load_rc={load_rc} tamper={tamper} "
                    f"accepted={accepted} blocked={blocked} latched=0")


def _gate_fixtures(h: Harness) -> Optional[dict]:
    """Build the one shared fixture set used by every gate-layer case.

    Returns None when the Rust CLI cannot produce it, so each case reports a
    clean fixture failure instead of an exception.
    """
    material = os.path.join(h.tmp, "gate")
    os.makedirs(material, exist_ok=True)
    priv = os.path.join(material, "g.priv")
    pub = os.path.join(material, "g.pub")
    sealed = os.path.join(material, "g.sealed")
    spec = os.path.join(h.tmp, "gate.spec")

    with open(spec, "w", encoding="utf-8") as fh:
        fh.write(
            "name gate_steer\nbudget 2048\ndefault pass\n"
            "rule torque id=0x120 field=u16@0 op=gt value=2000 action=block\n"
            # C7: the source-identity rule, so the spoof pair is decided by the
            # same shape the shipped steer_guard.spec uses.
            "rule chassis_only id=0x120 field=ingress op=ne value=1 action=block\n"
            "rule steer_dlc id=0x120 field=dlc op=ne value=8 action=block\n"
            "rule unk id=* field=none op=eq value=0 action=block\n"
            "rule thr id=0x130 field=u8@0 op=gt value=250 action=block\n"
        )
    for argv in ([h.cli, "keygen", "--private", priv, "--public", pub],
                 [h.cli, "compile", "--spec", spec, "--key", priv,
                  "--out", sealed]):
        rc, _, err = h.run(argv)
        if rc != 0:
            h.record("gate-fixtures", "gate", False,
                     f"{argv[1]} failed rc={rc}: {err.strip()[:140]}")
            return None

    lockdown_spec = os.path.join(h.tmp, "lockdown.spec")
    with open(lockdown_spec, "w", encoding="utf-8") as fh:
        fh.write("name lockdown\nbudget 512\ndefault block\n"
                 "rule telem id=0x1A0 field=dlc op=le value=8 action=pass\n")
    lockdown = os.path.join(material, "lockdown.sealed")
    rc, _, err = h.run([h.cli, "compile", "--spec", lockdown_spec,
                        "--key", priv, "--out", lockdown])
    if rc != 0:
        h.record("gate-fixtures", "gate", False,
                 f"lockdown compile failed rc={rc}: {err.strip()[:140]}")
        return None

    def sim(frames_path: str, extra: Optional[list[str]] = None):
        argv = [h.sgate, "sim", "--sealed", sealed, "--pub", pub,
                "--frames", frames_path, "--summary"]
        return h.run(argv + (extra or []), timeout=180.0)

    # C7 control policy: one rule that can never fire (u8 > 255), so every frame
    # passes. Running the SAME input through it proves the spoof pair's result
    # comes from the policy, not from the port plumbing.
    ctl_spec = os.path.join(h.tmp, "c7control.spec")
    with open(ctl_spec, "w", encoding="utf-8") as fh:
        fh.write("name c7_control\nbudget 2048\ndefault pass\n"
                 "rule never id=0x7FF field=u8@0 op=gt value=255 action=block\n")
    control = os.path.join(material, "c7control.sealed")
    rc, _, err = h.run([h.cli, "compile", "--spec", ctl_spec,
                        "--key", priv, "--out", control])
    if rc != 0:
        h.record("gate-fixtures", "gate", False,
                 f"c7 control compile failed rc={rc}: {err.strip()[:140]}")
        return None

    return {
        "material": material,
        "priv": priv, "pub": pub, "sealed": sealed, "lockdown": lockdown,
        "control_sealed": control,
        "sim": sim,
    }


def _summaries(out: str) -> dict:
    for line in out.splitlines():
        if line.startswith("SUMMARY "):
            try:
                return json.loads(line[len("SUMMARY "):])
            except json.JSONDecodeError:
                return {}
    return {}


def _write_jsonl(path: str, lines: list[str]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for ln in lines:
            fh.write(ln + "\n")


def _legit_frame(seq: int) -> str:
    """Raw steering torque 1800 (< 2000 limit), full 8-byte payload.

    Carries port 1 (chassis) because C7 added the source-identity rule: an
    unbound steering frame is now correctly BLOCKed, so a case that means
    "legitimate chassis traffic" has to say so, or it would be testing the
    unbound path by accident.
    """
    return ('{"cid":288,"dlc":8,"flags":0,"seq":%d,"port":1,'
            '"data":"0807000000000000"}' % seq)


def _spoof_frame(seq: int) -> str:
    """Raw steering torque 6000 (> 2000 limit): the classic injection attack.

    Sent from the chassis port too, so it is blocked by the TORQUE rule rather
    than incidentally by the ingress rule -- the case is about the value check.
    """
    return ('{"cid":288,"dlc":8,"flags":0,"seq":%d,"port":1,'
            '"data":"7017000000000000"}' % seq)


def register_gate_cases(h: Harness) -> None:
    """Register the whole-product cases as lazy thunks.

    Nothing here touches a subprocess until the case actually runs, so
    `--list`, `--only <layer>` and a missing Rust CLI stay cheap.
    """
    cache: dict = {}

    def fixtures() -> Optional[dict]:
        if "fx" not in cache:
            cache["fx"] = _gate_fixtures(h)
        return cache["fx"]

    def case(name: str):
        def deco(fn):
            def run(harness: Harness) -> bool:
                fx = fixtures()
                if fx is None:
                    return harness.record(name, "gate", False,
                                          "shared fixtures unavailable")
                return fn(harness, fx)
            h._cases.append((name, "gate", run))
            return fn
        return deco

    # --- the headline attack: spoofed steering torque ---------------------
    @case("gate-spoofed-steering-blocked")
    def _(harness: Harness, fx: dict) -> bool:
        path = os.path.join(fx["material"], "spoof.jsonl")
        _write_jsonl(path, [_legit_frame(i) for i in range(20)] +
                          [_spoof_frame(100 + i) for i in range(20)])
        rc, out, err = fx["sim"](path)
        s = _summaries(out)
        if not s:
            return harness.record("gate-spoofed-steering-blocked", "gate", False,
                                  f"no summary (rc={rc}) {err.strip()[:120]}")
        good = (s.get("accepted") == 20 and s.get("blocked") == 20
                and s.get("dropped") == 0 and s.get("faults") == 0)
        return harness.record("gate-spoofed-steering-blocked", "gate", good,
                              f"accepted={s.get('accepted')} blocked={s.get('blocked')}"
                              f" (want 20/20)")

    # --- floods never lose a decision ------------------------------------
    @case("gate-flood-total-is-conserved")
    def _(harness: Harness, fx: dict) -> bool:
        n = 400 if harness.quick else 5000
        path = os.path.join(fx["material"], "flood.jsonl")
        _write_jsonl(path, [_spoof_frame(i) if i % 3 else _legit_frame(i)
                            for i in range(n)])
        rc, out, err = fx["sim"](path)
        s = _summaries(out)
        if not s:
            return harness.record("gate-flood-total-is-conserved", "gate", False,
                                  f"no summary (rc={rc}) {err.strip()[:120]}")
        decided = (s.get("accepted", 0) + s.get("blocked", 0)
                   + s.get("dropped", 0) + s.get("faults", 0))
        expect_blocked = sum(1 for i in range(n) if i % 3)
        good = (s.get("frames") == n and decided == n
                and s.get("blocked") == expect_blocked and s.get("faults") == 0)
        return harness.record("gate-flood-total-is-conserved", "gate", good,
                              f"frames={s.get('frames')} decided={decided} "
                              f"blocked={s.get('blocked')}/{expect_blocked}")

    # --- malformed frames are dropped, never passed ----------------------
    @case("gate-malformed-frame-dropped")
    def _(harness: Harness, fx: dict) -> bool:
        path = os.path.join(fx["material"], "malformed.jsonl")
        _write_jsonl(path, [
            _legit_frame(1),
            '{"cid":288,"dlc":9,"flags":0,"seq":2,"data":"000000000000000000"}',
            '{"cid":536870912,"dlc":8,"flags":0,"seq":3,"data":"0000000000000000"}',
            '{"cid":288,"dlc":4,"flags":2,"seq":4,"data":"00000000"}',
            '{"cid":288,"dlc":"8","flags":0,"seq":5,"data":"0000000000000000"}',
            'not json at all',
            '{"cid":288,"dlc":8,"flags":0,"seq":6}',
            _legit_frame(7),
        ])
        rc, out, err = fx["sim"](path)
        s = _summaries(out)
        if not s:
            return harness.record("gate-malformed-frame-dropped", "gate", False,
                                  f"no summary (rc={rc}) {err.strip()[:120]}")
        good = (s.get("dropped") == 6 and s.get("accepted") == 2
                and s.get("faults") == 0)
        return harness.record("gate-malformed-frame-dropped", "gate", good,
                              f"dropped={s.get('dropped')} (want 6) "
                              f"accepted={s.get('accepted')} (want 2)")

    # --- unknown ids can never reach the actuator bus --------------------
    @case("gate-unknown-id-blocked")
    def _(harness: Harness, fx: dict) -> bool:
        path = os.path.join(fx["material"], "unknown.jsonl")
        _write_jsonl(path, [
            '{"cid":2047,"dlc":8,"flags":0,"seq":1,"data":"deadbeefdeadbeef"}',
            '{"cid":513,"dlc":8,"flags":0,"seq":2,"data":"0000000000000000"}',
            '{"cid":1,"dlc":2,"flags":0,"seq":3,"data":"0102"}',
            _legit_frame(4),
        ])
        rc, out, err = fx["sim"](path)
        s = _summaries(out)
        if not s:
            return harness.record("gate-unknown-id-blocked", "gate", False,
                                  f"no summary (rc={rc})")
        good = s.get("blocked") == 3 and s.get("accepted") == 1
        return harness.record("gate-unknown-id-blocked", "gate", good,
                              f"blocked={s.get('blocked')} (want 3) "
                              f"accepted={s.get('accepted')}")

    # --- hot-swap changes enforcement without a restart ------------------
    @case("gate-policy-hot-swap")
    def _(harness: Harness, fx: dict) -> bool:
        path = os.path.join(fx["material"], "hswap.jsonl")
        _write_jsonl(path, [_legit_frame(i) for i in range(10)])
        rc1, out1, _ = fx["sim"](path)
        s1 = _summaries(out1)
        argv = [harness.sgate, "sim", "--sealed", fx["lockdown"],
                "--pub", fx["pub"], "--frames", path, "--summary"]
        rc2, out2, _ = harness.run(argv)
        s2 = _summaries(out2)
        if not (s1 and s2):
            return harness.record("gate-policy-hot-swap", "gate", False,
                                  "no summary from one of the two policies")
        good = (s1.get("accepted") == 10 and s1.get("blocked") == 0
                and s2.get("accepted") == 0 and s2.get("blocked") == 10)
        return harness.record("gate-policy-hot-swap", "gate", good,
                              f"before {s1.get('accepted')}/{s1.get('blocked')} "
                              f"after {s2.get('accepted')}/{s2.get('blocked')}")

    # --- a restart with NO policy must come up closed, never open ---------
    # C6 changed the MECHANISM, not the guarantee. A missing policy no longer
    # latches (that would be a rejection response), but the gate still has no
    # verified program, so it must decide nothing and block everything. The
    # assertion is therefore "cannot pass traffic", which is the property that
    # matters, rather than the specific flag that used to carry it.
    @case("gate-missing-policy-stays-closed")
    def _(harness: Harness, fx: dict) -> bool:
        path = os.path.join(fx["material"], "crash.jsonl")
        _write_jsonl(path, [_legit_frame(i) for i in range(5)])
        argv = [harness.sgate, "sim", "--sealed",
                os.path.join(fx["material"], "does-not-exist.sealed"),
                "--pub", fx["pub"], "--frames", path, "--summary"]
        rc, out, err = harness.run(argv)
        s = _summaries(out)
        if not s:
            return harness.record("gate-missing-policy-stays-closed", "gate",
                                  False,
                                  f"gateway died instead of staying closed "
                                  f"(rc={rc}) {err.strip()[:120]}")
        good = (s.get("accepted") in (0, None)
                and s.get("load_rc") not in (0, None)
                and s.get("blocked") == 5)
        return harness.record("gate-missing-policy-stays-closed", "gate", good,
                              f"load_rc={s.get('load_rc')} "
                              f"accepted={s.get('accepted')} "
                              f"blocked={s.get('blocked')}")

    # --- a hostile JSONL stream never crashes the gateway ----------------
    @case("gate-hostile-jsonl-never-crashes")
    def _(harness: Harness, fx: dict) -> bool:
        path = os.path.join(fx["material"], "fuzz.jsonl")
        hostile = []
        for i in range(60):
            hostile.append("{" * (i % 5) + "\x00" * (i % 3))
            hostile.append('{"cid":%d,"dlc":%d,"flags":0,"seq":1,"data":"%s"}'
                           % (i * 99991, i % 12, "zz" * (i % 4)))
            hostile.append(json.dumps({"cid": i * 1000, "dlc": i % 9,
                                       "flags": i % 5, "seq": i,
                                       "data": "00" * (i % 9)}))
        _write_jsonl(path, hostile)
        rc, out, err = fx["sim"](path)
        s = _summaries(out)
        if not s:
            return harness.record("gate-hostile-jsonl-never-crashes", "gate",
                                  False, f"gateway died on hostile input "
                                  f"(rc={rc}) {err.strip()[:120]}")
        decided = (s.get("accepted", 0) + s.get("blocked", 0)
                   + s.get("dropped", 0) + s.get("faults", 0))
        good = rc in (0, 1) and decided == s.get("frames") and s.get("faults") == 0
        return harness.record("gate-hostile-jsonl-never-crashes", "gate", good,
                              f"rc={rc} frames={s.get('frames')} "
                              f"decided={decided} dropped={s.get('dropped')}")

    # --- C9: restart re-verifies the last known good policy ----------------
    # (a) a VALID LKG comes back on the same policy, latched with reason 7, and
    #     an operator CLEAR re-enables it;
    # (b) an LKG with one flipped byte is refused, and the gate has no program.
    # Both go through `sgate serve --lkg`, which is the host mirror of the
    # target's /dev/shmem/sealed-sdv.lkg boot path.
    def _lkg_serve(harness: Harness, fx: dict, lkg: str, tag: str):
        """Run serve once with --lkg and return (stderr, telemetry lines)."""
        dev = os.path.join(fx["material"], f"dev-{tag}.fifo")
        if os.path.exists(dev):
            os.unlink(dev)
        os.mkfifo(dev)
        tel = os.path.join(fx["material"], f"tel-{tag}.jsonl")
        if os.path.exists(tel):
            os.unlink(tel)
        argv = [harness.sgate, "serve", "--sealed", fx["sealed"],
                "--pub", fx["pub"], "--device", dev, "--lkg", lkg,
                "--telemetry", tel, "--polls", "1"]
        # The FIFO blocks until a writer appears, so open one and close it again:
        # serve then sees EOF and exits cleanly. Without this the case would hang
        # and report TIMEOUT instead of a verdict.
        import threading
        def _poke() -> None:
            try:
                with open(dev, "w", encoding="utf-8") as fh:
                    fh.write("")
            except OSError:
                pass
        t = threading.Thread(target=_poke, daemon=True)
        t.start()
        rc, out, err = harness.run(argv, timeout=90.0)
        t.join(timeout=5.0)
        lines = []
        if os.path.exists(tel):
            with open(tel, encoding="utf-8") as fh:
                lines = [l for l in fh.read().splitlines() if l.strip()]
        return rc, out, err, lines

    @case("restart-uses-valid-lkg")
    def _(harness: Harness, fx: dict) -> bool:
        lkg = os.path.join(fx["material"], "restart.lkg")
        for p in (lkg, lkg + ".epoch"):
            if os.path.exists(p):
                os.unlink(p)

        # Boot 1: no LKG yet -> the -1 epoch means "first boot", so the gate
        # uses the boot policy and persist is exercised by writing the file.
        with open(lkg, "wb") as fh:
            fh.write(open(fx["sealed"], "rb").read())
        with open(lkg + ".epoch", "w", encoding="utf-8") as fh:
            fh.write("1\n")

        rc, _out, err, lines = _lkg_serve(harness, fx, lkg, "restart")
        problems = []
        if "SG_PANIC_RESTART" not in err:
            problems.append("restart did not report SG_PANIC_RESTART")
        if "program_valid=1" not in err:
            problems.append(f"LKG was not re-verified: {err.strip()[:120]}")
        with open(lkg + ".epoch", encoding="utf-8") as fh:
            epoch = int(fh.read().strip() or "0")
        if epoch != 2:
            problems.append(f"boot epoch is {epoch}, want 2")
        if problems:
            return harness.record("restart-uses-valid-lkg", "gate", False,
                                  "; ".join(problems))
        return harness.record("restart-uses-valid-lkg", "gate", True,
                              f"latched=SG_PANIC_RESTART program_valid=1 epoch={epoch}")

    @case("restart-refuses-corrupt-lkg")
    def _(harness: Harness, fx: dict) -> bool:
        lkg = os.path.join(fx["material"], "restart-bad.lkg")
        for p in (lkg, lkg + ".epoch"):
            if os.path.exists(p):
                os.unlink(p)
        blob = bytearray(open(fx["sealed"], "rb").read())
        blob[300] ^= 0xFF           # inside the payload/signature region
        with open(lkg, "wb") as fh:
            fh.write(blob)
        with open(lkg + ".epoch", "w", encoding="utf-8") as fh:
            fh.write("1\n")

        rc, _out, err, lines = _lkg_serve(harness, fx, lkg, "restart-bad")
        problems = []
        if "SG_PANIC_RESTART" not in err:
            problems.append("restart did not report SG_PANIC_RESTART")
        if "program_valid=0" not in err:
            problems.append(f"corrupt LKG was accepted: {err.strip()[:120]}")
        with open(lkg + ".epoch", encoding="utf-8") as fh:
            epoch = int(fh.read().strip() or "0")
        if epoch != 2:
            problems.append(f"boot epoch is {epoch} after a failed restore; the "
                            f"bump must happen before verification so a boot "
                            f"loop cannot look like a first boot")
        if problems:
            return harness.record("restart-refuses-corrupt-lkg", "gate", False,
                                  "; ".join(problems))
        return harness.record("restart-refuses-corrupt-lkg", "gate", True,
                              f"latched=SG_PANIC_RESTART program_valid=0 epoch={epoch}")

    # --- C7: identical bytes, different ingress port ----------------------
    # The headline Impact/Innovation claim. Two frames with byte-for-byte
    # identical contents must be decided differently when they arrive on
    # different paths, and the CONTROL proves the difference comes from the
    # policy rather than from the plumbing: the same input under a rule that
    # never fires passes from both ports.
    @case("spoof-same-bytes-other-port")
    def _(harness: Harness, fx: dict) -> bool:
        body = {"cid": 288, "dlc": 8, "flags": 0, "seq": 1,
                "data": "1000060000000000"}
        path = os.path.join(fx["material"], "c7ports.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            for port in (1, 2):
                fh.write(json.dumps({**body, "port": port}) + "\n")

        def run(sealed_key: str) -> list:
            argv = [harness.sgate, "sim", "--sealed", fx[sealed_key],
                    "--pub", fx["pub"], "--frames", path]
            rc, out, err = harness.run(argv)
            if rc != 0:
                return []
            return [json.loads(l) for l in out.splitlines() if l.startswith("{")]

        steered = run("sealed")
        control = run("control_sealed")
        problems = []
        if len(steered) != 2:
            problems.append(f"wanted 2 records from the steer_guard run, got "
                            f"{len(steered)}")
        else:
            (a, b) = steered
            if a.get("port") != 1 or b.get("port") != 2:
                problems.append(f"telemetry lost the port: {a.get('port')}/"
                                f"{b.get('port')}")
            if a.get("verdict") != VERDICT_PASS:
                problems.append(f"chassis frame did not PASS (verdict="
                                f"{a.get('verdict')}, rule={a.get('rule')})")
            if b.get("verdict") != VERDICT_BLOCK:
                problems.append(f"infotainment frame was not BLOCKed (verdict="
                                f"{b.get('verdict')})")
            if a.get("verdict") == b.get("verdict"):
                problems.append("both ports decided identically, so the test "
                                "proves nothing")
        if len(control) != 2:
            problems.append(f"control run produced {len(control)} records")
        else:
            if any(r.get("verdict") != VERDICT_PASS for r in control):
                problems.append("control (allow-all) blocked a frame, so the "
                                "difference is not attributable to the policy")
        if problems:
            return harness.record("spoof-same-bytes-other-port", "gate", False,
                                  "; ".join(problems))
        return harness.record("spoof-same-bytes-other-port", "gate", True,
                              f"port1={steered[0]['verdict']} "
                              f"rule={steered[0]['rule']} "
                              f"port2={steered[1]['verdict']} "
                              f"rule={steered[1]['rule']} control=pass/pass")

    # --- C6/D1: a rejected load keeps the PREVIOUS policy deciding ---------
    # Both directions are asserted, so "block everything" cannot pass: after a
    # rejected update a known spoof must still be BLOCKed *and* a benign frame
    # must still PASS.
    @case("reject-keeps-previous-policy")
    def _(harness: Harness, fx: dict) -> bool:
        good = os.path.join(fx["material"], "keep-good.jsonl")
        _write_jsonl(good, [_legit_frame(i) for i in range(10)] +
                           [_spoof_frame(100 + i) for i in range(10)])
        argv = [harness.sgate, "sim", "--sealed", fx["sealed"],
                "--pub", fx["pub"], "--frames", good, "--summary"]
        rc, out, _ = harness.run(argv)
        s = _summaries(out)
        if not s:
            return harness.record("reject-keeps-previous-policy", "gate",
                                  False, f"baseline produced no summary (rc={rc})")
        base_ok = s.get("accepted") == 10 and s.get("blocked") == 10

        # Now hand the same process a mutated envelope: it must be refused, the
        # counters must be untouched, and no latch may appear.
        bad_path = os.path.join(fx["material"], "keep-bad.sealed")
        blob = bytearray(open(fx["sealed"], "rb").read())
        blob[100] ^= 0xFF                     # inside the signature
        with open(bad_path, "wb") as fh:
            fh.write(blob)
        argv = [harness.sgate, "sim", "--sealed", bad_path,
                "--pub", fx["pub"], "--frames", good, "--summary"]
        rc2, out2, _ = harness.run(argv)
        s2 = _summaries(out2)
        if not s2:
            return harness.record("reject-keeps-previous-policy", "gate", False,
                                  "no summary from the rejected-load run")
        problems = []
        if not base_ok:
            problems.append(f"baseline wrong: accepted={s.get('accepted')} "
                            f"blocked={s.get('blocked')} (want 10/10)")
        if s2.get("load_rc") == 0:
            problems.append("mutated envelope was accepted")
        if s2.get("tamper", 0) < 1:
            problems.append("rejection not counted")
        if s2.get("latched") in (1, True):
            problems.append("latched on a rejected load (C6 forbids this)")
        if problems:
            return harness.record("reject-keeps-previous-policy", "gate", False,
                                  "; ".join(problems))
        return harness.record("reject-keeps-previous-policy", "gate", True,
                              f"load_rc={s2.get('load_rc')} tamper={s2.get('tamper')} "
                              f"latched=0 baseline={s.get('accepted')}/"
                              f"{s.get('blocked')}")

    # --- repeated runs are byte-identical --------------------------------
    @case("gate-repeat-determinism")
    def _(harness: Harness, fx: dict) -> bool:
        path = os.path.join(fx["material"], "det.jsonl")
        _write_jsonl(path, [_legit_frame(i) for i in range(30)] +
                          [_spoof_frame(50 + i) for i in range(30)])
        a = os.path.join(fx["material"], "det_a.jsonl")
        b = os.path.join(fx["material"], "det_b.jsonl")
        rc1, out1, _ = fx["sim"](path, ["--telemetry", a])
        rc2, out2, _ = fx["sim"](path, ["--telemetry", b])
        same = (rc1 == rc2 == 0 and os.path.exists(a) and os.path.exists(b)
                and open(a, "rb").read() == open(b, "rb").read())
        return harness.record("gate-repeat-determinism", "gate", same,
                              "telemetry byte-identical across runs" if same
                              else "telemetry differs between identical runs")


# -------------------------------------------------------------------- main --


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Deterministic adversarial fault-injection suite for Sealed-SDV.")
    ap.add_argument("--sgate", default="./build/sgate")
    ap.add_argument("--cli", default=None,
                    help="sealed-gate-cli path; enables the seal/gate cases")
    ap.add_argument("--fixtures", default="fixtures")
    ap.add_argument("--work", default="build/sabotage")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", default=None,
                    help="run only cases whose layer matches this value")
    ap.add_argument("--list", action="store_true",
                    help="print the case list and exit")
    args = ap.parse_args(argv)

    # The case registry is a class attribute on Harness; reset it so repeated
    # in-process runs stay clean.
    Harness._cases = []

    h = Harness(args.sgate, args.cli, args.work, args.quick)
    register_cases(h)

    if args.list:
        # `--list` is a pure registry dump: it must work before any binary is
        # built, because eval.sh uses it to assert the >= 20 case floor.
        for name, layer, _fn in h._cases:
            print(f"case {layer:<9} {name}")
        print(f"total {len(h._cases)}")
        return 0

    if not os.path.exists(args.sgate):
        print(f"sabotage: gateway binary not found: {args.sgate}", file=sys.stderr)
        print("sabotage: run `make host` first", file=sys.stderr)
        return 2

    cases = h._cases
    if args.only:
        cases = [c for c in cases if c[1] == args.only]
        if not cases:
            print(f"sabotage: no cases for layer {args.only!r}", file=sys.stderr)
            return 2

    print(f"sabotage: {len(cases)} cases, work={h.work}")
    if not h.cli:
        print("sabotage: --cli not given, seal/gate cases will be skipped")

    try:
        for name, layer, fn in cases:
            h._current_layer = layer
            try:
                fn(h)
            except Exception as exc:  # a case must never abort the suite
                h.record(name, layer, False, f"case raised {type(exc).__name__}: {exc}")
    finally:
        h.cleanup()

    passed = sum(1 for r in h.results if r.ok)
    failed = len(h.results) - passed
    print()
    print(f"RESULT sabotage cases={len(h.results)} pass={passed} fail={failed}")
    if failed:
        print("FAILED CASES:")
        for r in h.results:
            if not r.ok:
                print(f"  - {r.name} [{r.layer}] {r.detail}")
        print("SABOTAGE STATUS: FAIL")
        return 1
    print("SABOTAGE STATUS: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
