# Sealed-SDV — architecture

`qnx-bpf-gate` for the QNX Global Hackathon (Automotive & Mobility).

This document explains the design. `docs/CONTRACTS.md` is the byte-level spec;
`docs/COMPLIANCE.md` is the QNX License §4.6(i) argument. Read this file for the
*why*.

---

## 1. The problem this actually solves

A zonal gateway in a software-defined vehicle owns one job: decide which CAN
frames are allowed to reach an actuator bus. Today that decision is compiled
into C and burned into the image. Changing it means a new build, a new IFS, and
a reboot — which means a safety rule cannot be tuned in the field, cannot be
rolled back quickly, and cannot be reviewed by anyone who did not write the
driver.

Three consequences matter for us:

1. **Rule changes are reboot-shaped.** A dealer fix or an OTA safety tweak is a
   full image delta.
2. **Rule authorship is driver authorship.** Changing "steering torque above
   2000 counts is a spoof" requires editing C, recompiling, and trusting the
   compiler run.
3. **A bad rule change has no safe landing state.** If the new filter is
   malformed, the naive implementation replaces the filter and *less* filtering
   happens.

Sealed-SDV makes the filtering rule a **signed bytecode program** loaded into a
deterministic interpreter that already lives inside the resource manager. New
rule = new 1 KB signed blob = one `devctl`. No process restart, no image swap,
and a malformed rule leaves the gate *closed*, not open.

## 2. Why eBPF, and why an interpreter

eBPF is the right shape because it is a **total language**: no loops, bounded
instruction count, no host calls, no memory outside a fixed stack. A verifier
can prove termination and memory safety statically, which is exactly the
property a safety rule needs. That is why the kernel world converged on it for
packet filtering.

We deliberately do **not** JIT. A JIT would mean `PROT_EXEC` memory in a
security-sensitive process and architecture-specific code that has to be
re-validated per target. The measured cost of interpretation is irrelevant
here: evaluation counts are functional (frames decided), not timing claims, and
the instruction budget makes the worst case bounded by construction.

uBPF (`iovisor/ubpf`, Apache-2.0) is the reference ABI. Our encoder, opcodes,
register layout and helper-call convention match it so that a policy can be
authored by standard tooling, but the load/verify/exec pipeline is our own
code so it can be reasoned about and tested on the host.

## 3. The four layers, and what each one refuses

```
        sealed envelope            bytecode image              CAN frame
   ┌──────────────────────┐   ┌─────────────────────┐   ┌──────────────────┐
   │ SGSEALv1 + Ed25519   │──▶│ SGBF header + rules │──▶│ vm_exec(ctx)     │
   │ SHA-256(payload)     │   │ + sigblock CRC-32   │   │ 4096 insn budget │
   └──────────────────────┘   └─────────────────────┘   └──────────────────┘
         layer 0: who           layer 1: framing          layer 3: runtime
         layer 2: what (static verifier)
```

| Layer | Refuses | Failure mode |
|---|---|---|
| **0 seal** | wrong signer, tampered payload, mismatched attestations, replayed signature | latch, increment `tamper` |
| **1 framing** | bad magic/ABI, bad sizes, bad rule table, non-zero padding, bad CRC, trailing bytes | latch, increment `tamper` |
| **2 verifier** | unknown opcode, out-of-range register, backward jump, no `EXIT`, unreachable code, bad stack access, store into the frame context, unregistered helper, immediate div-by-zero, missing frame read | latch, increment `tamper` |
| **3 runtime** | budget exhaustion, runtime div-by-zero, out-of-range context read, bad return value | `verdict = FAULT`, increment `faults` |

The layering is not decoration. `sabotage.py` asserts *which* layer rejected
each case, because a rejection at the wrong layer is a real defect: a CRC error
that masks a verifier bug means the verifier is untested.

### Why the grant rule exists

The verifier refuses a program that never reads the CAN frame. Without that
rule, `EXIT r0=0` is a legal policy, which means "pass everything" is a valid
safety update that passes every other check. The grant rule forces every policy
to look at the frame it is judging, which makes "pass everything" impossible to
express by accident.

## 4. Fail-safe posture: the latch

State is deliberately not a boolean "is the policy good". It is:

```
latched = true   ⇒  every frame is BLOCKed, no policy runs
program_valid    ⇒  only true after a full load+verify of a signed blob
```

Both start closed. `sg_gate_init()` installs a built-in program that blocks
everything, so even the "no policy yet" case is a real interpreter run rather
than a special case.

**A rejected policy load latches the gate.** This looks aggressive, and it is
the point: in a vehicle, a failed safety-rule update is a safety event, not a
no-op. Silently continuing on the previous policy would mean the operator
believes a new rule is active when it is not. Instead:

1. The load fails, the failure is counted in `tamper`, the latch fires.
2. Traffic stops (blocked, not dropped — the caller gets an explicit verdict).
3. Recovery is explicit: `LATCH_CLEAR` with the operator token, then a fresh
   signed load.

Recovery from a crash is the same path, which is why `ham` restart semantics and
policy-load semantics share one code path and one set of counters.

## 5. Hot-swap without tearing

The policy image lives in a fixed buffer *inside* the gate, and the program
handle aliases that buffer. A load is:

```
1. copy sealed bytes into the gate's own buffer        (no aliasing of caller)
2. verify signature + hash + framing + verifier        (pure, read-only)
3. set program pointer, bump generation                (single assignment)
4. set program_valid = 1                               (single assignment)
```

The evaluator is single-threaded by construction: one resource-manager dispatch
thread at `SCHED_FIFO`, exactly the QNX discipline for `io_write`. So the
"atomic swap" is a store to `program_valid`, and no frame can ever be evaluated
against a half-written program — there is no second reader.

This is why `sg_gate.c` has zero OS dependencies: the safety argument does not
depend on locking primitives, so it also does not depend on the OS.

## 6. Priority separation (the QNX part that is not cosmetic)

Two callers with very different trust levels write to the same device:

| Caller | Type | Intent |
|---|---|---|
| `actuator-bridge` | trusted, `SCHED_FIFO` 40 | legitimate steering/throttle frames |
| `infotainment-client` | untrusted, normal priority | possibly spoofing or flooding |

QNX gives us the isolation the design needs, and the design uses all of it:

* **`resmgr_attach` + `io_write`** — the only way in. No shared memory, no
  backdoor.
* **`SCHED_FIFO` at priority 63** for the dispatch thread, so the gateway is
  never starved by a flooding client. This is a delivery guarantee about *our*
  loop, not a claim about the kernel.
* **`secpol`** — the untrusted client type is granted exactly "open
  `/dev/can-gate` and write", nothing else. A compromised infotainment process
  cannot reach the actuator bus by any other route.
* **`ham`** — if the gateway dies, it is restarted, and it comes up in the
  closed posture from §4. The restart is not a fail-open.
* **Message passing** — telemetry leaves as `io_write` reply bytes and
  `devctl`, so the host UI needs no shared-memory coupling.

The security property is the *composition*: an attacker who wins the
infotainment process still cannot (a) reach the bus directly, (b) exceed the
verifier's instruction budget, or (c) load an unsigned policy. Removing any one
of the four weakens the whole.

## 7. Determinism as a testable property

Every decision path is clock-free, RNG-free, allocation-free, and
thread-free. That buys three concrete things:

1. `sgate sim` twice on the same input produces **byte-identical** telemetry.
   `eval.sh` asserts this with `cmp`.
2. The host test suite exercises the *same* `sg_gate.c` that runs on the target.
   Not a mock, not a reimplementation.
3. A sabotage case can name the exact layer and status code that must reject an
   attack, so a regression cannot be hidden by another layer's check.

## 8. What is deliberately not built

Stated plainly so the scope is honest:

* **No JIT.** Interpreter only; W^X discipline is a design choice, not an
  optimisation gap.
* **No real CAN hardware.** Frames arrive as packed structs over `io_write`;
  a SocketCAN/vdev bridge is a one-file adapter and out of scope.
* **No CAN FD**, no AUTOSAR/SOME-IP. Classic 8-byte frames only.
* **No multi-policy arbitration.** One active policy; the generation counter and
  policy hash make it auditable, but there is no parallel rule engine.
* **`secpol` is demonstrated under the default policy** if a custom IFS rebuild
  is unavailable in the remaining time; `secpol/README.md` says exactly what was
  and was not exercised. The confinement *argument* does not change, but the
  claim of "we ran it" would, so we do not make it until we have.

## 9. Component map

```
c_gateway/include/     frozen ABI + contracts shared with the Rust host tool
c_gateway/src/
  sg_crc32.c           transport integrity
  sg_sha256.c          provenance + policy identity
  sg_sha512.c          Ed25519 internal hash
  sg_ed25519.c         signature verification (RFC 8032)
  sg_sign.c            SGSEALv1 envelope: parse + verify order
  sg_vm.c              load / verify / exec  (the deterministic engine)
  sg_gate.c            state machine, counters, latch, telemetry  (OS-free)
  sg_gate_posix.c      host driver (macOS/Linux)
  sg_gate_qnx.c        QNX 8.0 resmgr / devctl / SCHED_FIFO / ham   (__QNX__)
  sg_main.c            `sgate` CLI: selftest, sim, serve, probe
rust_cli/src/          `sealed-gate-cli`: keys, spec compiler, SBOM, attacks, view
dbc/                   synthetic DBC + two reference policy specs
secpol/                QNX security policy + how to install it
eval.sh                frozen verification gate
sabotage.py            adversarial fault-injection suite
verify_claims.py       §4.6(i) language and provenance gate
```
