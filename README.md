# Sealed-SDV — zero-trust hot-swappable CAN safety gate for QNX 8.0

**`qnx-bpf-gate`** · QNX Global Hackathon 2026 · Automotive & Mobility

A `/dev/can-gate` resource manager that decides which CAN frames reach an
actuator bus by running a **signed eBPF bytecode policy** in a deterministic,
non-JIT interpreter. New safety rule = new ~1 KB signed blob = one `devctl`
call. No recompile, no image swap, no restart — and a malformed or unsigned rule
leaves the gate **closed**, never open.

```
  infotainment ──┐                                    ┌──▶ actuator bus
   (untrusted)   ├── io_write(frames) ──▶ /dev/can-gate ──┤
  actuator brdg ─┘        (secpol-confined,             └──▶ telemetry (JSONL)
                           SCHED_FIFO dispatch)
                                │
        sealed policy ──devctl──┤  verify signature → framing → static verifier
        (Ed25519 + SHA-256)     │  → deterministic execution, 4096 insn budget
                                └─ fail-safe latch on any rejection
```

**Current status, stated up front:** the gateway runs on real QNX 8.0.
`can-gate` cross-compiles with the licensed SDP to `aarch64le` and has been
executed on a QEMU QNX 8.0 target: it attaches all three nodes, takes a signed
policy over `devctl`, decides frames, latches, restarts from the last known good
policy, and reports per-frame telemetry. Verified on target:

- identical bytes decide differently by ingress path (chassis PASS / infotainment
  BLOCK, plus an allow-all control proving the difference is the policy);
- a rejected policy load leaves the running policy in force;
- a restart re-verifies the stored policy and comes up latched, and a corrupt one
  is refused;
- 232 of 400 generated frames accepted, 56 blocked, identical to the host run.

`secpol/gate.pol` additionally compiles with SDP 8.0's own `secpolcompile`
(`eval.sh` → `secpol:compiles`). That is a grammar result: whether `procnto`
*enforces* the policy at run time still needs the policy inside the IFS.

Still pending, and not claimed: an end-to-end `ham` restart driven by `ham`, and
the `secpol` DENY path. Every published number is a functional pass/fail count of
our own gateway. See [Evidence of QNX Use](#evidence-of-qnx-use) and
`docs/COMPLIANCE.md`.

---

## Quick start (macOS or Linux)

```bash
git clone https://github.com/kketchup777-cpu/qnx-bpf-gate.git && cd qnx-bpf-gate
./eval.sh                     # clean build + unit suites + e2e + every sabotage case
```

Individually:

```bash
make host tests               # C gateway + 5 unit suites
make rust                     # Rust host CLI (zero external crates)
./build/sgate selftest

# 1. make an authoring key
sealed-gate-cli keygen --private /tmp/dev.priv --public /tmp/dev.pub

# 2. compile a safety policy spec into a signed envelope
sealed-gate-cli compile --spec dbc/policies/steer_guard.spec \
    --key /tmp/dev.priv --out /tmp/steer_guard.sealed --asm /tmp/steer_guard.asm

# 3. generate synthetic steering/throttle attack traffic
sealed-gate-cli attack --out /tmp/frames.jsonl --count 400 --seed 42 --profile mix

# 4. run the real C gateway against it
./build/sgate sim --sealed /tmp/steer_guard.sealed --pub /tmp/dev.pub \
    --frames /tmp/frames.jsonl --telemetry /tmp/telemetry.jsonl --summary

# 5. read the report
sealed-gate-cli view --telemetry /tmp/telemetry.jsonl --once
```

## The four layers

| Layer | Mechanism | What it refuses |
|---|---|---|
| **0 · provenance** | `SGSEALv1` envelope, Ed25519 (RFC 8032) + SHA-256 | wrong signer, tampered payload, replayed signature, swapped SBOM/DBC/toolchain attestations |
| **1 · framing** | `SGBF` header + sigblock CRC-32 | bad magic/ABI, bad sizes, bad rule table, non-zero padding, bad CRC, trailing bytes |
| **2 · verifier** | static proof of termination + memory safety | loops, unknown opcodes, out-of-range registers, bad stack access, store into the immutable frame context, unregistered helpers, policies that never read the frame |
| **3 · runtime** | deterministic interpreter | budget exhaustion, div-by-zero, out-of-range context read, bad return value → `FAULT` |

Each layer has its own status code, and the sabotage suite asserts **which
layer** rejected each attack. A rejection at the wrong layer counts as a failure:
a CRC error masking a verifier bug means the verifier is untested.

## Why this is a QNX project, not a Linux program that happens to compile

| QNX primitive | Where | What it buys |
|---|---|---|
| `resmgr_attach` / `io_write` / `devctl` | `c_gateway/src/sg_gate_qnx.c` | one auditable entry point; no shared-memory backdoor |
| `SCHED_FIFO` prio 63 dispatch thread | same | a flooding client cannot starve the decision loop |
| `secpol` types, `allow_attach`, custom class `can_gate` | `secpol/gate.pol` | only a process the policy names may attach the gate's paths, and the untrusted client type holds `send` and nothing else — no `observe`, no `load`, no `latch`, no `clear` [C11, T4] |
| `ham` | same | a killed gateway restarts **and comes up latched**, not fail-open |
| Message passing (`io_write` reply, `devctl`) | same | host UI needs no shared memory |
| Microkernel isolation | whole design | safety logic is OS-free (`sg_gate.c` has zero OS includes), so the same code is tested on the host |

The security property is the composition: an attacker who owns the infotainment
process still cannot reach the bus directly, cannot exceed the instruction
budget, and cannot load an unsigned policy.

## Repository map

```
c_gateway/include/      frozen ABI + contracts shared with the Rust tool
c_gateway/src/          the gateway: crypto, VM, state machine, QNX + POSIX drivers
c_gateway/tests/        C unit + conformance suites
c_gateway/qnx_stub/     host-only syntax shims (never used in a QNX build)
rust_cli/               sealed-gate-cli — keys, spec compiler, SBOM, attacks, view, --html
dbc/                    synthetic DBC + two reference policy specs
secpol/                 QNX security policy + install instructions
docs/                   ARCHITECTURE, CONTRACTS, COMPLIANCE, AI_DISCLOSURE, CODELAB, DEMO
codelab/                sources the codelab is rendered from + its host self-test
SUBMISSION.md           Devpost form answers
eval.sh                 the frozen verification gate
sabotage.py             adversarial fault-injection cases (every layer)
verify_claims.py        §4.6(i) language + metric-provenance gate
tests/host/             host-only text checks: §4.6(i) audit, secpol class lint
qnx_build.sh            SDP 8.0 cross-build (skips cleanly without Docker)
```

## Verification

```bash
./eval.sh            # everything; exits 0 only when every check passes
./eval.sh --quick    # skip the 5000-frame flood and million-byte hashes
python3 sabotage.py --list               # every case and its layer
python3 sabotage.py --only verifier      # one layer
python3 verify_claims.py --repo .        # compliance + provenance gate
```

`eval.sh` covers: clean rebuild with `-Werror`, zero-warning assertion, QNX
source syntax check, OS-freedom of the core, five C unit suites, gateway
selftest, Rust build/selftest/cargo-test, and the end-to-end path (spec → sealed
policy → C gateway → telemetry → report) including a byte-identical
determinism re-run and a hot-swap behaviour-change check.

## Evidence of QNX Use

Every claim below names the file, function and command that substantiates it,
and its actual verification status.

| Claim | File / function | Status |
|---|---|---|
| QNX resource manager: three nodes at `/dev/can-gate{,/in/chassis,/in/infotainment}` | `c_gateway/src/sg_gate_qnx.c` · `sg_qnx_run`, `resmgr_attach` | **verified on target** (QEMU QNX 8.0 aarch64le) |
| CAN frame ingestion via `io_write` | same · `sg_qnx_io_write` | **verified on target** |
| Hot-swap policy load via `devctl` | same · `sg_qnx_io_devctl`, `SG_DCMD_CANGATE_POLICY_LOAD` | **verified on target** |
| Single-threaded `SCHED_FIFO` dispatch at priority 63 | same · `SchedSet`, `dispatch_block`/`dispatch_handler` | **verified on target** |
| Sender identity from the path, not the bytes | same · `sg_qnx_ocb_ingress`; `field=ingress` | **verified on target**: identical bytes PASS rule 0 from chassis, BLOCK rule 2 from infotainment |
| Verify-then-swap: a rejected load keeps the running policy | `sg_gate_load_policy` (C6) | **verified on target**: rejected load, generation unchanged, traffic still decided by the old policy |
| Fuel bound proven, not faulted on | `sg_program_verify` (C8) | **verified on host + target** (unit + sabotage pair; `maxpath` in telemetry) |
| Restart re-verifies the last known good policy and comes up latched | `sg_gate_boot_from_lkg` (C9) | **verified on target**: `panic_reason=7`, epoch 1→2, CLEAR resumes; corrupt LKG refused |
| Out-of-process `ham` restart arming | `c_gateway/src/sg_ham_arm.c` | **cross-compiled for QNX 8.0 and host-tested** (end-to-end `ham` restart on target is T4) |
| `secpol` five-permission class enforced | `sg_gate_qnx.c` `SG_PERM_*` + `secpol/gate.pol` | **binding verified on target**; class names compared against the driver by eval; DENY path needs the policy in the IFS (T4) |
| `secpol` grammar | `secpol/gate.pol` | **verified on host**: SDP 8.0 `secpolcompile` accepts it, and rejects the previous invented grammar (`eval.sh` → `secpol:compiles`, `tests/host/secpol_compile.sh`) |
| Torque Envelope Gate dashboard (one self-contained HTML file) | `rust_cli/src/html.rs` · `view --html` | **verified on host** (golden structure test + §4.6(i) audit over the generated page) |
| eBPF interpreter, verifier, loader | `c_gateway/src/sg_vm.c` | **verified on host** (unit + sabotage suites) |
| Ed25519 / SHA-256 policy provenance | `c_gateway/src/sg_ed25519.c`, `sg_sign.c` | **verified on host** (RFC 8032 + FIPS vectors) |
| Fail-safe latch, counter integrity | `c_gateway/src/sg_gate.c` | **verified on host** (sabotage gate cases) |

The raw target logs are kept out of git, together with everything else that
came from the target run: the SDP image, the generated IFS, the cross-built
binaries and the SSH key (`.gitignore` covers all of them), because the IFS and
binaries contain licensed QNX material. Anyone with a QNX SDP 8.0 licence can
produce the same logs with `./qnx_build.sh` and a QEMU QNX 8.0 `aarch64le`
image, following the steps below. `SUBMISSION.md` and `docs/DEMO.md` quote the
relevant gateway lines from those logs verbatim.

Reproduce the target run:

```bash
# 0. prerequisites (see secpol/README.md §1 for the learning-then-secure workflow)
#    - Docker Desktop running with linux/amd64 emulation
#    - docker login gitlab.com   (the SDP image is credentialed; anonymous pull = 403)
#    - QNX SDP 8.0 in the container, so /opt/qnx800/qnxsdp-env.sh exists
#      (manual + licensed; never faked — the build SKIPs cleanly without it)

# 1. cross-compile
./qnx_build.sh                          # BUILD OK: staging/bin/can-gate (aarch64le, QNX 8.0)

# 2. build and boot a QEMU aarch64le image, then copy the binaries in
mkqnximage --type=qemu --arch=aarch64le --hostname=default --ssh-ident=<key>
qemu-system-aarch64 -machine virt,gic-version=2 -cpu cortex-a57 -smp 2 -m 1024M \
    -kernel output/ifs.bin -display none -serial file:/tmp/qnx-serial.log \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
    -device virtio-net-device,netdev=net0

# 3. functional check on the target (all SSH commands host-timeout wrapped:
#    a REPLY-blocked client cannot be killed until the server replies)
sgctl load /tmp/gate/steer_guard.sealed    # LOADED, generation=1
sgctl clear                                # CLEARED
sgsend chassis      /tmp/gate/identical.jsonl   # -> telemetry port=1 verdict=0 rule=0
sgsend infotainment /tmp/gate/identical.jsonl   # -> telemetry port=2 verdict=1 rule=2
sgctl stats                                # accepted=1 blocked=1
```

## Compliance

QNX Everywhere licence §4.6(i) forbids publishing performance or functional
evaluations of QNX-provided software. Every number this project publishes is a
functional count of **our own gateway and our own test suite** — frames blocked,
attack cases caught, unit checks passed. There are no OS-vs-OS comparisons, no
kernel latency figures, and no boot-time numbers. <!-- (quoted) names the excluded quantities -->
`verify_claims.py` enforces
this mechanically and fails `eval.sh` if such language appears.
Details: `docs/COMPLIANCE.md`.

AI assistance is disclosed in `docs/AI_DISCLOSURE.md`.

## Deliberately not built

No JIT (interpreter only, so no `PROT_EXEC` memory in a safety process). No real
CAN transceiver driver, no CAN FD, no AUTOSAR/SOME-IP, no multi-policy
arbitration. Scope stated so it can be judged honestly.

## Licence

Apache-2.0. eBPF ABI compatible with `iovisor/ubpf` (Apache-2.0); no uBPF source
is vendored — the interpreter, verifier and encoder are ours.
