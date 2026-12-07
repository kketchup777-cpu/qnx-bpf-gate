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

**Current status, stated up front:** the full gateway logic, the Rust host
toolchain, and the 37-case adversarial suite run and pass **natively on macOS
today**. The QNX-specific paths (`resmgr_attach`, `devctl`, `SCHED_FIFO`, `ham`,
`secpol`) are written and syntax-checked, and are **not yet executed on a QNX 8.0
target**. One of them has now been through real QNX tooling without a target:
`secpol/gate.pol` compiles with SDP 8.0's own `secpolcompile`, run in the local
SDP container (`eval.sh` → `secpol:compiles`). That is a grammar result only —
whether procnto enforces the policy still needs the target. See
[Evidence of QNX Use](#evidence-of-qnx-use) for exactly what is pending and
the commands that will close it.

---

## Quick start (macOS or Linux, ~60 seconds)

```bash
git clone <repo> && cd qnx-bpf-gate
./eval.sh                     # clean build + unit suites + e2e + 37 sabotage cases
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
docs/                   ARCHITECTURE, CONTRACTS, COMPLIANCE, AI_DISCLOSURE
eval.sh                 the frozen verification gate
sabotage.py             37 adversarial fault-injection cases
verify_claims.py        §4.6(i) language + metric-provenance gate
tests/host/             host-only text checks: §4.6(i) audit, secpol class lint
qnx_build.sh            SDP 8.0 cross-build (skips cleanly without Docker)
```

## Verification

```bash
./eval.sh            # everything; exits 0 only when every check passes
./eval.sh --quick    # skip the 5000-frame flood and million-byte hashes
python3 sabotage.py --list               # the 37 cases and their layers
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
| QNX resource manager at `/dev/can-gate` | `c_gateway/src/sg_gate_qnx.c` · `sg_qnx_run`, `resmgr_attach` | **pending target verification** |
| CAN frame ingestion via `io_write` | same · `gate_io_write` | **pending target verification** |
| Hot-swap policy load via `devctl` | same · `gate_io_devctl`, `SG_DCMD_CANGATE_POLICY_LOAD` | **pending target verification** |
| `SCHED_FIFO` dispatch priority | same · `SchedSet(0, SG_SCHED_PRIO, SCHED_FIFO, NULL)` | **pending target verification** |
| `ham` restart supervision | same · `sg_qnx_ham_attach` | **pending target verification** |
| `secpol` grammar | `secpol/gate.pol` | **verified on host**: SDP 8.0 `secpolcompile` accepts it, and rejects the previous invented grammar (`eval.sh` → `secpol:compiles`, `tests/host/secpol_compile.sh`) |
| `secpol` confinement (enforcement) | `secpol/gate.pol` + the binding's checks | **pending target verification** (T4) |
| Torque Envelope Gate dashboard (one self-contained HTML file) | `rust_cli/src/html.rs` · `view --html` | **verified on host** (golden structure test + §4.6(i) audit over the generated page) |
| eBPF interpreter, verifier, loader | `c_gateway/src/sg_vm.c` | **verified on host** (unit + sabotage suites) |
| Ed25519 / SHA-256 policy provenance | `c_gateway/src/sg_ed25519.c`, `sg_sign.c` | **verified on host** (RFC 8032 + FIPS vectors) |
| Fail-safe latch, counter integrity | `c_gateway/src/sg_gate.c` | **verified on host** (sabotage gate cases) |
| Hot-swap changes enforcement without restart | `sg_gate_load_policy` | **verified on host** (`gate-policy-hot-swap`) |

Exact remaining target steps (`docs/COMPLIANCE.md` §5):

```bash
# 0. prerequisites (see secpol/README.md §1 for the learning-then-secure workflow)
#    - Docker Desktop running with linux/amd64 emulation
#      (confirmed here: `docker run --rm --platform linux/amd64 alpine:3.20 uname -m`
#       prints x86_64 on an aarch64 engine)
#    - docker login gitlab.com   (the SDP image is credentialed; anonymous pull = 403)
#    - QNX SDP 8.0 installed into the container via QNX Software Center so that
#      /opt/qnx800/qnxsdp-env.sh exists  (manual + licensed; never faked)

# 1. cross-compile for QNX 8.0 aarch64le
./qnx_build.sh              # prints SKIPPED + the exact missing step, exit 0

# 2. boot a QEMU aarch64le image and install the binary
mkqnximage --type=qemu --arch=aarch64le
qemu-system-aarch64 -machine virt -cpu cortex-a72 -m 1G -nographic \
    -kernel output/ifs.bin

# 3. verify on target
pidin | grep can-gate          # process is attached
ls -l /dev/can-gate            # resource manager is live
kill -9 $(pidof can-gate)      # ham restarts it, and it comes up latched
```

## Compliance

QNX Everywhere licence §4.6(i) forbids publishing performance or functional
evaluations of QNX-provided software. Every number this project publishes is a
functional count of **our own gateway and our own test suite** — frames blocked,
attack cases caught, unit checks passed. There are no OS-vs-OS comparisons, no
kernel latency figures, and no boot-time numbers. `verify_claims.py` enforces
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
