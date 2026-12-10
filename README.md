# Sealed-SDV — a hot-swappable CAN safety gate for QNX 8.0

**`qnx-bpf-gate`** · QNX Global Hackathon 2026 · Automotive & Mobility · **[Watch the 2:27 live demo on QNX 8.0 under QEMU →](https://youtu.be/ZSMMkNdnmUQ)** · **[QNX Codelab PR #119 →](https://github.com/qnx/codelabs/pull/119)**

An in-range steering command can still be unsafe: did it come from the chassis
or the infotainment unit? Sealed-SDV takes the sender's ingress from the QNX
device node, not from a field the sender puts in the frame. A signed eBPF policy
can therefore pass the chassis frame and block the very same bytes on the
infotainment path. The prototype records decisions in telemetry; it does not
drive a physical CAN bus.

```text
/dev/can-gate/in/chassis       ─┐
                               ├─ io_write → policy VM → verdict + JSONL
/dev/can-gate/in/infotainment  ─┘
/dev/can-gate/ctl              ── devctl   → verify signature + program, then swap
```

**Verified on target, before permission hardening:** the earlier build on an
open QEMU QNX 8.0 `aarch64le` image attached all three nodes. Identical frame
bytes passed on chassis (rule 0) and were blocked on infotainment (rule 2). A rejected load kept the verified policy active. After
a manual process restart, the gate re-verified the last known good policy and
started latched. A corrupt stored policy left it latched with no valid program.

**Verified on target with the hardened gateway (`497dfaf`):**
- **T3 — copied development guest:** after the gate was killed, HAM started a new process with the same signed CAN policy. It stayed latched until an admin cleared it; then identical steering frames passed on chassis and were blocked on infotainment.
- **T4 — enforcing secure IFS:** with identical filesystem credentials, each producer could write only to its own ingress, and admin could inspect the control node. All six forbidden node opens returned `EPERM`; counters and policy info were unchanged.
- **T34 — both on one enforcing secure IFS, one boot:** under immutable system policy `f1b37b28`, the T4 matrix passed (six `EPERM` opens, counters unchanged). Admin loaded the signed policy from a read-only IFS file, HAM (`sg_ham_t`) was armed, and `kill -9` of PID `356371` was followed by a HAM-started `sg_gate_t` PID `905235` with the same CAN policy `0x9feab53c`, generation 1, latched (`panic_reason=7`). After admin clear, identical frames gave one chassis accept and one infotainment block, and the six forbidden opens still returned `EPERM`. No application role gained a permission; only the HAM types were added to the policy.

Two limits of that enforcing IFS: the signed policy ships read-only inside the boot image as `/proc/boot/active.sealed`, so loading a *new* policy there requires rebuilding the IFS or adding a read grant (T34 shows a restart onto the last known good policy, not a hot swap under enforcement), and the gate boots fail-safe latched (`panic_reason=5`, generation 0) until `sg_admin_t` loads the policy.

T3 and T4 ran on separate images; T34 repeats both on one. See the [target evidence and log digests](tests/target/EVIDENCE.md).

**Still pending, and not claimed:** recovery across a guest reboot, enforcement on a descriptor passed between types, admin mutations other than `load` and `clear` on the secure image, and an authenticated boot chain.

## Quick start (macOS or Linux)

From the root of a checkout, paste this block into Bash. It needs a C99 compiler,
GNU Make (invoked as `make`), `ar`, and Rust/Cargo (Rust 1.70 or newer). No QNX
licence or global CLI install is needed. The demo builds the tools, runs the
six C suites and gateway selftest, then signs and runs two policies against one
synthetic input file. It prints the path to the HTML report; open it in a browser.

```bash
(
  set -eu
  umask 077
  make host selftest rust
  CLI=./rust_cli/target/release/sealed-gate-cli
  DEMO=$(mktemp -d build/demo.XXXXXX)
  "$CLI" keygen --private "$DEMO/dev.priv" --public "$DEMO/dev.pub"
  "$CLI" attack --out "$DEMO/frames.jsonl" --count 400 --seed 42 --profile mix
  for policy in steer_guard_v1 steer_guard; do
    "$CLI" compile --spec "dbc/policies/$policy.spec" --key "$DEMO/dev.priv" \
      --out "$DEMO/$policy.sealed"
    ./build/sgate sim --sealed "$DEMO/$policy.sealed" --pub "$DEMO/dev.pub" \
      --frames "$DEMO/frames.jsonl" --telemetry "$DEMO/$policy.jsonl" --summary
  done
  "$CLI" view --telemetry "$DEMO/steer_guard.jsonl" --once
  "$CLI" view --telemetry "$DEMO/steer_guard.jsonl" \
    --html "$DEMO/dashboard.html" --spec dbc/policies/steer_guard.spec \
    --source 'Host simulator · synthetic CAN traffic'
  printf 'Open %s/%s/dashboard.html\n' "$PWD" "$DEMO"
)
```

**Host rerun, 400 input lines, seed 42, profile `mix`:**

| Signed spec | Accepted | Blocked | Dropped before policy execution |
|---|---:|---:|---:|
| `steer_guard_v1.spec` (values only) | 232 | 56 | 112 |
| `steer_guard.spec` (also checks ingress) | 213 | 75 | 112 |

The `SUMMARY` lines distinguish a malformed line (`dropped`) from a valid frame
refused by the policy (`blocked`). The additional 19 blocks are steering requests
that passed the value checks but not the sender check. In the current policy's
HTML report, 62 steering requests passed and 33 stopped. The host chart uses
synthetic ports and payloads. On QNX, the resource manager takes the port from
the opened node; target telemetry records the port and length, not the payload.

## What gets checked before a frame passes?

| Layer | Mechanism | Example rejection |
|---|---|---|
| Provenance | `SGSEALv1` envelope, Ed25519 and SHA-256 | Wrong signer, changed payload or attestation, signature copied from a different policy |
| Framing | `SGBF` header and CRC-32 | Bad magic, ABI, sizes, padding, CRC or trailing bytes |
| Static verifier | Instruction, control-flow and memory checks | Loop, write into frame context, unregistered helper, or a path that exceeds the declared budget |
| Execution | Non-JIT interpreter with an instruction budget | Out-of-range context read, division by zero or invalid verdict |

The sabotage suite checks *which* layer refused a bad input: a CRC rejection
would not demonstrate that the verifier caught a loop. Loading verifies before
swapping. A first boot without a valid policy stays closed; a rejected update
does not evict the old policy. Signatures authenticate the content, not its age:
there is no anti-rollback guarantee for an older, correctly signed envelope.

## Why QNX?

| QNX primitive | Role in the gate |
|---|---|
| Resource manager (`resmgr_attach`, `io_write`, `devctl`) | Two ingress nodes bind identity; a separate control node accepts policy and latch commands. |
| `SCHED_FIFO` | The gateway configures its single dispatch thread at priority 63. Policy swaps and frame decisions use that thread. |
| `secpol` and custom class `can_gate` | The policy grants `send_chassis` to the chassis type and `send_infotainment` to the infotainment type. Only the admin type gets `observe`, `load`, `latch`, `clear`. T4 checked which nodes each role could open; it did not exercise admin mutations. |
| High Availability Manager (HAM) | `sg-ham-arm` requests supervision from outside the gateway. T3 recorded HAM relaunching the gate after `SIGKILL`, without a manual relaunch or policy reload; T34 repeated this on the enforcing secure IFS, with HAM confined to its own `sg_ham_t` type and restarting through `secpollaunch`. |
| Message passing | A writer submits frames without sharing gateway memory; a controller uses `devctl` to read counters or update policy. |

## Repository map

```text
c_gateway/include/      ABI shared with the Rust tool
c_gateway/src/          signature, verifier, VM, state machine, QNX and host drivers
c_gateway/tests/        six C suites: crypto, VM, gate, frames, conformance, send parity
c_gateway/qnx_stub/     host-only syntax shims; not linked on the target
rust_cli/               sealed-gate-cli: keys, compiler, SBOM, generator, text/HTML viewer
dbc/                    synthetic DBC and three policy specs (see below)
secpol/                 security policy and enforcing-image setup
docs/                   architecture, contracts, compliance, AI disclosure, demo and codelab
codelab/                codelab sources and host self-test
SUBMISSION.md           submission details and excerpts from target runs
eval.sh                 verification entry point
sabotage.py             layer-specific fault injection
verify_claims.py        licence wording and metric provenance checks
tests/host/             host checks including policy grammar and permission names
qnx_build.sh            licensed SDP 8.0 cross-build
```

In `dbc/policies/`, `steer_guard_v1.spec` checks frame values without testing
the sender. `steer_guard.spec` also requires steering to come from chassis.
`actuator_lockdown.spec` blocks by default and allows only telemetry.

## Verification

```bash
./eval.sh                         # clean rebuild, suites, end-to-end checks and fault injection
./eval.sh --quick                 # shorter sabotage run
python3 sabotage.py --list        # cases and expected rejection layers
python3 verify_claims.py --repo . # compliance and provenance checks
```

The full host verification also needs Python 3 and Git. `eval.sh` prints PASS,
FAIL and SKIP separately: a missing licensed SDP skips the cross-build and
`secpolcompile` checks. The codelab needs network access on its first run to
fetch pinned uBPF sources and, on Linux, the OpenSSL development headers and
library (`libssl-dev` on Debian/Ubuntu). The codelab builds a separate teaching
gateway, not the `sgctl`/`sgsend` service described here. Host checks include a
byte-for-byte determinism rerun, an allow-all control for the two-port test, and
rendering telemetry as self-contained HTML. Running them does not boot QNX.

## Evidence of QNX use

The first five target rows describe T2, an earlier build on an open image. T3, T4 and T34 used the signed gateway from `497dfaf`, not the `cg-ctl` tutorial. The host checks do not boot any of these images.

| Evidence | Where to look | What was observed |
|---|---|---|
| QNX target: attach, load and evaluate | `c_gateway/src/sg_gate_qnx.c` (`sg_qnx_run`, `sg_qnx_io_devctl`, `sg_qnx_io_write`); `sgctl info` / `stats` | `/dev/can-gate/ctl`, `/dev/can-gate/in/chassis`, `/dev/can-gate/in/infotainment`; signed policy activated without a restart. |
| QNX target: two ingress paths | `sgsend` and telemetry; ingress is derived from the node attribute (`sg_qnx_ingress` in the current driver) | Same `cid=288` and bytes: `port=1 verdict=0 rule=0`, `port=2 verdict=1 rule=2`. This tests the policy after a node is opened, not who may open it. |
| QNX target: four-rule `steer_guard_v1.spec` | `sgctl stats` | The recorded run reported `accepted=232 blocked=56 dropped=0`. `sgsend` sends only parseable frames; its skipped input lines are not drops at the target gate. |
| QNX target: hot-load failure | `sg_gate_load_policy`; `sgctl info` | Rejected load, generation unchanged, previous policy still deciding frames. |
| QNX target: manual restart | `sg_gate_boot_from_lkg`; `sgctl info` and `clear` | Valid stored policy re-verified, latched for restart; clear resumed operation. Corrupt store: no valid policy. |
| T3: HAM, copied development guest with policy pushed after boot | [Target evidence](tests/target/EVIDENCE.md): `sg-ham-arm`, `sgctl info`, telemetry | `CONDDEATH` registered for PID `659478`; after `SIGKILL`, HAM started PID `790550`. All three nodes returned with CAN policy `0x9feab53c`, generation 1, `panic_reason=7`. After admin clear: 1 accepted, 1 blocked. |
| T4: access control, enforcing secure IFS | [Target evidence](tests/target/EVIDENCE.md): secure build, live type and node-open matrix | Immutable system policy `f7a78efd`; gate type `sg_gate_t`. Both producers wrote 16 bytes to their own node; admin read `info`/`stats`. Both cross-ingress opens, both producer opens of `ctl` and both admin ingress opens failed with `EPERM`. |
| T34: HAM restart **and** access matrix on one enforcing secure IFS, one boot | [Target evidence](tests/target/EVIDENCE.md): [`t34-unified.guest`](tests/target/t34-unified.guest), [`t34-ham.pol`](tests/target/t34-ham.pol), transcript digest | Immutable system policy `f1b37b28`. Six `EPERM` opens with equal DAC, counters unchanged. HAM as `sg_ham_t` restarted killed PID `356371` as `sg_gate_t` PID `905235`: policy `0x9feab53c`, generation 1, `latched=1 panic_reason=7`. After admin clear: 1 accepted, 1 blocked; the six opens still `EPERM`. |
| Host: safety core and instruction budget | `make selftest`, `./eval.sh`, `sabotage.py` | Cryptographic vectors, verifier rejection, counter conservation and fail-safe behavior. `sgate sim --summary` reports `maxpath` and `budget`. |
| Licensed host tools: permission binding and HAM helper | `tests/host/lint_secpol_class.sh`, `tests/host/secpol_compile.sh`, `./qnx_build.sh` | Permission names match the driver; the real SDP compiler accepts the policy; the tools cross-build. These checks do not exercise a secure IFS or a HAM restart. |

[Submission details](SUBMISSION.md) quote the target output. The licensed image
and binaries, unredacted guest logs and SSH keys are not distributed.

### Run the two-port check on a provisioned QNX target

This optional interactive check is not the T4 transcript: T4 launched roles from trusted image startup, not from a privileged SSH login.
Prerequisites:

- A licensed SDP 8.0 Docker image (`qcc`, `mkqnximage`, security policy support).
  Below, `qnx-sdp:8.0` contains `/opt/qnx800/qnxsdp-env.sh`; Apple Silicon needs
  linux/amd64 emulation. Continue only after `qnx_build.sh` reports `BUILD OK`.
  `SKIPPED:` means nothing was built.
- A fresh QEMU `aarch64le` guest booted with a reviewed **system-wide** secure
  policy incorporating `secpol/gate.pol`, **not** the standalone fragment or a
  stock open IFS. The gate fails closed if it cannot open the installed policy
  or its process type is not `sg_gate_t`. The image must support the six
  permissions, device attachments, and `on -T` launches for all four roles.
  See the [secure-image workflow](secpol/README.md). The sample also assumes
  the launcher and types have the necessary filesystem access to `/tmp/gate`.
- An SSH login authorized for those typed launches. The commands assume sshd
  is forwarded to `127.0.0.1:2222`, `root` is the configured launcher, and
  `GUEST_KEY` names the host-side private SSH key whose public key was installed
  in the image. Verify and record the SSH host key before transfer. The host commands use Perl to bound each SSH invocation; do not add login type transitions to an image just to run this example.

From the repo root, in **one host Bash session**, prepare the policy and a single
in-range frame. The SSH identity is separate from the policy authoring key;
the private policy key stays on the host.

```bash
make host rust
SDP_IMAGE=qnx-sdp SDP_TAG=8.0 ./qnx_build.sh
WORK=$(mktemp -d "$PWD/build/guest.XXXXXX")
CLI=./rust_cli/target/release/sealed-gate-cli
(umask 077; "$CLI" keygen --private "$WORK/dev.priv" --public "$WORK/dev.pub")
"$CLI" compile --spec dbc/policies/steer_guard.spec --key "$WORK/dev.priv" \
  --out "$WORK/steer_guard.sealed"
printf '%s\n' '{"cid":288,"dlc":8,"flags":0,"seq":1,"data":"1000060000000000"}' \
  > "$WORK/identical.jsonl"
```

Transfer the three binaries and inputs, start the typed gate, then submit the
same bytes on both ingress paths. No `port` field is provided by either client.

```bash
(
  set -euo pipefail
  guest() {
    perl -e 'alarm 20; exec @ARGV' -- ssh -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 \
      -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o BatchMode=yes -p 2222 \
      -i "${GUEST_KEY:?set GUEST_KEY to the authorized SSH key path}" root@127.0.0.1 "$@"
  }
  COPYFILE_DISABLE=1 tar -cf - -C staging/bin can-gate sgctl sgsend \
    -C "$WORK" dev.pub steer_guard.sealed identical.jsonl | guest 'mkdir -p /tmp/gate && cd /tmp/gate && tar -xf -'
  guest 'set -e
    cd /tmp/gate
    on -T sg_gate_t /tmp/gate/can-gate -k /tmp/gate/dev.pub -l /tmp/gate/telemetry.jsonl </dev/null >gate.log 2>&1 &
    pid=$!
    until on -T sg_admin_t /tmp/gate/sgctl info; do kill -0 "$pid"; sleep 1; done
    on -T sg_admin_t /tmp/gate/sgctl load /tmp/gate/steer_guard.sealed
    on -T sg_admin_t /tmp/gate/sgctl clear
    on -T sg_chassis_t /tmp/gate/sgsend chassis /tmp/gate/identical.jsonl
    on -T sg_infotain_t /tmp/gate/sgsend infotainment /tmp/gate/identical.jsonl
    on -T sg_admin_t /tmp/gate/sgctl stats
    tail -n 2 /tmp/gate/telemetry.jsonl'
)
```

For a fresh gate, the expected result is one accepted and one blocked frame.
Those verdicts alone do not show isolation. In T4, a typed probe also tried to open the other roles’ nodes with the same EUID, EGID and groups as an authorized caller. Refusal occurred at `open()`, before any unauthorized write or `devctl`. T4 did not test passed descriptors, control mutations or authenticated boot.

## Compliance and scope

QNX Everywhere licence §4.6(i) forbids publishing evaluations of QNX-provided
software. All decision counts here describe our gateway; none evaluates the OS.
See [COMPLIANCE.md](docs/COMPLIANCE.md) and [AI disclosure](docs/AI_DISCLOSURE.md).

No JIT, real CAN transceiver driver, CAN FD, AUTOSAR/SOME-IP or multi-policy
arbitration. Apache-2.0; the interpreter, verifier and encoder are ours. No
uBPF source is vendored.
