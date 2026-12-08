# Devpost submission — QNX Global Hackathon 2026

Paste-ready answers for every field of the Devpost form, in form order. All links and
figures in this file are final (public YouTube demo: 2:42, under the 3:00 judged window).

Host results come from `./eval.sh`. The quoted target output is historical: it comes from a prior gateway revision running on a QEMU image without an enforcing security policy, not the current hardened binary. We do not publish evaluations of QNX-provided software (licence §4.6(i)).

---

## Project name

```
Sealed-SDV (qnx-bpf-gate)
```

## Elevator pitch

```
A QNX 8.0 resource manager that decides which CAN frames reach the actuator bus by running a signed eBPF policy. Swap the rule over devctl while it runs; a bad update leaves the last verified rule in force.
```

## Category

**Automotive & Mobility**

Bonus consideration, **Best Codelab / Tutorial**: `docs/CODELAB.md` is a draft
codelab in the `qnx/codelabs` front-matter format ("Hot-Reloadable Safety Filters
on QNX 8.0 with uBPF and Resource Managers", author `kketchup777-cpu`). It walks a
reader through writing a steering-torque filter in C, compiling it to eBPF,
testing it on the host with the uBPF interpreter, building a `can-gate` resource
manager with `qcc`, and replacing the filter over `devctl` while the gate runs.
The tutorial's `cg-ctl` stages and commits unsigned `.cgb` bundles; it is not the `sgctl` signed-policy protocol demonstrated on the main gateway. `codelab/render.py` includes the source files, and `codelab/test.sh` runs the host walkthrough. The QNX steps describe expected behaviour, not captured results. **PR to `qnx/codelabs`: not yet opened.**

## Video

```
https://youtu.be/GkQ0rxIIC-Q
```

## Try it out

```
https://github.com/kketchup777-cpu/qnx-bpf-gate
```

---

## About the project

### Inspiration

A zonal gateway decides which CAN frames reach a steering or throttle actuator.
On most vehicles that rule is C compiled into the image, so changing it means a
new build, a new image and a reboot, and a broken update has nowhere safe to
land. Worse, the rule usually looks only at the frame's bytes. A compromised
infotainment unit can send steering torque that is inside the legal envelope,
and the gateway has no way to tell it from the chassis controller.

We wanted the rule to be data rather than code: small, signed, checked before it
runs, and replaceable while the gateway keeps deciding traffic. QNX made the
second half possible, because a resource manager can distinguish the path a client opened without trusting an identifier in the frame. The security policy is intended to restrict which path a client may open; target enforcement has not yet been shown.

### What it does

`can-gate` is a QNX 8.0 resource manager with three nodes:

- `/dev/can-gate/in/chassis` and `/dev/can-gate/in/infotainment`, where producers
  `write()` CAN frames;
- `/dev/can-gate/ctl`, which accepts `devctl()` commands to load, inspect, latch
  and clear.

Every frame is decided by an eBPF bytecode policy running in our own
deterministic, non-JIT interpreter. The policy can read which port the frame came
in on, so identical bytes are allowed from the chassis port and blocked from the
infotainment port.

A new policy is a ~1 KB `SGSEALv1` envelope. On `devctl(POLICY_LOAD)` it passes
three load checks in a staging buffer: Ed25519 signature and SHA-256 hashes, framing and CRC, and a static verifier that refuses loops and proves the longest path fits the instruction budget. Only then is the policy swapped in between two messages. The interpreter separately faults closed at runtime. A rejected load leaves the
running policy in force. Every accepted policy is also stored as the last known
good one; after a restart the gate re-verifies it and comes up latched (blocking
everything) until an operator clears it.

On the host side, `sealed-gate-cli` (Rust, zero external crates) generates keys,
compiles a readable rule spec into a signed policy with CycloneDX SBOM
attestations, generates synthetic steering/throttle attack traffic, and renders
per-frame telemetry as a terminal report or a single self-contained HTML
dashboard.

### How we built it

We wrote the interface contract first (`docs/CONTRACTS.md`,
`c_gateway/include/*.h`) and held it fixed. Then:

- **`c_gateway/`** (C99): crypto, eBPF verifier and interpreter, and the gate
  state machine. `sg_gate.c` has no OS includes at all, so the same safety code
  runs under host unit tests and on QNX.
- **`c_gateway/src/sg_gate_qnx.c`**: the QNX 8.0 driver (resource manager,
  dispatch loop, `devctl`, `secpol` binding, last-known-good store in
  `/dev/shmem`).
- **`sg_ctl.c`, `sg_send.c`, `sg_ham_arm.c`**: the target tools `sgctl`,
  `sgsend` and `sg-ham-arm`.
- **`rust_cli/`**: the host authoring tool, with an independent second
  implementation of SHA-256, SHA-512, CRC-32, Ed25519 and the VM, so C and Rust
  are checked against each other and against a pinned truth table.
- **`./eval.sh`**: the repeatable checks (clean `-Werror` build, six C
  unit suites, Rust tests, end-to-end spec → signed policy → gateway → telemetry,
  byte-identical re-runs, 51 adversarial sabotage cases that each assert *which
  layer* rejected the attack, the QNX cross-build, `secpolcompile`, and the
  licence-compliance audit).
- **QNX**: cross-built with `qcc` from QNX SDP 8.0 (`qnx_build.sh`,
  `Makefile.qnx`). The earlier gateway revision ran on a QNX 8.0 `aarch64le` image made with
  `mkqnximage --type=qemu` and booted under `qemu-system-aarch64`.

### Challenges we ran into

**Host stubs that agreed with our mistakes.** Before we had the SDP, the QNX
driver was syntax-checked against hand-written header shims. Cross-compiling
against the real QNX 8.0 headers found eight wrong assumptions the shims had
hidden, among them the `devctl` command encoding, the `iofunc_attr_init` signature, the OCB
override rules, the HAM header path, and the need for `-D_QNX_SOURCE`. Every shim
now cites the QNX 8.0 documentation page for each prototype, and `eval.sh` checks
that.

**The REPLY-blocked client.** The first run on the QEMU target hung: `sgctl load`
never returned and could not be killed. The bug was ours. Our `io_devctl` and
`io_write` handlers returned `_RESMGR_NOREPLY` after only filling in the reply.
`_RESMGR_NOREPLY` tells the dispatch layer that the handler has already called
`MsgReply`, so nobody replied, and on QNX Neutrino a client that is REPLY-blocked
cannot be killed until the server replies. Our host stub had defined
`_RESMGR_NOREPLY` as 0, so the wrong code looked right on the host. The fix
returns `_RESMGR_NPARTS(1)` from the `devctl` reply and uses
`_IO_SET_WRITE_NBYTES` plus `_RESMGR_NPARTS(0)` for `write()`. The same target
run also found that `io_write` called an `iofunc_write_reply()` that does not
exist in QNX 8.0 (the stub had invented it), that latching destroyed the
verified program instead of pausing it, and that the target binary had picked up
the host CLI's `main()`.

**A lint that passed by seeing nothing.** The check that the `secpol` permission
names match the driver silently found zero names after the driver changed
spelling, and reported success. It now treats an empty extraction as a failure,
and its self-test deletes a permission to prove it turns red.

### Accomplishments that we're proud of

- The previous gateway revision ran on QNX 8.0. On the QEMU `aarch64le` target it attached all three nodes, configured its dispatch thread for `SCHED_FIFO` priority 63, loaded a signed policy over `devctl`, and decided frames. Two frames with identical
  bytes, one written to each ingress port, produce these two telemetry records
  (verbatim from the target log):

  ```
  {"v":1,"cid":288,"dlc":8,"verdict":0,"rule":0,"insn":16,"policy":2682959164,"gen":1,"accepted":1,"blocked":0,"dropped":0,"faults":0,"tamper":0,"latched":0,"runs":1,"panics":1,"port":1,"len":8}
  {"v":1,"cid":288,"dlc":8,"verdict":1,"rule":2,"insn":10,"policy":2682959164,"gen":1,"accepted":1,"blocked":1,"dropped":0,"faults":0,"tamper":0,"latched":0,"runs":1,"panics":1,"port":2,"len":8}
  ```

  Port 1 (chassis) passes; port 2 (infotainment) is blocked by rule 2,
  `steer_from_chassis`. The host build gives the same verdict, rule, instruction
  count and policy hash for the same inputs.
- On the target, a rejected policy load (`POLICY_LOAD 522 bytes rc=-1`) left
  generation 1 in force, and a restarted gate came back on the re-verified last
  known good policy, latched with `panic_reason=7`.
- `secpol/gate.pol` compiles with SDP 8.0's own `secpolcompile`, and the
  previous draft's invented grammar is rejected, as a negative control.
- `./eval.sh` runs the full adversarial suite with the host CLI and reports whether each case was rejected at the expected layer. It lists skipped checks separately.

### What we learned

- A resource manager handler's return value is part of the message-passing
  protocol. `_RESMGR_NOREPLY` and `_RESMGR_NPARTS(n)` are promises to the dispatch
  layer about who replies, and getting them wrong blocks the client, not the
  server.
- A stub written to match your code proves nothing about the platform. Compile
  against the real headers as early as you can.
- The gate can trust its own ingress attribute rather than a tag in the frame. That identifies the port; it does not by itself authenticate the process that opened it.
- A verification gate needs tests of its own checks. Two of ours passed while
  looking at nothing until we gave them self-tests.

### What's next

- **T3:** an end-to-end restart driven by HAM itself (`sg-ham-arm` arms a death
  condition and a restart action; the restart we have shown on target was done
  by hand).
- **T4:** build `gate.pol` into the IFS with `mkqnximage --secpol` and show the
  DENY path: an infotainment-typed process refused on the chassis port and on
  `load`.
- Capture the codelab's target outputs on QNX and open the codelab PR to
  `qnx/codelabs`; send the small uBPF build fix in `codelab/patches/` upstream.
- A real CAN transceiver driver behind the ingress ports.

### Honest AI disclosure

Most of the code and prose in this repository was written by AI agents under the
entrant's direction, during the submission period. The entrant set the goal,
held the QNX licence and SDP, and approved scope decisions. The agents and
models:

| Model | Role |
|---|---|
| Gemini 4 | coordinated implementation and review, and set up the local QNX SDP 8.0 image |
| DeepSeek v4.1 Flash | implementation: C gateway components, Rust CLI, test and sabotage harnesses |
| GPT-6.2 Astra | debugging with the `./eval.sh` / `sabotage.py` / `verify_claims.py` gate, and the uBPF verifier experiment used by the codelab |
| Claude Opus 5.5 | architecture and integration design, codelab, README and this submission text, demo script, adversarial review against the judging criteria |

Verification uses `eval.sh`, `sabotage.py`, `verify_claims.py` and golden vectors from an independent Python implementation. We report separately which paths ran on QNX. The demo video uses a synthetic voice
(macOS `say`) and was assembled by AI agents from real command output. Details:
`docs/AI_DISCLOSURE.md`.

---

## Built with

```
c, c99, rust, python, bash, make, qnx, qnx-neutrino, qnx-sdp-8.0, qnx-resource-manager, qnx-secpol, qnx-ham, qemu, aarch64, docker, ebpf, ubpf, ed25519, sha-256, cyclonedx, can-bus, jsonl, html
```

(23 tags.)

---

## Build and run instructions

**Platform used:** QNX SDP 8.0 (`qcc`, variant `gcc_ntoaarch64le`;
`secpolcompile`; `mkqnximage`) inside a local Docker image built from
`gitlab.com/qnx/projects/docker-mac` (`linux/amd64`, Docker Desktop on macOS).
Target: QNX 8.0.0 `aarch64le` on the QEMU `virt` machine.

**1. Host verification (no QNX SDP needed).** Needs `cc`, `make`, `python3` and
Rust (`cargo`). The codelab host check also needs `git` and, on Debian/Ubuntu, `libssl-dev`:

```bash
git clone https://github.com/kketchup777-cpu/qnx-bpf-gate.git
cd qnx-bpf-gate
./eval.sh            # reports PASS, FAIL and SKIP separately
```

Without the SDP image, toolchain-dependent checks print `SKIP` with the reason; a skip is never counted as a pass. The codelab
check clones uBPF at a pinned commit, so it needs network on the first run.

**2. Cross-build for QNX 8.0** (needs a QNX SDP 8.0 licence; the SDP is never
committed):

```bash
SDP_IMAGE=qnx-sdp SDP_TAG=8.0 ./qnx_build.sh
# BUILD OK: staging/bin/can-gate (aarch64le, QNX 8.0)
# staging/bin: can-gate, sgctl, sgsend, sg-ham-arm; staging/secpol/gate.pol
```

`qnx_build.sh` sources `qnxsdp-env.sh` in the container and runs
`make -f Makefile.qnx` (`qcc -Vgcc_ntoaarch64le`, `-D_QNX_SOURCE=1`). Without a
usable SDP it prints `SKIPPED:` with the next steps and exits 0.

**3. Exercise the current binary on an enforcing QEMU QNX 8.0 target (pending target verification).** The gate must open an installed security policy and confirm its own type is `sg_gate_t`, or it refuses to start. A stock open IFS cannot run this sequence. Follow [the security-policy setup](secpol/README.md): merge `secpol/gate.pol` into a reviewed system policy, build and boot the secure image, and grant the launcher `settypeid` for the four roles below. The gateway and clients also need ordinary access to their executables and input files. Do not substitute an untyped root shell for the typed launches.

Prepare `dev.pub` and `steer_guard.sealed` with the host quick start, and copy them and the target binaries into `/tmp/gate` on the guest. Keep the signing seed on the host. In the guest, with no other gate running:

```bash
cd /tmp/gate && export PATH="$PWD:$PATH"
printf '%s\n' '{"cid":288,"dlc":8,"flags":0,"seq":1,"data":"1000060000000000"}' > identical.jsonl
on -T sg_gate_t     ./can-gate -k /tmp/gate/dev.pub -l /tmp/t.jsonl &
waitfor /dev/can-gate/ctl || exit 1
on -T sg_admin_t    ./sgctl load /tmp/gate/steer_guard.sealed
on -T sg_admin_t    ./sgctl clear
on -T sg_chassis_t  ./sgsend chassis      /tmp/gate/identical.jsonl
on -T sg_infotain_t ./sgsend infotainment /tmp/gate/identical.jsonl
on -T sg_admin_t    ./sgctl stats
```

On a fresh gate, look for one accepted and one blocked frame. Those are expected results for this secure-image test, not a capture from it. Bound remote commands with a host-side timeout in case a client is waiting for an IPC reply.

---

## How the project uses QNX (main technology requirement)

The gateway is a QNX 8.0 program, not a Linux program that happens to compile.
Each QNX mechanism below does a job in the safety design:

| QNX 8.0 feature | Where | What it does here |
|---|---|---|
| Resource manager: `resmgr_attach` with **three path nodes** | `c_gateway/src/sg_gate_qnx.c` (`sg_qnx_run`) | `/dev/can-gate/ctl`, `/dev/can-gate/in/chassis`, `/dev/can-gate/in/infotainment`. The ingress helper reports the opened node, not an identity claimed inside the frame. |
| `io_write` handler | same (`sg_qnx_io_write`) | frames enter only through message passing; there is no shared-memory path to the bus |
| `devctl` with `__DIOT`/`__DIOF`/`__DIOTF` direction bits | same (`sg_qnx_io_devctl`), `c_gateway/include/sg_devctl.h` | `POLICY_LOAD`, `POLICY_INFO`, `PANIC_LATCH`, `LATCH_CLEAR`, `STATS`. A load is verified in a staging buffer and swapped in only on success, between two messages, because there is one dispatch thread. |
| `SCHED_FIFO` via `SchedSet`, single dispatch thread | same (`dispatch_context_alloc` / `dispatch_block` / `dispatch_handler`) | the decision loop runs at priority 63; no thread pool, so no swap race |
| QNX Security Policies: types, `allow_attach`, custom class `can_gate`, compiled with `secpolcompile` | `secpol/gate.pol`, binding in `sg_gate_qnx.c` (`secpol_get_permission`, `secpol_check_permission`) | the policy grants `send_chassis` or `send_infotainment` to the respective producer and `observe`, `load`, `latch`, `clear` to the admin. DENY under an enforcing policy is unverified (T4). |
| High Availability Manager (`ham_connect`, `ham_attach`, `ham_condition(CONDDEATH)`, `ham_action_restart`) | `c_gateway/src/sg_ham_arm.c` (`sg-ham-arm`) | the helper requests a restart on process death. Only a manual restart has demonstrated re-verification and latching; a HAM-driven restart is pending (T3). |
| `/dev/shmem` | `sg_gate_qnx.c` (`sg_qnx_lkg_store`) | the last known good policy survives a restart of the gate |
| QNX SDP 8.0 toolchain (`qcc`, `secpolcompile`, `mkqnximage`) | `qnx_build.sh`, `Makefile.qnx`, `tests/host/secpol_compile.sh` | cross-build to `aarch64le`, policy compilation, target image |

The host side, `rust_cli/` (`sealed-gate-cli`), produces the signed policies that
`devctl(POLICY_LOAD)` accepts and renders the telemetry the gate writes on the
target.

Evidence status for each row (verified on target, verified on host, or pending)
is the "Evidence of QNX Use" table in `README.md`.

---

## Compliance with QNX licence §4.6(i)

The QNX licence does not allow publishing performance or functional evaluations
of QNX-provided software without written approval. This submission publishes
none. There are no timing figures, no rate or boot measurements and no
comparisons with other operating systems anywhere in the repository, this text
or the video. Our results count our gateway's decisions and our own tests. `./eval.sh` runs the host checks, including `verify_claims.py` and `tests/host/audit_4_6_i.sh`; the target records come from a separate QEMU run.
Details: `docs/COMPLIANCE.md`, `docs/COMPLIANCE_4_6_I.md`.

## Limitations, stated plainly

- **Not yet shown on target:** an end-to-end restart driven by HAM (T3), and the
  `secpol` DENY path (T4). The first needs HAM armed in the guest; the second needs an enforcing policy in the image. The earlier target run predates the fail-closed startup and per-port grants. Neither those logs nor compiling `gate.pol` tests the current binary on an enforcing image.
- The restart shown on target was started by hand; HAM arming is implemented but
  we do not claim a HAM-driven restart.
- The tutorial's target examples are unverified, not transcripts from the main gateway's QEMU run.
- The main gateway does not enforce a monotonic policy version. A damaged envelope or a signature copied from another policy is rejected; an older intact policy signed by the pinned key can still load.
- There is no real CAN transceiver driver, no CAN FD and no AUTOSAR integration;
  frames arrive through `write()`.
- The cryptography is checked against RFC 8032 and FIPS vectors and
  mutation-tested, but it has had no third-party security review.
