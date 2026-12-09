# Sealed-SDV: architecture

## 1. What runs where

Sealed-SDV decides whether a synthetic CAN frame may be forwarded. It does **not** drive a physical CAN bus. `can-gate` is a QNX 8.0 resource manager; `sgate` is the host simulator that links the same C gate and interpreter. The host Rust tool compiles and signs policies, generates example traffic and renders decision records. It does not make decisions on behalf of the QNX server.

## 2. From a policy to a decision

```text
host: .spec → sealed-gate-cli compile → signed .sealed file
                                          │
QNX: sgctl load ──── /dev/can-gate/ctl ────┘ → verify → install
     sgsend chassis ───── /dev/can-gate/in/chassis ────────┐
     sgsend infotainment ─ /dev/can-gate/in/infotainment ──┴→ validate frame
                                                             → run policy
                                                             → JSONL record
host: JSONL → sealed-gate-cli view --html → standalone dashboard
```

One dispatch thread, configured for `SCHED_FIFO` priority 63, handles writes and control messages serially. A policy load cannot interleave with a frame evaluation. This is a property of the gateway's dispatch loop, not a claim about scheduling under load.

## 3. Access to the three nodes

| Object or operation | Client type granted access in `secpol/gate.pol` | Custom permission |
|---|---|---|
| Chassis ingress | `sg_chassis_t` | `send_chassis` |
| Infotainment ingress | `sg_infotain_t` | `send_infotainment` |
| Policy identity and counters | `sg_admin_t` | `observe` |
| Replace the verified policy | `sg_admin_t` | `load` |
| Stop decisions / clear the latch | `sg_admin_t` | `latch` / `clear` |

A channel connection is not permission to send on either ingress. The gateway checks the permission corresponding to the **particular node** the client opens. The policy grants neither producer access to the other producer's permission. The driver resolves strict permission handles and requires its own process to have type `sg_gate_t`; without that policy it refuses to attach. Writes and control operations also check the message sender, not just the descriptor holder at open. This requires a trusted resource manager. An open development image is not evidence of confinement. See [the policy and secure-image test](../secpol/README.md).

## 4. Frame path

`sgsend` parses an input line, encodes the 16-byte `sg_can_frame_t` from `sg_abi.h` and writes it to the named ingress. On the server, a default iofunc open control block points back to one of the two distinct ingress attributes. `sg_qnx_ingress()` maps that attribute to a port. No field in the packed frame can override this result. A valid write replies with a byte count; the decision goes to the telemetry sink rather than back through `write()`.

The host has no QNX descriptor or client type. Its optional JSONL `port` models the opened node for testing; it is **not** an authentication mechanism. A line without it models an unbound sender. Comparing identical frame bytes on different ports tests the policy's use of identity. T4 separately tested whether each producer could open the other port on the secure QNX image; neither could.

## 5. Gate and VM

### 5.1 Frame context

The VM reads CAN ID, DLC, flags, sequence and eight data bytes. The gate validates the frame before execution. Helper 0 classifies the CAN ID; helper 1 reads a payload window; helper 2 returns the separately supplied ingress (0 unbound, 1 chassis, 2 infotainment). The policy can therefore distinguish an in-range steering request from the wrong sender without changing the frame wire format.

### 5.2 Signed image

`SGSEALv1` binds a signer, the `SGBF` payload and its provenance hashes using Ed25519 and SHA-256. The pinned public key is supplied at launch. An envelope with a mismatched payload, signer or signature cannot install a policy. Signing does not provide freshness: an older, correctly signed envelope is not rejected just because it is older. [CONTRACTS.md](CONTRACTS.md) specifies the byte layout.

### 5.3 Validation and activation

`sg_gate_load_policy()` checks the seal, validates the image layout and verifies the instructions before publishing the candidate. Backward edges are refused, so the control-flow graph is acyclic. A reverse walk computes its longest path in instructions; a path exceeding the declared budget is rejected before execution. The interpreter also checks its budget at runtime. Neither count is an elapsed-time estimate.

A successful load increments `generation`; a rejected update increments `tamper`, reports the rejection and leaves the previous verified policy installed. In particular, rejection is not an instruction to stop a previously healthy gate. The verifier, interpreter and gate are C code, shared between the host and QNX builds.

### 5.4 Latch

A latched gate or a gate without a valid program blocks the frame. Latching pauses the policy. Installing another policy does not clear the latch; an authorized clear with the token releases it. Clearing an empty gate does not supply a policy.

### 5.5 Control messages

`sgctl` issues `POLICY_LOAD`, `POLICY_INFO`, `PANIC_LATCH`, `LATCH_CLEAR` and `STATS` via `/dev/can-gate/ctl`. [`sg_devctl.h`](../c_gateway/include/sg_devctl.h) defines the QNX direction/size encoding and its static checks. A handler that prepares reply data returns the number of I/O-vector parts so the dispatch layer actually sends the reply.

### 5.6 Telemetry

JSON lines contain the decision, rule, instructions used, policy hash, generation and cumulative counters. On QNX the record identifies the ingress and payload length; it does not log raw CAN data. For a decoded host replay frame, `sgate sim` can also include `data`, the hex payload used to plot steering torque. A malformed input may have no usable payload. The dashboard distinguishes missing evidence from a zero torque value. The record order is the horizontal axis; no timestamp is needed.

## 6. Safety envelope and limits of evidence

**Manual restart.** The QNX binding mirrors an accepted envelope to `/dev/shmem/sealed-sdv.lkg`. On restart from that file it checks the signature and verifies the image again. A valid restore starts latched with reason 7. A corrupt restore was observed to start with no valid program, still latched. An operator can clear a valid restore and continue under the same policy. This is process restart within a boot, not durable storage across a reboot.

**Supervised restart.** The separate `sg-ham-arm` utility requests a HAM death condition and a restart action. In T3, a copied development guest ran HAM with the gate's security policy pushed after boot. HAM registered `CONDDEATH` for PID `659478` with a typed restart command and pinned public key. After `SIGKILL`, PID `790550` served all three nodes with the same verified CAN policy (`0x9feab53c`, generation 1), latched with reason 7. No one relaunched the gate or reloaded the policy. After an admin clear, identical frames produced one chassis pass and one infotainment block. T34 repeated the sequence on the enforcing secure IFS (system policy `f1b37b28`): HAM ran as `sg_ham_t` and restarted the gate through `secpollaunch` with a fixed IFS command, so the replacement (PID `905235`) again ran as `sg_gate_t`, latched with reason 7 and the same CAN policy.

**Confinement.** The custom permission names, per-type grants, and checks in the C binding must agree. The host lint and real SDP policy compiler test distinct parts of this contract. T4 tested the live `sg_gate_t` gate on a separate `--secpol=secure` IFS. Under immutable system policy `f7a78efd`, both producers wrote their own node and admin read `info` and `stats`. With identical credentials, all six other role/node opens failed with `EPERM`; counters and policy info did not change. That matrix tests opens, not transferred descriptors or admin mutations. The system policy ID identifies the OS access policy, not the signed CAN program.

## 7. Reproduction and evidence

| Check | What it establishes |
|---|---|
| `./eval.sh` with the local SDP | 87+ checks covering builds, application behavior, dashboard output and compliance. Without optional prerequisites the script reports skips. |
| `python3 sabotage.py --cli rust_cli/target/release/sealed-gate-cli` | 51 application checks with the Rust CLI available. |
| `./qnx_build.sh` (T1) | Four `aarch64le` QNX ELFs built using SDP 8.0: `can-gate`, `sgctl`, `sgsend`, `sg-ham-arm`. |
| QEMU QNX 8.0 application run (T2) | Three nodes attached, policy loaded by `devctl`, per-path decisions, counters and manual restart/clear observed. Not a secure-image test of the new per-port grants. |

The [T3, T4 and T34 target evidence](../tests/target/EVIDENCE.md) identifies the guest and observations for each experiment. T34 repeated the HAM restart and the six-open matrix on one enforcing secure IFS (system policy `f1b37b28`), with HAM in its own `sg_ham_t` type. None of the runs demonstrates an authenticated boot chain. The [README evidence table](../README.md#evidence-of-qnx-use) separates host tests from target observations. [CONTRACTS.md](CONTRACTS.md) is the reference for formats, and [COMPLIANCE.md](COMPLIANCE.md) documents the publication limits.

## 8. Torque Envelope Gate dashboard

`sealed-gate-cli view --html` reads a telemetry file once and writes self-contained HTML. The upper lane shows requests for steering ID `0x120`, with torque decoded as little-endian `u16` from `data`. Port markers distinguish chassis and infotainment. Blocked requests stop on the central rail, marked with the deciding rule. Only passed values enter the lower lane. Generation changes mark policy seams. The limit from `--spec` is drawn only for records whose policy identity matches the compiled spec.

The desktop and narrow charts are two views of the same records. Missing `port`, a missing value and a malformed frame are distinct cases. `fixtures/dashboard/golden-telemetry.jsonl` is a synthetic fixture used to test them and to exercise policy seams. It is not a target capture. Use the [quick start](../README.md#quick-start-macos-or-linux) to render decisions from a fresh host simulation.

### QNX references

- [Resource-manager `devctl` handler](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.resmgr/topic/messages_Sample_IO_DEVCTL.html)
- [Security policy language](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html) and [`secpol_check_permission`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_check_permission.html)
- [Image security options](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html)
- [HAM restart example](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/examples_SIMPLE.html)
