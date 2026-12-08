# Sealed-SDV (`qnx-bpf-gate`): architecture

Status: describes `main` **after** `docs/INTEGRATION_PLAN.md`. Written 2026-12-07 (EST) on `opus/integration` from
`main` at `818af68`. Byte-level formats are in `docs/CONTRACTS.md`; the licence argument is in `docs/COMPLIANCE.md`
and the audit in `docs/COMPLIANCE_4_6_I.md`.

> **Status update.** This design was written before the target work. Every **[Cn]** item below is now merged on
> `main`, and the gateway has run on a QEMU QNX 8.0 `aarch64le` target (T1 cross-build, T2 run). T3 (end-to-end HAM
> restart) and T4 (secpol DENY path) are still open. The tags below record where each mechanism came from; the
> current verification status of each claim is the "Evidence of QNX Use" table in `README.md`.

## 0. How to read this file

Every statement about the system carries one tag. Untagged sentences are design rationale.

| Tag | Meaning |
|---|---|
| **[main]** | Built on `main` `818af68` and exercised by `./eval.sh` on a macOS host (48/48, re-run 2026-12-07). Not run on QNX. |
| **[Cn]** | Planned change *n* in `INTEGRATION_PLAN.md` §3. **Not built.** |
| **[Tn]** | Needs a QNX 8.0 target; on-target test *n* in `INTEGRATION_PLAN.md` §5 decides it. |
| **[D]** | Stated in QNX SDP 8.0 documentation (§11), not yet run by us. |
| **[C]** | A configured value (a priority, a limit). Never a measurement. |

One-line statement for README, Devpost and video:

> A QNX 8.0 resource manager decides which CAN frames reach the actuator bus by running a signed eBPF policy.
> A new policy is checked layer by layer and swapped in between two messages, without a restart. The policy can
> tell a chassis frame from an identical one sent by infotainment, because the sender is known from the path it
> opened, not from anything in the frame.

## 1. Problem

A zonal gateway decides which frames reach an actuator bus. Today that rule is compiled C in the image. Changing it
means a new build, a new IFS and a reboot. Rule authorship becomes driver authorship, and a broken update has no
safe landing state.

Sealed-SDV makes the rule a signed bytecode program run by an interpreter inside the gateway. A new rule is one
signed blob and one `devctl`. A rejected blob leaves the previous rule running [C6]. A gateway that restarts comes
back closed and re-checks its last good rule [C9].

The second problem is **provenance**. On a shared bus, a compromised infotainment unit can send a steering frame
whose bytes are identical to a legitimate one. Value checks cannot tell the two apart. On QNX the gateway is a
resource manager, so every frame arrives as a message on a connection the kernel attributes to a client. Sealed-SDV
gives each sender class its own path and lets the policy ask which path a frame came in on [C7].

## 2. Topology

```mermaid
flowchart LR
  subgraph QNX["QNX 8.0 guest (QEMU) [T2]"]
    CH["actuator-bridge / chassis sender<br/>type sg_chassis_t"]
    IN["infotainment client<br/>type sg_infotain_t (untrusted)"]
    GATE["can-gate resource manager<br/>type sg_gate_t · FIFO 63 [C] · one dispatch thread [C2]<br/>sg_gate.c + sg_vm.c (OS-free)"]
    CTL["sgctl [C4]<br/>type sg_admin_t"]
    HAM["ham + sg-ham-arm [C5]"]
    LKG[("/dev/shmem/sealed-sdv.lkg<br/>+ boot epoch [C9]")]
    LOG[("/tmp/telemetry.jsonl")]
    CH -- "write() sg_can_frame_t[] → /dev/can-gate/in/chassis [C7]" --> GATE
    IN -- "write() sg_can_frame_t[] → /dev/can-gate/in/infotainment [C7]" --> GATE
    CTL -- "devctl LOAD / INFO / STATS / LATCH / CLEAR → /dev/can-gate/ctl [C3]" --> GATE
    HAM -. "CONDDEATH → restart with the same command line" .-> GATE
    GATE --> LOG
    GATE <--> LKG
  end
  subgraph HOST["Host (macOS / Linux)"]
    CLI["sealed-gate-cli [main]<br/>keygen · compile · attack · sbom · view"]
    DASH["view --html → Torque Envelope Gate [C10]"]
  end
  CLI -- "scp *.sealed, frames.jsonl" --> QNX
  LOG -- "ssh tail -f / scp [T5]" --> DASH
```

What makes this a QNX design rather than a Linux program compiled for QNX:

| QNX mechanism | Role | Status |
|---|---|---|
| Resource manager (`secpol_resmgr_attach`, `io_open`, `io_write`, `io_devctl`) | the only way into the bus; per-path sender identity | resmgr [main, broken: D2–D4]; paths [C7]; secpol attach [C11] |
| Message passing (`devctl` with direction macros, `resmgr_msgread`) | policy load and inspection without restart or shared memory | [C3] |
| Single dispatch thread at SCHED_FIFO 63 | the swap happens between two messages, so no frame sees half a policy | [C2] |
| `secpol` types + custom class `can_gate` | who may send on which path, and who may load or clear | [C11] |
| HAM | a killed gateway is restarted with the same command line | [C5] |
| `/dev/shmem` | the last good sealed policy outlives the process, not the boot | [C9] |

## 3. Path namespace and permissions [C7] [C11]

| Path | Open mode | Permission (`class can_gate`) | Checked in |
|---|---|---|---|
| `/dev/can-gate/in/chassis` | write-only | `send_chassis` | `io_open` |
| `/dev/can-gate/in/infotainment` | write-only | `send_infotain` | `io_open` |
| `/dev/can-gate/ctl` | read-only | `observe` at open; `load`, `latch`, `clear` on every `devctl` | `io_open`, `io_devctl` |

- `secpol_check_permission(&ctp->info, secpol_type_id(), perm)` [D]; non-zero → `EPERM`. A NULL permission handle
  is a refusal.
- Writes on `ctl` → `EACCES`; `devctl` on an ingress path → `ENOTTY`.
- Without a loaded policy the check falls back to environment variables, then to "client is root" [D]. Demos without
  `secpol` therefore run as root, and README says so.

## 4. Data path

```text
write(fd on /dev/can-gate/in/<port>, sg_can_frame_t[n], 16*n)      [main] (single path today)
  nbytes % 16 != 0 → every byte group counted `dropped`, EINVAL     [main]
  for each frame:
    sg_frame_validate: dlc ≤ 8, flag bits, id range → else `dropped` [main]
    latched or no valid program → BLOCK, rule 0                      [main]
    sg_vm_exec_ex(prog, frame, ingress = port of the OCB's path)     [C7]
      verdict PASS | BLOCK | FAULT (fail closed), rule id, insn count [main]
    counters + history + one telemetry JSONL line                    [main]
  reply: nbytes consumed; last telemetry line as reply data          [main]
```

Contracts:

- **One thread [C2].** `dispatch_block(ctp)` + `dispatch_handler(ctp)` in one loop. `io_write` and `io_devctl` never
  overlap, so the policy swap in §5.3 is a pointer exchange between two messages. Main's own architecture notes
  assumed this, but `818af68` creates a thread pool (defect D3).
- **Fail closed [main].** Budget exhaustion, a runtime divide by zero, a context read out of range, a bad return or a
  helper id out of range all produce `FAULT`, and that frame is blocked.
- **Deterministic [main].** No clock, RNG, allocation or thread in `sg_gate.c`/`sg_vm.c`. `eval.sh` runs `sgate sim`
  twice and compares the telemetry byte for byte.
- **Ingress is not data [C7].** The port comes from the attribute of the path the client opened. Nothing in a frame
  can set it.

## 5. Policy formats and the load pipeline

### 5.1 Frame and VM context [main]

```c
typedef struct __attribute__((packed)) sg_can_frame {   /* 16 bytes, written by clients, read-only to the VM */
    uint32_t can_id;    /* 0..0x1FFFFFFF */
    uint8_t  dlc;       /* 0..8 */
    uint8_t  flags;     /* bit0 extended id, bit1 RTR */
    uint16_t seq;
    uint8_t  data[8];
} sg_can_frame_t;
```

`r1` points at the frame. Stores into it fail verification (`SG_VERIFY_ERR_WRITE_CTX`). Helpers, called by
immediate id as in uBPF:

| id | Helper | Status |
|---|---|---|
| 0 | `unknown_id(can_id)` → id class from the synthetic DBC | [main] |
| 1 | `payload_u64(offset)` → 8 payload bytes | [main] |
| 2 | `ingress()` → 1 chassis, 2 infotainment, 0 unbound (host `sim` without `"port"`) | [C7] |

Calling `ingress()` does not satisfy the grant rule: a policy must still read the frame.

### 5.2 Envelope and image [main]

```text
SGSEALv1 envelope (sg_sign.h)                         SGBF image (sg_abi.h), the payload
  0   magic "SGSEALv1", version 1, header_len 152       0  "SGBF", abi 1, insn_count ≤ 1024, budget ≤ 4096,
  20  payload_len                                          ctx_policy, rule_count ≤ 32
  24  signer_pub[32]   (must equal the pinned key)      20 rule_start[rule_count]
  56  policy_hash[32]  SHA-256(payload)                 ↑8 instructions (8 bytes each, uBPF encoding)
  88  sig[64]          Ed25519 over a domain-separated  end-46 sigblock: tag, version, initial_hash, CRC-32
                       digest ("sealed-sdv/policy/v1")
  152 blobs[3]         SHA-256 of SBOM, DBC, toolchain manifest
  260 payload
```

The signed digest covers the signer, the policy hash, the payload length and all three attestation hashes. A
signature therefore can't be moved to another policy or another SBOM. Ed25519, SHA-256 and SHA-512 are our own C
and Rust code, pinned by RFC 8032 and FIPS vectors on both sides.

### 5.3 Load pipeline and swap

```text
devctl(SG_QNX_DCMD_POLICY_LOAD, sealed bytes)                     [C3]
  copy into the STAGING buffer (never the active one)              [C6]  (818af68 copies over the active one: D1)
  layer 0  seal: framing, pinned signer, SHA-256, Ed25519          [main]
  layer 1  image: magic, ABI, sizes, rule table, budget, CRC       [main]
  layer 2  verifier: opcodes, registers, targets, no backward jump, EXIT, reachability,
           stack bounds, no store into ctx, known helpers, imm div/shift, grant rule   [main]
           + longest CFG path ≤ budget (SG_VERIFY_ERR_FUEL)        [C8]
  accepted → swap staging/active, generation++, write LKG          [C6] [C9]
  rejected → tamper++, last_reject = {layer, status}, active unchanged, NOT latched   [C6]
  reply ret_val = 0 or the negative layer reason; data = sg_policy_info_t           [main] [C3]
```

Each layer has its own status namespace. `sabotage.py` asserts **which layer** rejected each case [main],
so a CRC error can't hide a verifier gap. After C6 each case also asserts that `generation` did not change.

**Why a rejected load no longer latches.** `818af68` latches on any rejected load. Its reasoning was that the
operator might otherwise believe a new rule is active. The load is a synchronous `devctl`, though: the reply carries
the rejecting layer and status, so the operator knows at once. Latching instead lets one corrupted or hostile
update block every steering frame. It also hides defect D1: the active policy's bytes have already been overwritten
before verification starts, so there is nothing left to keep running.

**Fuel [C8].** Backward jumps are refused, so the control-flow graph is a DAG, and its longest path (a helper call
counting as one instruction) bounds every execution. A policy whose longest path exceeds its declared budget is
rejected at load. An admitted policy therefore cannot run out of budget at runtime; the runtime counter stays as
defence in depth. The moonshot computes the exact feasible maximum (18 on its sample policy). Ours is the cheaper
upper bound.

### 5.4 State machine [main] + [C6] [C9]

```mermaid
stateDiagram-v2
  [*] --> LATCHED_EMPTY: start, no valid boot policy
  [*] --> ACTIVE: first start, boot policy verified
  [*] --> LATCHED: restart (boot epoch > 1), LKG re-verified [C9]
  ACTIVE --> ACTIVE: LOAD accepted (swap, generation++)
  ACTIVE --> ACTIVE: LOAD rejected (tamper++, unchanged) [C6]
  ACTIVE --> LATCHED: LATCH (operator)
  LATCHED --> ACTIVE: CLEAR with token, valid program present [C6]
  LATCHED --> LATCHED: LOAD accepted or rejected (still latched)
  LATCHED_EMPTY --> LATCHED: LOAD accepted
  note right of LATCHED: every frame BLOCKed, rule 0
```

### 5.5 `devctl` interface on `/dev/can-gate/ctl` [C3]

The command numbers stay in `sg_abi.h`, where host tests pin them [main]. The QNX binding wraps them with direction
macros in `sg_devctl.h`, because `devctl()` relies on those bits [D] and `818af68` has none (defect D2).

| Command | QNX code | In → out | Permission |
|---|---|---|---|
| POLICY_LOAD (0xD001) | `__DIOT(_DCMD_MISC, 0x01, sg_seal_hdr_t)` | sealed bytes → `ret_val` reason, `dev_info` | `load` |
| POLICY_INFO (0xD002) | `__DIOF(_DCMD_MISC, 0x02, sg_policy_info_t)` | – → `sg_policy_info_t` (32 B) | `observe` (open) |
| PANIC_LATCH (0xD003) | `__DIOT(_DCMD_MISC, 0x03, uint64_t)` | reason → – | `latch` |
| LATCH_CLEAR (0xD004) | `__DIOT(_DCMD_MISC, 0x04, uint64_t)` | token → – | `clear` |
| STATS (0xD005) | `__DIOF(_DCMD_MISC, 0x05, sg_stats_t)` | – → `sg_stats_t` (64 B) | `observe` (open) |

The type in a `__DIO*` macro must be under 16 KB [D]. For POLICY_LOAD the real length is `devctl`'s `nbytes`, and
the server reads the body with `resmgr_msgread`. The single-shot "arm, then write()" mode in `818af68` is removed
[C2].

### 5.6 Telemetry line [main] + [C7]

One JSON object per frame, fixed key order, integers only apart from `data`:

```json
{"v":1,"cid":288,"dlc":8,"verdict":1,"rule":1,"insn":9,"policy":3735928559,"gen":2,"accepted":12,"blocked":3,"dropped":0,"faults":0,"tamper":0,"latched":0,"runs":2,"panics":0,"port":2,"data":"d007000000000000"}
```

`port` and `data` are appended by C7; every existing key keeps its position. `insn` counts VM instructions, not time.
No field holds a time or a timestamp. That is the structural half of the §4.6(i) argument: the gate has nowhere to
put a timing value.

## 6. Safety envelope

### 6.1 Security policy [C11] (replaces `secpol/gate.pol`, defect D6)

```text
type sg_gate_t;
type sg_admin_t;
type sg_chassis_t;
type sg_infotain_t;

class can_gate { send_chassis send_infotain observe load latch clear };

allow_attach sg_gate_t {
    /dev/can-gate/ctl
    /dev/can-gate/in/chassis
    /dev/can-gate/in/infotainment
};

allow { sg_admin_t sg_chassis_t sg_infotain_t } sg_gate_t:channel connect;

allow sg_chassis_t  sg_gate_t:can_gate { send_chassis };
allow sg_infotain_t sg_gate_t:can_gate { send_infotain };
allow sg_admin_t    sg_gate_t:can_gate { observe load latch clear };
```

Every construct used (`type`, `class`, `allow … :class { … }`, `allow_attach`, `:channel connect`) is in the QNX
8.0 policy-language page [D]. **The grammar is compiled**: SDP 8.0's own `secpolcompile` accepts `secpol/gate.pol`
(exit 0, 1072-byte binary policy container) and rejects the invented grammar this section replaced —
`tests/host/secpol_compile.sh`, run by `eval.sh` as `secpol:compiles`, with the rejection as its negative control.
That is a syntax result and nothing more: **enforcement is unverified** until T4. The rest of a bootable policy
(sshd, networking, the login shell's `settypeid` for these types, HAM's `settypeid:sg_gate_t`) comes from a learning
run with `mkqnximage --secpol=open` and review of `/dev/secpolgenerate/policy` [D], never from guessing [T4].

### 6.2 Launch lines [C] [T2]

```sh
on -T sg_gate_t     -p 63f /system/bin/can-gate -k /etc/sealed-sdv/dev.pub -l /tmp/telemetry.jsonl
on -T sg_chassis_t  -p 40f sgsend chassis /tmp/chassis.jsonl
on -T sg_infotain_t -p 10r sgsend infotainment /tmp/attack.jsonl
on -T sg_admin_t           sgctl load /tmp/steer_guard.sealed
```

Priorities 1–63 need no ability [D], so no priority grant is required. We make no claim about isolation from a
process that also runs at FIFO 63.

### 6.3 Restart [C5] [C9] [T3]

- `sg-ham-arm PID "on -T sg_gate_t /system/bin/can-gate -k …"` attaches the running gate with
  `ham_attach(…, ND_LOCAL_NODE, pid, cmd, 0)`, `ham_condition(CONDDEATH, HREARMAFTERRESTART)` and
  `ham_action_restart(cmd, HREARMAFTERRESTART)` [D]. HAM restarts with that exact command line, type included.
- On every start the gate increments the boot epoch. On a restart it loads `/dev/shmem/sealed-sdv.lkg` through the
  **full** load pipeline (signature included; shared memory is not trusted) and comes up **LATCHED, reason
  RESTART**. An operator `CLEAR` resumes traffic under that verified policy.
- `/dev/shmem` survives a process exit but not a reboot [T3]. After a reboot the boot policy in
  `/etc/sealed-sdv/active.sealed` applies [main].

### 6.4 Failure modes and the test that pins each

| Fault | Contained by | Test |
|---|---|---|
| Steering torque over the limit | policy rule | e2e `steer_guard` [main] |
| Same frame bytes from infotainment | `ingress()` rule | sabotage `spoof-same-bytes-other-port` + allow-all control [C7] |
| Malformed or partial frame | `sg_frame_validate` / size check | sabotage + unit [main] |
| Wrong signer, tampered payload, swapped SBOM hash | layer 0 | 6 sabotage cases [main] |
| Bad image (magic, ABI, sizes, CRC, trailing bytes) | layer 1 | 13 sabotage cases [main] |
| Loop, unreachable code, ctx store, unknown helper, no frame read | layer 2 | 14 sabotage cases [main] |
| Longest path over budget | layer 2 fuel | at-cap / one-below pair [C8] |
| Runtime divide by zero, bad return, ctx read past end | runtime FAULT | 3 sabotage cases [main] + budget unit test [C8] |
| Rejected update | previous policy keeps deciding | `reject-keeps-previous-policy` [C6] |
| Gate killed | HAM restart + LKG re-verify, latched | `sgate serve` restart cases [C9]; target [T3] |
| Corrupted LKG | layer-0 reject on restart → latched, empty | [C9] |
| Infotainment loads a policy or writes as chassis | `secpol_check_permission` → `EPERM` | [C11] [T4] |

## 7. Host toolchain [main]

`sealed-gate-cli` (Rust, no external crates) does the following:
- `keygen`;
- `compile --spec` (spec → SGBF → SGSEALv1 with SBOM, DBC and toolchain hashes);
- `attack` (seeded synthetic steering, throttle and spoof traffic);
- `sbom`;
- `view` (terminal report from telemetry) and `selftest`.

`sgate` (C) has `selftest`, `sim` (the gate over frame JSONL), `serve` and `probe`. C7 adds per-frame `"port"` to
`attack` output and `sim` input. C10 adds `view --html`.

## 8. Dashboard: the Torque Envelope Gate [C10]

**Status: built.** `rust_cli/src/html.rs` renders it; `rust_cli/tests/dashboard_html.rs` is the golden structure test; the
fixture is `fixtures/dashboard/` (generated by `gen_dashboard_fixture.py`). `./eval.sh` renders it, runs
`tests/host/audit_4_6_i.sh` over the generated file and checks the three structure claims. Nothing here has run on QNX;
a page rendered from target telemetry is T5.

Two things the implemented page does that this section did not specify, both because the honest version needed them:

- **The limit band is drawn only where the linked policy was live.** A `--spec` whose compiled hash matches generation 1
  does not describe the frames after the next seam, so the dashed line stops at that seam and says `gen 1 policy only`.
  Drawing it across the whole picture would claim an enforcement that had already been replaced.
- **Two SVGs, one by media query.** A 1440-unit drawing shown at 390 px is a 0.27 scale, which makes 13 px type 3.5 px.
  The page therefore emits a second chart with a 430-unit viewBox, fewer grid lines, no per-stop stems and short labels,
  and a `@media (max-width: 720px)` rule chooses between them. No script: the single-file promise holds.

The counts the drawing is built from are repeated as `data-*` attributes on both SVGs, so the test checks the picture
against the data instead of against a number typed into the test.

**Reader:** a judge watching a muted video. In one look they must see three things: infotainment tried to command
steering, the gate stopped it after the new policy went in, and chassis frames kept flowing.

**Signature object.** One full-width SVG, about 3:1, generated by `sealed-gate-cli view --html` from the telemetry
file. It is the only chart on the page.

```text
 raw   ┊ REQUESTED (0x120 SteerTorque, u16@0)        gen 1 · 3f2a91c0 ┃ gen 2 · 8be4d017
 3000  ┊      ◆                ◆                                     ┃      ◆
 2000  ┊▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒   limit from steer_guard.spec rule 1
  ·    ┊ ··•·•··◆··•·•··•·•··•··◆·•··•·•··•··•·•··•·•··•··•·┃·•··◆··•·•··•·•··◆·•··•··
 ══════╪════════════════════════ GATE ═══════════════════════┃══╳1═══╳1══════╳1══════   blocked frames end here
       ┊ DELIVERED (PASS)                                     ┃
       ┊ ───────╱╲──────╱╲──────────╱╲──────────────────────────┃────────────────────────
       └────────────────────────────────────────────────────────────────────────────── frames (sequence) →
```

- **x = telemetry line order**, never time. The page has no seconds, rates or durations anywhere.
- **Upper lane:** every `0x120` request. Port 1 (chassis) is a slate dot; port 2 (infotainment) is an amber diamond.
  The y value is `u16@0` of `data`.
- **Limit band:** the `value=` of the `field=u16@0 op=gt` rule in the `--spec` file. It is shown only when the spec
  compiles to the active policy hash; otherwise it reads "unknown policy: no spec".
- **Gate rail:** a BLOCKed request ends on the rail with `╳` and its rule id. Dropped (malformed) frames get their
  own glyph.
- **Lower lane:** a step line of PASSed `0x120` values.
- **Generation seam:** a solid vertical rule where `gen` changes, tagged with the policy hash.
- **Latch shading:** while `latched` is 1 the lower lane is hatched; a restart seam is dashed (reason from
  `sgctl info`).
- **The point of the picture:** before the gen-2 seam, amber diamonds inside the limit reach the lower lane. After
  it, they stop on the rail with `╳1` while slate dots keep passing.

**Rest of the page (plain tables, no second chart):**
- **Header:** `QNX 8.0 · <arch> · QEMU · telemetry from <file>`.
- **Active policy:** hash, generation, rules, budget, max path [C8].
- **Decisions by port:** received / passed / blocked / dropped (counts).
- **Loads:** `runs`, `tamper`, `panics`, latched.
- **Evidence:** the latest `eval.sh` result line with its commit.

**States:**
- no telemetry file or an empty file;
- latched;
- tamper > 0, shown as a red row;
- an unknown policy hash;
- `port` missing, meaning a pre-C7 file: draw every dot slate and say "no port data".

## 9. Defects found in `818af68` (fixed by the plan)

| # | Where | Summary | Fix |
|---|---|---|---|
| D1 | `sg_gate.c:269`, comment at `:315` | the incoming blob is copied over the active policy's buffer before verification | C6 |
| D2 | `sg_abi.h:234` | `devctl` codes have no direction bits (`DEVDIR_NONE`) | C3 |
| D3 | `sg_gate_qnx.c:1051–1059` | thread pool from a zeroed attr; two workers would race the swap | C2 |
| D4 | `sg_gate_qnx.c:1083` | `dispatch_block()` given a `dispatch_t*`, never followed by `dispatch_handler()` | C2 |
| D5 | `sg_gate_qnx.c:69, 286, 303, 320`; `qnx_stub/ham.h:38` | HAM header, signatures and constants that are not the QNX API | C1, C5 |
| D6 | `secpol/gate.pol:45` | grammar that `secpolcompile` will not accept | C11 |
| D7 | `Makefile.qnx` | no target tool can load a policy or send frames | C4 |
| D8 | `README.md:32` | a published time claim | C12 |

D2–D5 all compiled because the host stubs in `c_gateway/qnx_stub/` were written to fit the code. C1 makes the stubs
cite and follow the SDP documentation, so the static check means something before T1.

## 10. Evidence record (host only)

| What | Result | Run by |
|---|---|---|
| `./eval.sh --quick` on `818af68` (this worktree, macOS arm64) | `RESULT pass=48 fail=0` (37 sabotage cases inside) | opus, 2026-12-07 |
| `moonshot/eval_moonshot.py` at `77be961` | output identical to `moonshot/results.json`: spoof 256/256 blocked by policy, malformed 768/768 blocked, valid 128/128 allowed, unsafe bytecode 23/23 rejected before load; Mac-built interpreter-only uBPF matched 1,156/1,156 verdicts | opus re-run 2026-12-07: exit 0, output byte-identical to `results.json` (the uBPF agreement figure is as recorded there) |
| `codelab/test.sh` (uBPF codelab, not main's gate) | `CODELAB HOST CHECK: PASS` on macOS arm64 (Apple clang) and Ubuntu 24.04 (GCC 13, clang 18 rebuilt filters byte-identical) | opus, 2026-12-07 |
| `tests/host/audit_4_6_i.test.sh` | 6/6 planted claims caught, 5/5 clean lines passed | opus, 2026-12-07 |
| Anything on QNX 8.0 | **nothing yet**: no SDP on this host | — |

## 11. References (QNX SDP 8.0 docs)

- Resource manager `devctl` sample: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.resmgr/topic/messages_Sample_IO_DEVCTL.html
- `devctl()` and the `__DIO*` direction macros: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html
- `secpol_resmgr_attach()`: https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_resmgr_attach.html
- Policy language: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html
- `secpol_check_permission()`: https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_check_permission.html
- No-policy fallback: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/check_custom_permissions.html
- `mkqnximage` secpol options: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html
- Abilities (priorities above 63 need `priority`): https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html
- `on` (`-T`, `-p`): https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html
- HAM simple restart, `ham_action_restart`, `ham_heartbeat(void)`: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.ham/topic/examples_SIMPLE.html
