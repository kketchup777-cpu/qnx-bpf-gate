# Sealed-SDV wire formats and CLI contracts

The host compiler and gateway share the formats below. `./eval.sh` checks that a policy produced in Rust loads in C and that both implementations agree on the cryptographic test vectors.

Everything here is application logic of *our own* gateway. No metric in this
repository measures QNX-provided software (kernel, io-sock, filesystem) — see
`docs/COMPLIANCE.md` for the QNX License §4.6(i) reading.

---

## 1. Implementations

`c_gateway/include/` defines the wire structures. `rust_cli/` produces sealed policies; `c_gateway/src/sg_sign.c`, `sg_vm.c` and `sg_gate.c` validate and apply them. The host simulator and QNX resource manager call the same gate core. On QNX, `sg_gate_qnx.c` binds that core to `write()` and `devctl()`.

---

## 2. On-disk policy blob (bytecode image)

Little endian everywhere.

```
off 0    sg_bpf_hdr_t            20 bytes
         magic "SGBF", abi_version u16, insn_count u16,
         budget u32, ctx_policy u32, rule_count u16, reserved u16
off 20   uint16 rule_start[rule_count]     strictly ascending, < insn_count
off I    sg_bpf_insn_t[insn_count]         I = align8(20 + 2*rule_count)
         padding bytes between the rule table and I are zero
off T    sigblock trailer         46 bytes, T = I + 8*insn_count
         [0..8)   tag 1b 99 26 a2 6e 51 3c 18
         [8..10)  trailer_version u16 = 1
         [10..42) initial_hash u8[32]      (host-supplied provenance)
         [42..46) crc32 u32 LE over blob[0 .. len-4)
```

`len` must equal `T + 46` exactly. Any trailing bytes are a load error.
`reserved` must be 0. `budget` in `1..=4096`. `insn_count` in `1..=1024`.
`rule_count` in `0..=32`.

## 3. Signature envelope (`*.sealed`)

```
off 0     magic "SGSEALv1" (8)   version u16=1   header_len u16=152
off 12    flags u32=0            blobs_len u32=108  payload_len u32
off 24    signer_pub u8[32]
off 56    policy_hash u8[32]      = SHA-256(payload)
off 88    sig u8[64]              = Ed25519(digest)
off 152   blobs[3] { u32 len=32; u8 hash[32] }   SBOM, DBC, toolchain
off 260   payload[payload_len]    the bytecode image from §2
```

`header_len` covers the fixed prefix only (0..152); `blobs_len` is 108
(3 × 36); the payload therefore starts at **260**, and
`sizeof(sg_seal_hdr_t) == 260`.

`digest = SHA-256("sealed-sdv/policy/v1" || 0x00 || signer_pub || policy_hash ||
u32le(payload_len) || blobs[0].hash || blobs[1].hash || blobs[2].hash)`

The domain string is 20 bytes; the preimage is 20 + 1 + 32 + 32 + 4 + 96 =
**185 bytes** (the `0x00` separator counts).

`signer_pub` must equal the pinned key; `sig` must verify. Rejection order:
length → magic → version → layout → payload_len → body → policy_hash →
signer → signature → attestation blob lengths.

## 4. Ed25519 / SHA / CRC golden vectors

Both the C suite and the Rust suite assert these byte-for-byte.
`fixtures/gen_golden.py` generates `fixtures/golden_crypto.json` independently of the C and Rust implementations. Both suites read the same vectors.

* `SHA-256("")` = `e3b0c442...b855`
* `SHA-256("abc")` = `ba7816bf...15ad`
* `SHA-512("abc")` = `ddaf35a1...de4a`
* `CRC32("123456789")` = `cbf43926`
* `Ed25519(RFC 8032 §7.1 TEST 1/2/3)` verification must return 1 for every
  valid vector and 0 for its tampered variants (bit-flipped sig, bit-flipped
  message, S>=L, non-canonical R).
* `SHA-256` over 1,000,000 `'a'` = `cdc76e5c...2922` (streaming path).

## 5. VM semantics (deterministic eBPF subset)

Registers `r0..r10`; `r0` return, `r1` frame context (read-only, 16 bytes),
`r10` frame pointer (read-only), `r2..r9` scratch. Stack: exactly 512 bytes
below `r10`, access via negative offsets within `[-512, -1]`, `DW` accesses
must be 8-byte aligned, `H` 2-byte aligned. No calls to host code: `CALL`
takes a helper id in `imm`: `0` (`unknown_id`), `1` (`payload_u64`) or `2` (`ingress`, §6a).

`unknown_id(can_id)` returns the id class (`SG_CAN_ID_CLASS_*`).
`payload_u64(off)` with `off in 0..=7` returns the little-endian 8-byte window
`data[off..8]` zero-padded past `dlc`.

Verifier rejects: unknown opcode/class, register index > 10, jump/call target
outside the program, any backward jump or backward call target, last
instruction not `EXIT`, unreachable instruction, out-of-range or misaligned
stack access, `CALL` with an unregistered helper id, any store into the frame
context (`ST`/`STX` whose base is `r1`), division/modulo by immediate 0,
and invalid immediate shifts. Its grant check looks for a context-register use or registered helper call; it does not prove that a policy checked any particular payload field.

Runtime faults: budget exhausted, stack bounds, context read out of range,
`ALU` division by a runtime zero, helper id out of range, return value outside
`{0,1}`. Every fault yields `verdict = SG_VERDICT_FAULT` (never PASS).

Instruction budget counts every executed instruction, including the final
`EXIT`. `insn_used` in telemetry is that count.

`rule` attribution answers "which rule decided this frame", not "where did
execution stop". A compiler that folds every action into one trailing `EXIT`
makes the stop index useless: the largest `rule_start[k] <= exit_index` is the
LAST rule for every frame. Therefore:

* `rule` = 1-based index of the **last conditional jump that was taken**, i.e.
  the test instruction whose branch fired, mapped through
  `rule_start[k] <= index < rule_start[k+1]`.
* An unconditional `JA` never sets attribution: it is only the epilogue that
  funnels action blocks into the shared `EXIT`.
* `verdict == PASS` always reports `rule = 0`, because no rule fired. A PASS
  that names a rule is actively misleading in an incident report.
* A `FAULT` with no taken conditional jump reports the stop index, so a
  budget-exhaustion fault still points at the instruction it died on.

`sg_rule_for_insn()` itself is the plain positional mapping described above and
is what `sg_vm_exec()` calls; the selection of *which* index to attribute is the
executor's job.

`policy_hash32` = first 4 bytes, little endian, of `SHA-256(instruction block)`.

## 6. Telemetry JSON line

A telemetry record for a decoded frame starts with these integer fields:

```json
{"v":1,"cid":291,"dlc":8,"verdict":1,"rule":2,"insn":37,"policy":3735928559,"gen":4,"accepted":12,"blocked":3,"dropped":0,"faults":0,"tamper":0,"latched":0,"runs":4,"panics":0}
```

`tamper` counts rejected policy loads (signature/CRC/verifier), `runs` counts
accepted ones, `panics` counts latch fires, `gen` is `generation`.

## 6a. Ingress is the opened path, not the bytes

There is one gate and three nodes:

| path | accepts | ingress |
| --- | --- | --- |
| `/dev/can-gate/in/chassis` | `write()` frames | 1 |
| `/dev/can-gate/in/infotainment` | `write()` frames | 2 |
| `/dev/can-gate/ctl` | `devctl()` only | — (writes `EACCES`) |

The QNX gateway requires an installed security policy and verifies it is running as `sg_gate_t` before serving these paths. It does not fall back to an untyped open-image mode.

`ingress` is a property of the node the writer **opened**, recovered from the
per-node `iofunc_attr_t` behind the default OCB. It is never read from frame
bytes and never from `ctp->info.pid`, both of which the sender controls or can
influence. Port `0` means *unbound*: no path, no proven identity. No attached
node ever reports `0`.

Policies read it with `field=ingress` in a spec, which compiles to helper
`SG_HELPER_INGRESS` (`call 2`), **not** a context load. It takes no argument. A policy that checks ingress still needs a separate check if its decision depends on a payload value.

`steer_guard.spec` rule 2 is `field=ingress op=ne value=1 action=block`, so
anything that is not the chassis fails closed, including unbound. The v1 policy
without that rule is kept as `steer_guard_v1.spec`.

Frame JSONL for the host simulator may carry a `"port"` key; absent means unbound. Port-aware telemetry includes `"port"` and `"len"` (payload length). Recorded target lines can identify a port even if they do not contain payload bytes. A viewer must not invent a value for missing payload data. On QNX the writer does not supply the port in the frame: the gate derives it from the opened node. Whether a typed process is denied the other node remains a separate target test.

## 6b. Policy load: verify-then-swap

`sg_gate_load_policy()` validates a candidate envelope **entirely inside a
staging buffer** and swaps only after every layer passes:

```
copy candidate -> staging_bytes        (never over the live buffer)
layer 0 seal    -> staging
layer 1 framing -> staging
layer 2 verifier -> staging
ACCEPT: policy_bytes <- staging_bytes; prog <- candidate; program_valid <- 1;
        generation += 1; runs += 1
REJECT: tamper += 1; last_reject = {layer, status}; count += 1
        live policy_bytes / prog / program_valid / generation ALL unchanged
        NO latch
```

A rejected load is reported and counted but **does not stop traffic**: the
previous verified policy keeps deciding frames. A missing or unreachable policy
at boot is different — the gate then has no verified program at all, so it
blocks everything (fail-safe), which is also what `CLEAR` leaves when there is
nothing valid to re-enable.

`sg_gate_latch()` **pauses** a verified program; it must not destroy it, and
`sg_gate_latch_clear()` re-enables it. Clearing is only possible with
`SG_LATCH_CLEAR_TOKEN`.

## 6c. Restart re-verifies the last known good policy

An accepted load mirrors itself to a last-known-good file (`/dev/shmem/sealed-sdv.lkg`
on QNX, `--lkg PATH` on the host) plus a `.epoch` sidecar. On start:

```
epoch = read_epoch()              # 0 when the file is absent
write_epoch(epoch + 1)            # ALWAYS, before anything else
if no stored bytes:        -> first boot, use the boot policy
if epoch + 1 <= 1:         -> stored but never booted from, boot policy
otherwise:                 -> RESTART: re-verify through sg_gate_load_policy()
                              (full seal + signature), then latch SG_PANIC_RESTART
```

The epoch is bumped **before** verification so a corrupt LKG that crashes the
gate cannot demote the next start back to "first boot". A rejected LKG leaves
the gate with no program: blocked, latched, and the rejection counted. This epoch tracks process starts, not policy versions. It does not prevent reloading an older, correctly signed policy.

A restart always latches. Traffic resumes only when an operator issues
`CLEAR` with the token, which is the same gate an operator already owns.

`sg_gate.c` stays OS-free (eval check `c:gate-core-os-free`): the storage lives
behind `sg_lkg_io_t` in the platform layer, and the decision is unit-testable
with an in-memory filesystem.

## 7. Frame JSONL (attack generator -> gateway)

One object per line, same key order:

```json
{"cid":291,"dlc":8,"flags":0,"seq":1,"data":"0011223344556677"}
```

`data` is lowercase hex, exactly `dlc` bytes. `sgate sim` must reject a frame
line that violates this by counting it as `dropped` (never as `pass`).

## 8. Policy spec language (host compiler input)

```
# comment
name steer_guard
budget 2048
default block
rule steer_torque_limit id=0x120 field=u16@0 op=gt value=2000 action=block
rule dlc_guard         id=0x120 field=dlc   op=ne value=8    action=block
rule unknown_id        id=*     field=none  op=ne value=0    action=block
rule throttle_limit    id=0x130 field=u8@0  op=gt value=200 action=block
```

* `field` ∈ `dlc`, `flags`, `id`, `ingress`, `u8@N`, `u16@N`, `u32@N`, `u64@N`, `none`.
  `@N` is a byte offset into `data[]`, `0 <= N < 8`, and `N + size <= 8`.
* `op` ∈ `eq ne gt ge lt le sgt sge slt sle`.
* `action` ∈ `pass`, `block` (rule fires => that verdict).
* `id=*` compiles to a helper-0 class test: the rule fires for ids whose
  `can_id_class()` is `SG_CAN_ID_CLASS_UNKNOWN`.
* `default` ∈ `pass`, `block`; emitted as the trailing verdict.
* The compiler emits rules in file order; each rule starts a new basic block,
  so `rule_start[k]` is exactly the index of its first instruction.

`compile` must reject unknown keys, duplicate rule names, `budget` outside
`1..=4096`, `N`/size out of range, and an empty rule list (use `default`
only policies via the latch, not bytecode).

## 9. CLI grammar (Rust, std only, zero crates)

```
sealed-gate-cli keygen  --private <p> --public <p>
sealed-gate-cli sbom    [--out sbom/cyclonedx.json] [--manifest sbom/manifest.json]
sealed-gate-cli compile --spec <s> --key <priv> --out <sealed>
                        [--raw <bin>] [--asm <txt>] [--sbom-hash <hex>]
sealed-gate-cli verify  --sealed <f> --pub <f> [--json]
sealed-gate-cli attack  --out <jsonl> --count <n> --seed <n> [--profile mix|spoof|flood|malformed]
sealed-gate-cli view    --telemetry <jsonl> [--once] [--json <out.json>]
sealed-gate-cli view    --telemetry <jsonl> --html <out.html> [--spec <s>]
sealed-gate-cli selftest
```

Keys are lowercase hex text files (32 bytes priv seed, 32 bytes public).
Exit codes: `0` ok, `1` verification/self-test failure, `2` usage error.

## 10. C host driver CLI (`sgate`)

```
sgate selftest
sgate sim   --sealed <f> --pub <f> --frames <jsonl> [--telemetry <jsonl>]
            [--repeat <n>] [--summary]
sgate serve --sealed <f> --pub <f> --device <fifo> [--telemetry <jsonl>]
```

`sim` prints one telemetry line per frame to stdout unless `--telemetry`
redirects it, and a final `SUMMARY {...}` line with the counters. Exit `0`
always unless usage/IO failed, so `sabotage.py` reads the summary, not the exit
code.

## 11. Determinism rules

No clocks, no RNG, no threads, no environment reads, no file ordering
dependence in any decision path. `sgate sim` run twice on the same input must
produce byte-identical telemetry. `eval.sh` asserts exactly that.
