# secpol — QNX 8.0 confinement policy for `/dev/can-gate`

`secpol/gate.pol` is the QNX **security policy** (secpol) source that confines the
three actors of this project:

| secpol type | who runs as it | may do |
|---|---|---|
| `gate` | the `can-gate` resource manager | IPC + devctl only: path space, priority, pulses. No exec, no io, no net, no interrupts. |
| `infotainment` | the untrusted CAN producer / head unit | open `connect` + `write` on `/dev/can-gate` and nothing else. **No `devctl`, no `read`.** |
| `operator` | `sealed-gate-cli`, the target test harness | the only type allowed `devctl` on the gate: policy load, stats, latch, latch clear. |

The security claim is the pair of explicit denies at the bottom of the policy:

```
deny infotainment -> "/dev/can-gate" { devctl; read; }
```

An infotainment process may therefore *offer* CAN frames, but it cannot read the
gate, cannot observe other producers' verdicts, and cannot replace or clear the
enforcement policy it is being judged by.

---

## 0. Status of this file — read before trusting it

> **This policy has never been through the QNX 8.0 security-policy compiler.**
>
> No QNX SDP exists on the machine it was authored on, and the SDP container
> image is not loaded locally — `qnx_build.sh` prints `SKIPPED: SDP image … not
> present locally` and exits 0 (it also prints `SKIPPED: docker sock absent` on a
> machine without a running daemon). Everything that can be checked on a host
> **is** checked on a host:
>
> * `c_gateway/src/sg_gate_qnx.c` parses cleanly against host-only API shims
>   (`c_gateway/qnx_stub/`) under `-Wall -Wextra -Werror` plus 11 extra warnings
>   — see §7.
> * `qnx_build.sh`, `Makefile.qnx` are syntax-checked with `sh -n`.
>
> Everything that needs an SDP is **documented here as a target step**, with the
> exact command, the exact expected output and the exact thing to verify. Steps
> marked **[CONFIRM ON SDP]** are places where the tool name or the compiler
> diagnostic wording may differ between SDP 8.0 releases; the intent of the step
> does not change, so adjust the spelling, never the check.

---

## 1. Prerequisites

On the **host** (macOS or Linux) with QNX SDP 8.0 installed, or inside the SDP
container used by `qnx_build.sh`:

```sh
# QNX SDP 8.0 environment (installed at $QNX_SDP or the default prefix).
. ~/qnx800/qnxsdp-env.sh

echo "$QNX_HOST"     # e.g. <local-path>/host
echo "$QNX_TARGET"   # e.g. <local-path>/target
```

The security-policy tooling lives under the host tools directory:

```sh
ls "$QNX_HOST/usr/bin" | grep -i -e pol -e sec
```

**[CONFIRM ON SDP]** Record the exact binary name here for the submission, e.g.:

```sh
POLC=$(ls "$QNX_HOST/usr/bin"/ | grep -i -E '^(secpol|qsecpol|policy)' | head -1)
echo "policy compiler = $POLC"
```

Every command below uses `$POLC` for exactly this reason: one variable to set,
one place to look.

---

## 2. Compile the policy

```sh
cd <repo>
. ~/qnx800/qnxsdp-env.sh
POLC=$(ls "$QNX_HOST/usr/bin"/ | grep -i -E '^(secpol|qsecpol|policy)' | head -1)

mkdir -p secpol/build
"$QNX_HOST/usr/bin/$POLC" -o secpol/build/gate.pol.bin secpol/gate.pol
```

**Expected artifacts and checks**
| Check | Command | Expected |
|---|---|---|
| output exists and is binary, not text | `file secpol/build/gate.pol.bin` | not plain ASCII source |
| non-trivial size | `wc -c < secpol/build/gate.pol.bin` | > 0 |
| no compiler diagnostics | exit status of the command above | `0` |

If the compiler prints an unknown-construct error, the message names the line in
`secpol/gate.pol`. Fix the *syntax* to what SDP 8.0 accepts; do not drop a grant
or a deny — the grant set is the design, and §5 explains what each one is for.

---

## 3. Install the policy into the IFS

secpol is enforced by `procnto` from the policy image embedded in the boot image
(IFS), not by a file dropped into a live filesystem. Build a custom IFS:

```sh
cd <repo>

# 1. Bring in the two files the gate reads at start (see §6 step 3).
mkdir -p secpol/ifs/etc/sealed-sdv/keys secpol/ifs/dev
cp keys/signer.pub              secpol/ifs/etc/sealed-sdv/keys/          # hex text
cp build/active.sealed          secpol/ifs/etc/sealed-sdv/active.sealed

# 2. Copy the cross-compiled driver from the qnx_build.sh staging dir.
cp staging/bin/can-gate         secpol/ifs/usr/bin/

# 3. A minimal mkifs build script for the qnxpi_x64_50 / aarch64le target.
cat > secpol/ifs/gate.ifs.build <<'EOF'
[search=$QNX_TARGET/aarch64le/usr/lib]
[+script] .script = {
    SchedSet
    display_msg "sealed-sdv gate starting"
    /usr/bin/can-gate -k /etc/sealed-sdv/keys/signer.pub \
                      -l /var/log/sealed-sdv/telemetry.jsonl
}
[type=secpol] /etc/system/security/policy.bin = secpol/build/gate.pol.bin
[type=link] /dev/ham
/etc/sealed-sdv/active.sealed = secpol/ifs/etc/sealed-sdv/active.sealed
/etc/sealed-sdv/keys/signer.pub = secpol/ifs/etc/sealed-sdv/keys/signer.pub
/usr/bin/can-gate = secpol/ifs/usr/bin/can-gate
EOF

# 4. Build the IFS.
mkifs -v secpol/ifs/gate.ifs.build secpol/build/gate.ifs
```

**[CONFIRM ON SDP]** The `[type=secpol]` mkifs directive and the on-target policy
path (`/etc/system/security/policy.bin` above) are the values to verify against
`$QNX_TARGET/usr/include` and the SDP `mkifs` documentation for your release.
The authoritative check is §4: if the type system is live, the labels appear; if
the directive was wrong, they do not.

Then boot the target from `secpol/build/gate.ifs`.

---

## 4. Verify that confinement is actually in effect

This is the step that turns the policy from a file into a claim. Run all four on
the target; each one is a separate piece of evidence.

### 4.1 The gate is running under its type

```sh
pidin -F "%a %N %T" | grep can-gate
```

Expected: `can-gate` present, and the type column reports the `gate` type
(**[CONFIRM ON SDP]** the exact `pidin` format specifier for the secpol type on
your release — if `%T` is not it, use the one `pidin -h` lists under the security
section).

### 4.2 The policy image is the one we compiled

```sh
cksum secpol/build/gate.pol.bin        # on the host
pidin syspage | grep -i secur          # on the target
```

Expected: the security section reports a loaded policy (not "none"/absent).

### 4.3 The deny is real — infotainment cannot devctl the gate

From a process labelled `infotainment` on the target:

```sh
# must FAIL with EACCES / "Permission denied", never with EINVAL/ENOTTY
sealed-gate-cli devctl-stats /dev/can-gate ; echo "exit=$?"
```

Expected: `exit` != 0 and the error is a permission error. A wrong *type* of
failure (e.g. ENOTTY from the gate's own `default:` branch) proves the request
reached the driver, i.e. secpol did **not** confine it — record that as a
failure, not a pass.

Then, still as `infotainment`:

```sh
# must also FAIL: read is not granted on the node
dd if=/dev/can-gate bs=16 count=1 2>&1 | head -1
```

### 4.4 The allow is real — infotainment can still deliver frames

```sh
# must SUCCEED, and the gate must answer with telemetry
./send_frames /dev/can-gate attack.jsonl ; echo "exit=$?"
tail -1 /var/log/sealed-sdv/telemetry.jsonl
```

Expected: `exit=0` and one JSON line per frame in the shape fixed by
`docs/CONTRACTS.md` §6.

**Pass condition for §4 as a whole:** 4.1 + 4.2 report the `gate` type and a
loaded policy, 4.3 fails with permission errors, and 4.4 succeeds. That is the
sentence "the infotainment partition cannot touch the enforcement path" with
evidence behind it.

---

## 5. What each grant in `gate.pol` is for

Every allow in the policy maps to a line of code, so a reviewer with an SDP can
check it without trusting this README.

| Grant | Needed by |
|---|---|
| `gate` / `PROCMGR_AID_PATHSPACE` | `resmgr_attach(..., "/dev/can-gate", ...)` in `sg_qnx_run()` |
| `gate` / `PROCMGR_AID_PRIORITY` | `SchedSet(0, 0, SCHED_FIFO, &param)` at `SG_SCHED_PRIO` |
| `gate` / `PROCMGR_AID_PULSE`, `_SIGNAL` | resmgr replies, `ham_attach()`/`ham_heartbeat()` |
| `gate` / `deny _EXEC _SPAWN _FORK _IO _NET _INTERRUPT …` | nothing may be added after start; the gate touches no hardware and no socket |
| `gate` path `/dev/can-gate` `write devctl` | `sg_qnx_io_write()`, `sg_qnx_io_devctl()` (server side) |
| `gate` path `/etc/sealed-sdv/keys/*.pub`, `/etc/sealed-sdv/active.sealed` | `sg_read_pubkey_hex()`, `sg_qnx_load_initial_policy(SG_INITIAL_POLICY)` |
| `infotainment` path `/dev/can-gate` `write` only | frame ingest; deliberately **no** `devctl`, **no** `read` |
| `operator` path `/dev/can-gate` `devctl` | `SG_DCMD_CANGATE_POLICY_LOAD` / `_POLICY_INFO` / `_PANIC_LATCH` / `_LATCH_CLEAR` / `_STATS` |

---

## 6. What the gate itself reads at start

Two facts the policy depends on, both fixed in `c_gateway/src/sg_gate_qnx.c`:

1. **Pinned signer key** — `rt->pubkey_path`, provided on the command line. The
   policy allows `/etc/sealed-sdv/keys/*.pub`.
2. **Initial sealed policy** — the constant `SG_INITIAL_POLICY`, i.e.
   `/etc/sealed-sdv/active.sealed`. It is deliberately *not* a sibling of the
   device node and *not* `rt->log_path`: a boot-time policy that can be planted
   next to the device path is a policy an attacker can plant. A missing or
   rejected image does not stop the resource manager — the gate stays in its
   built-in block-everything fail-safe, the latch is raised, and
   `devctl(POLICY_INFO)` reports it — because the device must stay available for
   an operator to load a good image into.
3. **Telemetry sink** — `rt->log_path`, opened append; if it cannot be opened the
   gateway logs to stderr and keeps running (telemetry never gates traffic).

---

## 7. Target verification checklist for the QNX binding

`sg_gate_qnx.c` compiles on the host against shims, which proves the source is
well-formed C99 and self-consistent — it does **not** prove the signatures match
the SDP. Confirm each of these on the target before the demo; they are the exact
set the source depends on:

```sh
# 1. The real headers are the ones being used (not the host shims).
grep -R "ham_attach"            "$QNX_TARGET/usr/include/sys/ham.h"
grep -R "dispatch_create_channel" "$QNX_TARGET/usr/include/sys/dispatch.h"
grep -R "iofunc_attr_init"      "$QNX_TARGET/usr/include/sys/iofunc.h"
grep -R "SchedSet"              "$QNX_TARGET/usr/include/sys/sched.h"
grep -R "thread_pool_create"    "$QNX_TARGET/usr/include/sys/dispatch.h"
grep -R "resmgr_msgread\|resmgr_msgwrite" "$QNX_TARGET/usr/include/sys/resmgr.h"

# 2. Signatures that were checked without an SDP (see the file's own comments).
grep -A3 -E "ham_attach|ham_action|ham_heartbeat"   "$QNX_TARGET/usr/include/sys/ham.h"
grep -A3 "iofunc_attr_init"                          "$QNX_TARGET/usr/include/sys/iofunc.h"

# 3. Key constants.
grep -R "PROCMGR_AID_" "$QNX_TARGET/usr/include/sys/procmgr.h" | head -40
```

Expected: each symbol is present with the arity used in
`c_gateway/src/sg_gate_qnx.c`. If one differs, fix the call site — the shim is
the wrong side of the comparison by definition.

Two specific items the host check cannot settle:

* `iofunc_attr_init()` is called as
  `iofunc_attr_init(&sg_attr, mode, NULL /* dir */, &param /* sched_param */)`.
  Confirm the third and fourth parameters are `struct stat *` and
  `struct sched_param *` in SDP 8.0.
* `ham_attach()` is called with six arguments, the last two being
  condition flags and an action. Confirm the SDP's `sys/ham.h` (some releases
  ship `ham.h` at a different path).

### 2.0 Cross-build prerequisites (verified 2026-12-07)

`qnx_build.sh` will tell you which of these is missing, in order, and exits 0
with a `SKIPPED:` line rather than failing a build that has nothing to build
against.

1. **Docker Desktop running**, `linux/amd64` emulation available. On this host:
   `docker info` reports `OSType=linux Arch=aarch64 Version=29.2.1`, and
   `docker run --rm --platform linux/amd64 alpine:3.20 uname -m` prints
   `x86_64`, so the SDP's x86_64 host toolchain can execute under emulation.
2. **Docker CLI and credential helper reachable.** The CLI is at
   `/usr/local/bin/docker`; `docker-credential-desktop` sits next to the real
   binary in `/Applications/Docker.app/Contents/Resources/bin`. With that
   directory off `PATH`, every pull fails with
   `exec: docker-credential-desktop: executable file not found`.
   `qnx_build.sh` adds the CLI's own directory to `PATH` automatically.
3. **Access to the SDP image.** `gitlab.com/qnx/projects/docker-mac` requires
   authentication; an anonymous `docker pull` returns `403 Forbidden` from
   GitLab's sign-in redirect. Run `docker login gitlab.com` first, then
   `QNX_PULL=1 ./qnx_build.sh`.
4. **A myQNX licence and the SDP 8.0 install.** Sign in to myQNX, accept the QNX
   Everywhere non-commercial licence (keep only one active licence per account),
   then install Linux 64-bit Host Tools + SDP 8.0 via QNX Software Center so
   that `/opt/qnx800/qnxsdp-env.sh` exists inside the container. This step is
   manual and licensed; the scripts deliberately do not automate or fake it.
   If the image runs but has no SDK, `qnx_build.sh`'s pre-flight detects that and
   prints these steps instead of dying on a missing `source` target.

## 7.1 Cross-slice note: the sealed-header constant (resolved)

Earlier in this slice's work, `c_gateway/include/sg_sign.h` asserted
`sizeof(sg_seal_hdr_t) == SG_SEAL_HEADER_LEN == 152` while the struct measured
260 bytes (`blobs[3]` of `4 + 32`), so every compile of the header failed. The
orchestrator has since re-anchored that assert on `SG_SEAL_PAYLOAD_OFF`
(`SG_SEAL_PREFIX_LEN + SG_SEAL_BLOBS_LEN`, i.e. 260, matching the payload offset
in `docs/CONTRACTS.md` §3).

Nothing in this slice needed to change for that: the QNX binding only passes
`sg_seal_hdr_t` around by pointer through `sg_gate_load_policy()`. Recorded here
so the fix is traceable, and because any *target* verification run must be done
against the corrected header — a stale checkout will reproduce the old assert
failure in `sg_sign.h`, not in anything under `secpol/`.

---

## 8. Graceful fallback (clearly labelled: reduced scope, honestly stated)

**Use this if the custom IFS rebuild is not available** — e.g. the demo runs on a
stock QNX 8.0 image or a QEMU target where `mkifs` cannot be re-run in time.

Do **not** pretend the secpol layer is active. Instead:

1. Run the gateway under the **default** QNX policy:

   ```sh
   /usr/bin/can-gate -k /etc/sealed-sdv/keys/signer.pub \
                     -l /var/log/sealed-sdv/telemetry.jsonl
   pidin -F "%a %N" | grep can-gate     # running, but NOT confined to type `gate`
   ```

2. Demonstrate the **enforcement** that does not depend on secpol — the sealed
   policy VM — with the sabotage suite:

   ```sh
   cd <repo>
   ./sabotage.py                    # host-verifiable, same VM code as the target
   ./eval.sh
   ```

   This proves, on the exact code the target runs: tampered policy rejected
   (`SG_PANIC_TAMPER`), crafted bytecode rejected (`SG_PANIC_VERIFIER`), budget
   exhaustion fails closed (`SG_PANIC_INSN_BUDGET`), malformed CAN frames counted
   as `dropped` and never passed, and the fail-safe latch blocking all traffic.

3. State the scope difference in one sentence, to judges and in the README:

   > The sealed-policy enforcement layer (signature + verifier + VM + latch) is
   > demonstrated on the target and in the host suite. The QNX secpol
   > confinement layer (`secpol/gate.pol`) is compiled and verified separately
   > against a custom IFS; where a custom IFS is unavailable, confinement is
   > shown by the default policy only and the secpol layer is documented, not
   > demonstrated.

**What remains unproven in fallback mode:** that a compromised infotainment
process is denied `devctl` on the gate *by the kernel policy layer*. What is
still proven: even if it reaches the gate, it cannot get a policy loaded —
`sg_gate_load_policy()` verifies the Ed25519 signature against the pinned key
before anything else, so a caller without the private key can only produce
`SG_PANIC_TAMPER`.

---

## 9. Removing the policy

Rebuild the IFS without the `[type=secpol]` line and reflash, or boot the stock
image. There is no runtime "disable secpol" command, by design; nothing here
destroys state or touches a live system on its own.
