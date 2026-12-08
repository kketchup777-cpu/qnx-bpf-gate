# secpol — QNX 8.0 confinement policy for `/dev/can-gate`

`secpol/gate.pol` is the QNX **security policy** source for the three actors of
this project, written in the documented QNX 8.0 policy language.

**Grammar: compiled.** The real `secpolcompile` from SDP 8.0 accepts the file —

```text
$ secpolcompile -o /tmp/gate.bin secpol/gate.pol   # inside the local qnx-sdp:8.0 image
exit 0, 1072-byte binary policy container
```

— and rejects the previous revision's invented grammar (`policy { }`, `procmgr {
}`, `deny x -> "/path"`), which is the negative control that makes the first
result mean something. It runs in `eval.sh` as `secpol:compiles`, and skips with a
printed reason when the image is absent. See §1.0.

**Enforcement: not verified, and only the target can verify it.** A successful
compile says the file is syntactically a QNX 8.0 security policy. It says nothing
about whether procnto enforces it, whether the binding's checks are in the right
paths, or whether the types are live at run time. Target test **T4**
(`docs/INTEGRATION_PLAN.md` §5) is the run that turns this file from a compiled
policy into an enforced one; §3 lists exactly what it has to prove.

| secpol type | who runs as it | permissions it holds |
|---|---|---|
| `sg_gate_t` | the `can-gate` resource manager, and the three channels it attaches | `pathspace` ability; `allow_attach` on its own three paths |
| `sg_chassis_t` | the actuator bridge / trusted producer | `can_gate: send` |
| `sg_infotain_t` | the head unit, untrusted by assumption | `can_gate: send` |
| `sg_admin_t` | `sgctl` on the target | `can_gate: observe load latch clear` |

The permission vocabulary is the custom class `can_gate`, and it is the only join
between this file and the C binding:

```text
class can_gate { send observe load latch clear };
```

`tests/host/lint_secpol_class.sh` compares that set against the names
`sg_gate_qnx.c` looks up with `secpol_get_permission(NULL, "can_gate", …, 0)` and
fails if either side drifts. It runs in `eval.sh`. That is the *only* thing about
this policy a host can check — see §4 for what is left to the target.

---

## 0. What changed, and why the old file could never have compiled

The previous revision of `gate.pol` was written in an invented grammar. It used a
top-level `policy { … }` block, per-type `type gate { procmgr { … } }` blocks,
`allow PROCMGR_AID_PATHSPACE;`, per-type `class { allow write; }` blocks,
`allow path "/dev/can-gate" { … }`, and `deny infotainment -> "/dev/can-gate"`.
None of those constructs exist. `docs/ARCHITECTURE.md` §9 records it as defect D6.

The documented language is a list of statements, each ending in `;`, and it has
**no `deny` statement at all** (QNX SDP 8.0, *Security policy language*). The
rewrite therefore has two consequences worth stating plainly, because both look
like omissions to a reader who expects a firewall:

1. **Every restriction is an absence.** `sg_infotain_t` cannot `devctl` the gate
   because no rule grants it, not because a rule forbids it. Each absence is
   spelled out in a comment in `gate.pol` so a reviewer can tell a deliberate
   omission from a forgotten grant.
2. **`send` does not separate the two producers.** Both `sg_chassis_t` and
   `sg_infotain_t` hold `send` on `sg_gate_t:can_gate`, because the *channel*
   carries one type. What actually separates them is the path each was launched
   against: the gate records ingress from the attribute of the path the client
   opened (`ARCHITECTURE.md` §4, plan item C7) and a `field=ingress` rule in the
   sealed policy decides. Pushing that distinction down into procnto is possible
   — attach each ingress path with its own channel type and pass a *path-specific*
   object type to `secpol_check_permission()` — and is deliberately left as a T4
   decision, because it changes what the C binding must pass.

Neither of those is a reduction in what the demo shows. It is what the layer
actually does, said accurately.

---

## 1.0 Checking the grammar on the host (no target needed)

The policy language cannot be validated by reading it. `secpolcompile` is the only
authority, so the gate runs the real one:

```sh
tests/host/secpol_compile.sh          # verbose: shows both compiles
tests/host/secpol_compile.sh -q       # one line, for eval.sh
```

It compiles `secpol/gate.pol` **and** a negative control, and it fails unless both
come out right:

| Half | Requirement | Why it is not optional |
|---|---|---|
| positive | exit 0 and a non-empty binary container | the file is a policy |
| negative | the control exits non-zero, on the `->` token specifically | a compiler that never fails would make the positive meaningless |

The control is the *previous revision's* grammar, generated inside the script
rather than committed, so the check also pins the claim that the rewrite was
necessary instead of asserting it in prose. Two measured facts about this
compiler, which the test asserts because both were wrong when guessed:

- comments are `#` only — `/* */` is a syntax error, so the control must be
  commented the same way as the real file, or it fails on line 1 for the wrong
  reason;
- an **empty** policy file is rejected (`warning: empty policy`, exit 1), not
  accepted as "a policy with no rules".

The SDP comes from the local docker image `qnx-sdp:8.0` (`linux/amd64`, SDP
installed at `/opt/qnx800`, no SDP on the macOS host itself). **That image is local
and stays local**: the script never pulls, never pushes, never logs in, and runs
the container with `--network none` because a compiler needs no network. If the
CLI is not on `PATH` it looks in Docker Desktop's app bundle
(`/Applications/Docker.app/Contents/Resources/bin/docker`).

Exit codes: `0` both halves right, `1` either half wrong, `3` skipped with the
reason on stdout — no docker, no daemon, or no image. `eval.sh` turns a `3` into a
printed `SKIP` and does **not** count it as a pass, so a machine without the SDP
can never be confused with a verified policy.

Override knobs, for a machine with an unusual install:

```sh
SECPOL_IMAGE=qnx-sdp:8.0      # image to compile in
SECPOL_PLATFORM=linux/amd64   # the SDP host tools are x86_64
SECPOL_DOCKER=/path/to/docker # explicit CLI
```

---

## 1. Learning mode first, secure mode second

secpol is not a thing you write from memory and switch on. The documented
workflow is: run the system open, let it record what the processes actually do,
review the result, then boot with it enforced. Doing it in the other order
produces a system that does not come up, and a demo that cannot start.

### 1.1 Learning run (`--secpol=open`)

`qnx.com/developers/docs/8.0/…/manual/mkqnximage_secpol.html`: with `--secpol=open`
the system runs with policy generation on and every process unconstrained, and
`secpolgenerate` writes what it observed to `/dev/secpolgenerate/policy`.

```sh
# On the build host, with the SDP sourced.
. ~/qnx800/qnxsdp-env.sh
mkqnximage --type=qemu --arch=aarch64le --secpol=open
```

Boot that image, run the **legitimate** demo exactly as it will be run on stage,
and nothing else:

```sh
on -T sg_gate_t     -p 63f /system/bin/can-gate -k /etc/sealed-sdv/dev.pub -l /tmp/t.jsonl
on -T sg_chassis_t  -p 40f sgsend chassis /tmp/chassis.jsonl
on -T sg_admin_t           sgctl load /tmp/steer_guard.sealed
on -T sg_admin_t           sgctl info
```

Then collect the generated policy and read it:

```sh
cat /dev/secpolgenerate/policy > /tmp/learned.pol
```

That file is the **system-wide** policy: sshd, networking, the login shell and
everything else that booted. `secpol/gate.pol` is not a replacement for it. The
merge is:

1. start from the learned policy;
2. replace the parts that describe the gate and its clients with the statements
   in `secpol/gate.pol`;
3. keep everything else exactly as learned — including `settypeid` grants for the
   four types if the launch lines use `on -T`, and an `allow … sg_ham_t:channel
   connect` (or the learned equivalent) for HAM, since `sg-ham-arm` connects to a
   channel it does not own.

### 1.2 Secure run (`--secpol=secure`)

```sh
mkqnximage --type=qemu --arch=aarch64le --secpol=secure --policy secpol/gate.pol
```

With `secure`, the policy must be supplied or the system will not boot (same
doc page). A compile error here names a line in `gate.pol`; fix the *syntax* to
what SDP 8.0 accepts and never drop a grant to make the file compile, because the
grant set is the design.

Check the policy actually reached procnto:

```sh
pidin syspage | grep -i secur        # a security section is present
```

---

## 2. What the binding does with it

`sg_gate_qnx.c` attaches with `secpol_resmgr_attach()` rather than
`resmgr_attach()`, so the mount point's ownership and permissions come from the
policy instead of from the source. Then:

| Where | Check | Permission | On failure |
|---|---|---|---|
| `io_open`, ingress paths | `secpol_check_permission(&ctp->info, secpol_type_id(), p_send)` | `send` | `EPERM` |
| `io_open`, `/dev/can-gate/ctl` | `… p_observe` | `observe` | `EPERM` |
| `io_devctl` POLICY_LOAD | `… p_load` | `load` | `EPERM` |
| `io_devctl PANIC_LATCH` | `… p_latch` | `latch` | `EPERM` |
| `io_devctl LATCH_CLEAR` | `… p_clear` | `clear` | `EPERM` |

`secpol_check_permission()` returns `0` for permitted and `-1` with `EPERM`
otherwise (`…/topic/secpol_check_permission.html`). A **NULL** permission handle
counts as a refusal: `secpol_get_permission()` returns NULL when the policy has no
such class or permission, and treating "I could not find the rule" as "allowed"
is how a policy layer silently stops existing.

With **no** policy loaded, `secpol_check_permission()` falls back to environment
variables and then to "the client is root" (…/manual/check_custom_permissions.html).
A demo without secpol therefore runs as root, and `README.md` says so.

---

## 3. What is verified only on the target (T4)

Everything in this section needs a **booted target**. The grammar is no longer on
this list: `secpolcompile` accepts the file, checked on the host by
`tests/host/secpol_compile.sh` (§1.0). What compiling does not and cannot show is
anything about run-time enforcement, which is the rest of this list.

Nothing here has been run.

1. **The merged policy compiles and boots.** §1.0 compiles `gate.pol` on its own;
   the policy that actually ships is the learned one with these statements merged
   into it (§1.1), and *that* file is the one that has to compile and boot. A
   merge that drops the login shell's `settypeid` produces an image that does not
   come up.
2. **The types are live.** `pidin` reports `can-gate` running as `sg_gate_t`, and
   the launch lines' `-T` actually took effect.
3. **The denies are real.** As `sg_infotain_t`:
   - `sgctl load /tmp/steer_guard.sealed` → `EPERM`, not `ENOTTY` or `EINVAL`.
     A wrong *kind* of failure means the request reached the gate and the policy
     layer never saw it — record that as a failure, not a pass.
   - `dd if=/dev/can-gate/ctl bs=16 count=1` → `EACCES`.
4. **The allows are real.** `sgsend chassis` from `sg_chassis_t` exits 0 and the
   gateway writes one telemetry line per frame; `sgctl info` from `sg_admin_t`
   returns the policy hash.
5. **The learning-run merge is complete.** Every service that booted before still
   boots under the merged policy. This is the step that fails most often, and it
   is a merge bug, not a gate bug.

### 3.1 If T4 fails

Do not weaken `gate.pol` until it appears to work, and do not claim enforcement
that was not on. `INTEGRATION_PLAN.md` §4 already fixes the outcome: demo under
`--secpol=open` and say so in `README.md` and in the video. The sealed-policy
layer (signature, verifier, VM, latch) is independent of secpol and is still the
enforcement being shown.

---

## 4. What this README is not

- **Not a claim that confinement works.** §3 lists what only a booted target can
  check. On the host, the file supports two claims: *written in the documented
  grammar, with each construct cited to the QNX 8.0 page it comes from*, and *the
  real SDP 8.0 compiler accepts it while rejecting the invented grammar it
  replaced* (§1.0). Neither is a claim about enforcement.
- **Not a full bootable policy.** The four types, the class, the three
  `allow_attach` statements and the permission grants are here; sshd, networking,
  the login shell and HAM come from the learning run (§1.1).
- **Not a file-access policy.** That the gate may read its pinned key and its boot
  policy is a filesystem-permission question. A `mount_point` rule can be added
  later; secpol abilities do not decide it.

---

## 5. Host checks that do run

```sh
tests/host/lint_secpol_class.sh           # class can_gate == names looked up in C
tests/host/lint_secpol_class.test.sh      # and the lint can actually fail
tests/host/secpol_compile.sh              # the real SDP compiler, plus its control
tests/host/secpol_compile.test.sh         # and the compile gate can actually fail
```

`lint_secpol_class.sh` exits 0 on a match, 1 on a mismatch in either direction,
and prints `SKIP` (exit 0) while `sg_gate_qnx.c` contains no `can_gate` lookup at
all — which is the case until the C side of C11 lands. A skip is printed rather
than passed silently, so "no verdict yet" cannot be read as "verified".

Why set equality is the right host-side check: a name the policy does not declare
makes `secpol_get_permission()` return NULL (so the service quietly stops working,
because NULL is a refusal), and a name only the policy declares is a grant nobody
checks — a permission that looks enforced and is not. Both are text-level facts,
so both are checkable without an SDP.

---

## 6. Removing the policy

Rebuild the IFS without `--secpol=secure` and reflash, or boot the stock image.
There is no runtime "disable secpol" command, by design. Nothing here destroys
state or touches a live system on its own.
