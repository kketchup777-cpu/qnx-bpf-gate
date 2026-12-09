# Signed-gateway target evidence

Application source: `497dfafb6693a410b88a68dbea8ef9758869436a`. Every passing experiment used QNX 8.0 `aarch64le` under QEMU with real `can-gate` and typed callers. **T3 and T4 passed on different images; T34 then passed both on one enforcing secure IFS in a single boot.** These observations cover the project's signed gateway, not the `cg-ctl` codelab. The [verification procedures](README.md) are portable adaptations; the transcripts came from the original experiment scripts.

| Raw functional transcript (kept outside git) | SHA-256 of the complete file, original line endings |
|---|---|
| `t3-ham-restart.log` | `834fdf210f3d4bba289f9ff41dd772363ca330d9ce62ced934d41620342f16a8` |
| `t4-secpol-secure-ifs.log` | `7251322b1074e1905f116392cbc60d957eb46a2f4f3563acc4aebffb8542e064` |
| `t34-unified-secure-ham.log` (stopped; **not** a restart) | `1717596d42b05d348c925ac411b7a024acf91bb7f95f4f55f8543dfbc1bc3446` |
| `t34-unified-pass.log` (**T34 unified PASS**, one boot) | `39a2e69e438b1d09597a2a3e8066f3f64781e6ad72ae0282e48f2da2b18b9d3c` |
| `codelab-target.log` (codelab `cg-*` walkthrough; separate service, see the end) | `929d8334e934f7b77a60e413b543520a9ea0e7dbe7fc4556a477a412fdb99e96` |

**T3 — recovery after one process death.** On a private copy of a development guest, the operator pushed the compiled fragment, loaded a signed envelope, and armed a libham `CONDDEATH` restart action for PID `659478`. The registered command launched the gate as `sg_gate_t` with its pinned public key. Lines 68–97 show `kill -9 659478`, a distinct typed PID `790550`, and the return of `ctl` and both ingress nodes. `sgctl info` reported generation 1 and CAN policy `0x9feab53c` both times; the replacement started **latched**, reason 7. There was no manual relaunch or policy reload. After admin `clear`, identical `0x120` frames yielded chassis accept (rule 0) and infotainment block (rule 2); stats changed from 0/0 to 1/1. This did not test a guest reboot.

**T4 — authorization at open on a secure IFS.** The `--secpol=secure` image used a reviewed system policy, immutable ID `f7a78efd`, not the learning policy. Secure IFS SHA-256: `77a26bc19b95c15e898586db2a9bcc90d3d2b33d7d745bc4800beba4517d5636`. Lines 66–93 show the live gate as `sg_gate_t` (PID `348179`). Every client had EUID 777, EGID 0 and no supplementary groups; every node had mode `0660` and owner/group `0:0`.

| Actual caller | Chassis ingress | Infotainment ingress | Control node |
|---|---|---|---|
| `sg_chassis_t` | 16 bytes written; frame accepted | `EPERM` | `EPERM` |
| `sg_infotain_t` | `EPERM` | 16 bytes written; frame blocked | `EPERM` |
| `sg_admin_t` | `EPERM` | `EPERM` | `O_RDWR`; `sgctl info` and `stats` succeeded |

All six negative results were **`open() = -1, errno = 1`**, not failures writing a frame or issuing a devctl. The six attempts left all returned counters and policy info unchanged. Lines 128–131 match files in the live guest against files extracted from the secure IFS. The secure OS policy ID above is not the CAN policy hash. This run did not exercise descriptor transfer, admin mutations or authenticated boot.

**T34 first attempt — stopped before HAM.** A derivative enforcing image (`e5dfcbab`, immutable) passed the T4 matrix. While preparing the signed last-known-good copy, `sgctl` under `sg_admin_t` could not open `/etc/sealed-sdv/active.sealed` (`Operation not permitted`, lines 31–33). This was an input file open, not a rejection by `ctl`. Testing stopped before HAM startup, registration or `SIGKILL`; no access grant was widened to continue. It neither demonstrates nor refutes HAM recovery on that image.

**T34 unified — HAM restart and the T4 matrix on one enforcing secure IFS (PASS).** One `--secpol=secure` image, one boot, one transcript (`t34-unified-pass.log`, 75 lines, SHA-256 above). The guest script is [`t34-unified.guest`](t34-unified.guest), byte-identical to the one in the image (SHA-256 `5389c9a2b0ad7e4b86168aa1aa99e56bc9ad59562bc52e1e2660670df0d9a971`). The gate, `sgctl`, `sg-ham-arm`, probe, public key and signed envelope are the T4 inputs from `497dfaf`.

| Item | Value |
|---|---|
| Immutable system policy reported by `secpol -Q` | `f1b37b28` |
| Secure IFS (`ifs.bin`) SHA-256 | `a01b9b707bea9bddec2c456f14ddaba8eb28b13fead4942ff0d1aa57e5233718` |
| Compiled system policy (`secpol.bin`) SHA-256 | `85085120900660e2944f5f2d6b5518bb0d012d34ed1577f277648775129a3d2a` |
| Merged policy source SHA-256 | `a3df48e7351409363feff52deb519d6cb867ed8cfcd0a8bba677468f98bf37c2` |
| Signed envelope (`active.sealed`, 562 bytes) SHA-256 | `7b22017067e6c9f28b7f534d03c180f82a1a8e3bd4acbf0bacb2d6b249154b3f` |

What changed from the stopped attempt, and why it is least privilege:

- **No application type gained a permission.** The merged policy is T4's reviewed policy (`331daae2…009d`) followed only by [`t34-ham.pol`](t34-ham.pol), which mentions just the two HAM types. No rule for `sg_chassis_t`, `sg_infotain_t`, `sg_admin_t` or `sg_gate_t` was added or changed. The only reference to `sg_gate_t` is the root-only `settypeid:sg_gate_t` that lets the setuid `secpollaunch` (running for HAM) start the gate with its type.
- **The signed input is a read-only IFS file.** Instead of giving `sg_admin_t` filesystem access to `/etc/sealed-sdv/active.sealed`, the envelope is packed into the immutable IFS as `/proc/boot/active.sealed` (`0444`, `0:0`, line 7). The image has no on-disk boot policy, so the gate starts in its fail-safe (`latched=1 panic_reason=5`, generation 0) until the admin loads that file.
- **The HAM rules came from a reviewed learning run.** A separate `--secpol=open` image exercised only the legitimate HAM path. Its delta for the HAM types (`mem_lock`, `priority`, a dumper connection, `xprocess_mem_read:0`, and the arming client's connection to HAM) was kept. The learned `derive_type` for HAM, the generation-only `libsecpol.so.1` link and a global root `iofunc/read` ability were dropped. The learning image is not evidence of enforcement.

Transcript, by step (line numbers of `t34-unified-pass.log`):

1. **(a) Lines 2–14.** `policy id:f1b37b28 (immutable)`; the generator is absent. `can-gate` PID1 `356371` runs as `sg_gate_t`.
2. **(c) Lines 15–21.** `sg_admin_t` (EUID 777) loads the signed envelope: generation 1, CAN policy `0x9feab53c`. The last-known-good copy in `/dev/shmem` is 562 bytes, epoch 1, byte-identical to the input (`cmp`). Admin clears the boot latch.
3. **(b) Lines 22–39.** Full 3×3 matrix, all callers EUID 777, EGID 0, `supplementary=[]`. Both producers write 16 bytes to their own node (chassis accept rule 0, infotainment block rule 2); admin opens `ctl`. All six forbidden opens return `-1, errno=1 (Operation not permitted)`. Stats (`accepted=1 blocked=1 …`) and policy info are identical before and after.
4. **(c) Lines 40–51.** HAM (launched with `on -T sg_ham_t -u 778:778 … -s /proc/boot/secpollaunch`) and its Guardian both show as `sg_ham_t`. The restart command is the fixed IFS entry `t34-gate` (type `sg_gate_t`, creds `0:0`, pinned key). `sg-ham-arm` (as `sg_ham_arm_t`) registers `CONDDEATH` + restart for PID `356371`. Its printed `hamctrl -i` hint comes from the `497dfaf` binary and was not used; later commits removed it.
5. **(d) Lines 52–56.** `kill -9 356371`. HAM starts PID2 `905235` as `sg_gate_t`. `sgctl info`: generation 1, policy `0x9feab53c`, `latched=1 panic_reason=7`. The script contains no second launch and no load after the kill.
6. **(e) Lines 57–64.** Admin `clear`; identical `0x120` frames give chassis accept and infotainment block; stats `accepted=1 blocked=1`, telemetry `gen=1`, `policy=2682959164` (= `0x9feab53c`).
7. **(f) Lines 65–75.** The same six forbidden opens again return `errno=1`, with counters and policy info unchanged. `T34 UNIFIED PASS`, `rc=0`.

Scope: one SIGKILL and one restart within a boot, not recovery across a guest reboot. The secure IFS is policy enforcement, not an authenticated boot chain. Descriptor transfer and admin mutations other than `load` and `clear` were not tested. Before the passing boot, one secure trial stopped at `ham_attach: Operation not permitted` (no HAM rules from learning yet); after the reviewed HAM rules were added, a trial and then the recorded run both passed with the same PIDs. Raw logs, disks, IFS images and licensed binaries remain outside git.

**Codelab walkthrough — a separate service.** The tutorial's own `can-gate`, `cg-ctl`, `cg-send` and `cg-ham-arm` (upstream uBPF, unsigned `.cgb` bundles) were compiled with the tutorial's Makefile and SDP 8.0 `qcc` and run on a QEMU `aarch64le` image built with `--secpol=no` (`codelab-target.log`, 87 lines). Gate PID `364563` stayed the same through two commits (epochs 1 and 2) while 10 identical spoofed infotainment frames went from PASS (`shape_only` v1) to DROP (`steer_guard` v2, `sha256 e269ac5b`, 21 instructions); a tampered bundle (`CG_E_DIGEST`) and the older v1 (`CG_E_ROLLBACK`) were refused. HAM restarted the killed gate as PID `843797`, which re-staged the saved bundle (same digest, commit epoch 1) and dropped the spoofed frames; after the saved bundle was corrupted, the next replacement (PID `1024019`) came up EMPTY with `rejected 1`. That image had no security policy, so it says nothing about typed access; the signed-gateway runs above are the policy evidence.
