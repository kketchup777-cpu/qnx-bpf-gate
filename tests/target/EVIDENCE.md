# Signed-gateway target evidence

Application source: `497dfafb6693a410b88a68dbea8ef9758869436a`. Both passing experiments used QNX 8.0 `aarch64le` under QEMU with real `can-gate` and typed callers. **T3 and T4 passed on different images.** These observations cover the project's signed gateway, not the `cg-ctl` codelab. The [verification procedures](README.md) are portable adaptations; the transcripts came from the original experiment scripts.

| Raw functional transcript (kept outside git) | SHA-256 of the complete file, original line endings |
|---|---|
| `t3-ham-restart.log` | `834fdf210f3d4bba289f9ff41dd772363ca330d9ce62ced934d41620342f16a8` |
| `t4-secpol-secure-ifs.log` | `7251322b1074e1905f116392cbc60d957eb46a2f4f3563acc4aebffb8542e064` |
| `t34-unified-secure-ham.log` (stopped; **not** a restart) | `1717596d42b05d348c925ac411b7a024acf91bb7f95f4f55f8543dfbc1bc3446` |

**T3 — recovery after one process death.** On a private copy of a development guest, the operator pushed the compiled fragment, loaded a signed envelope, and armed a libham `CONDDEATH` restart action for PID `659478`. The registered command launched the gate as `sg_gate_t` with its pinned public key. Lines 68–97 show `kill -9 659478`, a distinct typed PID `790550`, and the return of `ctl` and both ingress nodes. `sgctl info` reported generation 1 and CAN policy `0x9feab53c` both times; the replacement started **latched**, reason 7. There was no manual relaunch or policy reload. After admin `clear`, identical `0x120` frames yielded chassis accept (rule 0) and infotainment block (rule 2); stats changed from 0/0 to 1/1. This did not test a guest reboot.

**T4 — authorization at open on a secure IFS.** The `--secpol=secure` image used a reviewed system policy, immutable ID `f7a78efd`, not the learning policy. Secure IFS SHA-256: `77a26bc19b95c15e898586db2a9bcc90d3d2b33d7d745bc4800beba4517d5636`. Lines 66–93 show the live gate as `sg_gate_t` (PID `348179`). Every client had EUID 777, EGID 0 and no supplementary groups; every node had mode `0660` and owner/group `0:0`.

| Actual caller | Chassis ingress | Infotainment ingress | Control node |
|---|---|---|---|
| `sg_chassis_t` | 16 bytes written; frame accepted | `EPERM` | `EPERM` |
| `sg_infotain_t` | `EPERM` | 16 bytes written; frame blocked | `EPERM` |
| `sg_admin_t` | `EPERM` | `EPERM` | `O_RDWR`; `sgctl info` and `stats` succeeded |

All six negative results were **`open() = -1, errno = 1`**, not failures writing a frame or issuing a devctl. The six attempts left all returned counters and policy info unchanged. Lines 128–131 match files in the live guest against files extracted from the secure IFS. The secure OS policy ID above is not the CAN policy hash. This run did not exercise descriptor transfer, admin mutations or authenticated boot.

**T34 — stopped before HAM.** A derivative enforcing image (`e5dfcbab`, immutable) passed the T4 matrix. While preparing the signed last-known-good copy, `sgctl` under `sg_admin_t` could not open `/etc/sealed-sdv/active.sealed` (`Operation not permitted`, lines 31–33). This was an input file open, not a rejection by `ctl`. Testing stopped before HAM startup, registration or `SIGKILL`; no access grant was widened to continue. It neither demonstrates nor refutes HAM recovery on that image.
