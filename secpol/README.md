# QNX security policy for `/dev/can-gate`

[`gate.pol`](gate.pol) is an application policy fragment, not a boot policy. The resource manager publishes three paths with `resmgr_attach()` on one channel. It requires an active policy, resolves the named type `sg_gate_t`, checks that it matches its own process type, and requests all six permissions with `SECPOL_PERM_STRICT`. If any step fails, it exits before attaching the nodes. There is no environment-variable or root override for a missing policy.

## Access contract

The server checks the actual message sender (`ctp->info`) against the verified gate type. The distinct, server-owned node attributes determine which permission applies, not any CAN frame field. Authorization precedes `iofunc_open_default()`, so a denial does not bind a descriptor; the library must still approve ordinary mode and sharing checks. Nodes have mode `0660`: arrange appropriate filesystem credentials **as well as** the security type.

| Process type | Node | Open and use |
|---|---|---|
| `sg_chassis_t` | `/dev/can-gate/in/chassis` | `O_WRONLY`; `send_chassis` at open and every frame write |
| `sg_infotain_t` | `/dev/can-gate/in/infotainment` | `O_WRONLY`; `send_infotainment` at open and every frame write |
| `sg_admin_t` | `/dev/can-gate/ctl` | `O_RDONLY` or `O_RDWR`; `observe` at open and every devctl, including `POLICY_INFO` and `STATS` |

On `ctl`, `POLICY_LOAD`, `PANIC_LATCH` and `LATCH_CLEAR` also require a writable descriptor and `load`, `latch` or `clear`, respectively. `sgctl` uses `O_RDWR`. Writes to `ctl` are refused, as are devctls on ingress. An inherited or passed descriptor does not transfer a sender's custom permission. The path-to-port mapping distinguishes ingress nodes, **not** two processes entitled to use the same node.

## Host verification

```sh
tests/host/lint_secpol_class.sh
tests/host/lint_secpol_class.test.sh
tests/host/secpol_compile.sh
tests/host/secpol_compile.test.sh
```

The lint checks the class, the C binding's lookups and the exact set of client grants. The self-test includes missing, shared and cross-type grants. It also calls the production open, write and devctl handlers with simulated senders and descriptors, checking rejection before default open or state changes and exercising authorized writes and control operations. The compile check uses the local `qnx-sdp:8.0` image and the real `secpolcompile`: the fragment must produce a nonempty binary and an invalid control must be rejected. No network or registry pull is needed. Exit `3` means the compiler was unavailable; it is not a pass. Neither compilation nor a host test demonstrates enforcement by a running QNX system.

## Image integration

Use `mkqnximage --secpol=open` to collect a system-wide learning policy, seeding the image with the application's named types and custom class for the typed launch flow. Learning mode is not confinement. Review the resulting policy together with the rules in this fragment: in particular, remove extra client grants rather than blindly unioning them. The merged policy must also support the boot services, launcher type transitions, filesystem access to the pinned key and sealed policy, and any separately configured HAM service. The gate itself needs `public_channel` for the dispatch channel and `pathspace` for its three attachments. It does not arm HAM.

For the secure build, pass the **merged system policy**, not `gate.pol` alone:

```sh
mkqnximage --type=qemu --arch=aarch64le --secpol=secure --policy=merged.pol
```

See the SDP 8.0 [image options](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html) and [custom permission checks](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_get_permission.html).

## Access decisions verified only on the target (T4)

The [target evidence](../tests/target/EVIDENCE.md) records a `--secpol=secure` build and boot, not a learning-mode result. The guest reported immutable system policy `f7a78efd` and gate PID `348179` of type `sg_gate_t`. Trusted image startup launched the clients. Each had EUID 777, EGID 0 and no supplementary groups; every node had mode `0660` and owner/group `0:0`. With those same credentials, only the caller's type distinguished an allowed open from a refused one:

| Client | chassis (`O_WRONLY`) | infotainment (`O_WRONLY`) | ctl (`O_RDWR`) |
|---|---|---|---|
| `sg_chassis_t` | Wrote 16 bytes; frame accepted | `EPERM` | `EPERM` |
| `sg_infotain_t` | `EPERM` | Wrote 16 bytes; frame blocked | `EPERM` |
| `sg_admin_t` | `EPERM` | `EPERM` | Opened; `sgctl info` and `stats` succeeded |

The two writes carried identical `0x120` frames. A successful write authorized submission to the gate; the signed CAN policy (`0x9feab53c`) decided the verdict. The six `EPERM` results were failures at `open()`. Before and after those attempts, all reported counters and policy info matched, including one accepted, one blocked, generation 1 and an unlatched gate.

T4 did not test transferred descriptors, read-only control mutations, ingress devctls, writes on `ctl`, or all admin commands. Nor does enforcement authenticate the boot chain or establish production hardening of the base policy. T3's HAM restart used a **different**, copied development guest with policy pushed after boot. T34 repeated it on an enforcing secure IFS together with the T4 matrix; the HAM rules it needed (types `sg_ham_t` and `sg_ham_arm_t` only) are in [`tests/target/t34-ham.pol`](../tests/target/t34-ham.pol).
