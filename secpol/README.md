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

## What is verified only on the target

Secure-image enforcement is **pending**. On a booted merged-policy image, verify the gate's type and each client's type, then exercise the allow and deny paths using equivalent DAC credentials so a mode-bit failure cannot masquerade as a successful type check:

- Each producer can open and write its own ingress. Opening the other ingress for writing must fail with `EPERM`; neither producer may open `ctl` for observation or administration.
- A descriptor passed across types must not authorize a cross-ingress write or a control operation, including stats. Rejection must leave counters, latch and active policy unchanged.
- An operator can inspect and load, latch and clear via `sgctl` on `ctl`, but cannot send on either ingress. A read-only control descriptor cannot mutate the gate. Ingress devctls return `ENOTTY`; frame writes on `ctl` return `EACCES`.
- Confirm that ordinary boot services and both authorized producer paths still work. A failed launch, missing node or DAC denial alone is not evidence of a working confinement policy.
