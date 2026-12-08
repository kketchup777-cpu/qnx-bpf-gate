# Compliance — QNX Everywhere License §4.6(i)

The non-commercial licence restricts publishing performance or functional evaluations or comparisons of **QNX-provided software** without prior written approval. The [Developer Relations clarification](COMPLIANCE_4_6_I.md) distinguishes this from showing a feature working or reporting results of our own application and test suite.

We publish what our gateway decided: frames accepted, blocked or dropped, the rule that fired, and the state of our policy after a reload or restart. An instruction count is a count of our interpreter's steps. The dispatch thread is configured for `SCHED_FIFO` priority 63; this is a setting, not a scheduling guarantee. We do not publish system timing, resource measurements or OS comparisons.

## Where the evidence comes from

| Environment | What ran |
|---|---|
| Host | The C gateway core and host driver; the Rust authoring and viewer tools; the spec → signed policy → gateway → telemetry flow; unit tests, fault injection and the codelab's host walkthrough. |
| Licensed QNX SDP 8.0 | `qcc` cross-build of the project's `can-gate`, `sgctl`, `sgsend` and `sg-ham-arm` for `aarch64le`; `secpolcompile` checks policy grammar, not access decisions. |
| Historical QEMU QNX 8.0 run, previous binary | Three resource-manager paths, signed policy load over `devctl`, different verdicts for identical frames on different ingress paths, a rejected update leaving the previous policy active, and a **manual** restart which re-verified the stored policy and came up latched. That guest did not use an enforcing policy. The current binary refuses startup unless it opens the installed policy and verifies its process type is `sg_gate_t`; it has not demonstrated these operations on the secure image. |

Two tests remain open: a restart **driven by HAM** (T3) and a typed client's access being **denied under an installed policy** (T4). Reading an ingress from an open path is not evidence that an unauthorized process cannot use that path. The signed-policy format checks authenticity, not freshness: an older, intact policy signed by the pinned key can still load.

## Reproduce the checks

```sh
./eval.sh
```

The suite includes `python3 verify_claims.py --repo .` and `tests/host/audit_4_6_i.sh`; see the [publication checklist](COMPLIANCE_4_6_I.md) for how to check a separate report. A missing licensed toolchain is reported as a skip, not a successful cross-build. Neither a host pass nor a successful cross-build establishes an on-target result.

## Licensing

The project code is Apache-2.0 (`LICENSE`). The main gateway uses its own interpreter and verifier. The codelab fetches upstream Apache-2.0 uBPF at a pinned revision and uses its interpreter instead. `c_gateway/qnx_stub/` contains hand-written host shims, not QNX headers; the cross-build uses the licensed headers from the SDP. The repository does not distribute the SDP or a bootable QNX image.
