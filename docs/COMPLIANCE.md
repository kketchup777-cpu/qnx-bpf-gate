# Compliance — QNX Everywhere License §4.6(i)

The non-commercial licence restricts publishing performance or functional evaluations or comparisons of **QNX-provided software** without prior written approval. The [Developer Relations clarification](COMPLIANCE_4_6_I.md) distinguishes this from showing a feature working or reporting results of our own application and test suite.

We publish what our gateway decided: frames accepted, blocked or dropped, the rule that fired, and the state of our policy after a reload or restart. An instruction count is a count of our interpreter's steps. The dispatch thread is configured for `SCHED_FIFO` priority 63; this is a setting, not a scheduling guarantee. We do not publish system timing, resource measurements or OS comparisons.

## Where the evidence comes from

| Environment | What ran |
|---|---|
| Host | The C gateway core and host driver; the Rust authoring and viewer tools; the spec → signed policy → gateway → telemetry flow; unit tests, fault injection and the codelab's host walkthrough. |
| Licensed QNX SDP 8.0 | `qcc` cross-build of the project's `can-gate`, `sgctl`, `sgsend` and `sg-ham-arm` for `aarch64le`; `secpolcompile` checks policy grammar, not access decisions. |
| Historical QEMU QNX 8.0 run, previous binary | Three resource-manager paths, signed policy load over `devctl`, different verdicts for identical frames on different ingress paths, a rejected update leaving the previous policy active, and a **manual** restart which re-verified the stored policy and came up latched. That guest did not use an enforcing policy. It is not evidence for the current typed access checks. |

[T3 and T4](../tests/target/EVIDENCE.md) demonstrated a HAM-driven restart and type-based open denials on separate images. A combined secure-image restart remains unverified. The signed-policy format checks authenticity, not freshness: an older, intact policy signed by the pinned key can still load.

## Reproduce the checks

```sh
./eval.sh
```

The suite includes `python3 verify_claims.py --repo .` and `tests/host/audit_4_6_i.sh`; see the [publication checklist](COMPLIANCE_4_6_I.md) for how to check a separate report. A missing licensed toolchain is reported as a skip, not a successful cross-build. Neither a host pass nor a successful cross-build establishes an on-target result.

## Licensing

The project code is Apache-2.0 (`LICENSE`). The main gateway uses its own interpreter and verifier. The codelab fetches upstream Apache-2.0 uBPF at a pinned revision and uses its interpreter instead. `c_gateway/qnx_stub/` contains hand-written host shims, not QNX headers; the cross-build uses the licensed headers from the SDP. The repository does not distribute the SDP or a bootable QNX image.
