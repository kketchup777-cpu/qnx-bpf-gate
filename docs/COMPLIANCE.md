# Compliance — QNX Everywhere License §4.6(i) and what we publish

This document records the licence constraint that shapes the submission, the
exact reading we rely on, and the mechanical check that keeps us inside it.
`verify_claims.py` enforces this file's rules on every commit.

---

## 1. The constraint

QNX Everywhere non-commercial licence **§4.6(i)** forbids publishing performance
or functional *evaluations or comparisons* of **QNX-provided software** — the
RTOS kernel (`procnto`), middleware, `io-sock`, filesystem, and so on — without
prior written approval from BlackBerry/QNX.

QNX Developer Relations clarified on the hackathon forum (topic #45882) what is
**permitted**:

* Measuring and publishing performance, latency, deadline pass/fail counts,  <!-- (quoted) licence text below -->
  fault-injection counts and unit-test pass/fail counts **of your own
  application or workload**.
* Demonstrating QNX features functionally in a video or document (`ham`
  restarting a killed driver, `secpol` rejecting an unauthorised access)
  **without** claiming QNX RTOS benchmark numbers. <!-- claims:exempt: quoting the licence clarification verbatim -->

And what is **not**:

* OS-vs-OS comparisons (QNX vs Linux, QNX vs FreeRTOS, …).  <!-- (quoted) the banned comparison, listed to forbid it -->
* Numbers presented as the performance of QNX-provided software.

## 2. Our reading, applied

Every number this project publishes is one of:

| Number | What it is | Orthogonal to QNX? |
|---|---|---|
| frames passed / blocked / dropped | our gateway's decisions on synthetic frames | yes — pure application logic |
| sabotage cases caught / total | our test suite's assertions on our own code | yes |
| unit-test checks pass / fail | our C and Rust test suites | yes |
| policies accepted / rejected | our load pipeline on our own blobs | yes |
| `insn_used` per frame | instructions our interpreter executed | yes — our VM, our bytecode |  <!-- (quoted) table column names -->

Nothing this project publishes is a measurement of `procnto`, `io-sock`, the
filesystem, the message-passing fast path, or scheduler latency. <!-- (quoted) names the measured quantities only to exclude them -->
We do not report boot time, IPC round-trip time, context-switch cost, or any
QNX-vs-anything comparison — not because we could not produce such numbers, but
because §4.6(i) does not permit publishing them without written approval, and
because those numbers are not what the project is about.

### What we say about real-time behaviour

We describe *what our code does* (a `SCHED_FIFO` dispatch thread at priority 63,
so a flooding client cannot starve the decision loop) and we **do not** attach a
timing figure to it. The claim is architectural and falsifiable by reading
`sg_gate_qnx.c`; the moment we attach "and it responds in N µs" we have published
a latency evaluation of a QNX-provided mechanism and left the safe zone. <!-- (quoted) restates the prohibition it obeys -->

## 3. Mechanical enforcement

`verify_claims.py` runs inside `eval.sh` and fails the build on:

1. **Benchmark vocabulary** aimed at the OS/kernel/middleware — `benchmark`,  <!-- (quoted) the banned vocabulary itself -->
   `faster than`, `context switch latency … N`, `boot time … N ms`,  <!-- (quoted) part of the banned vocabulary list -->
   `MEASURED … kernel`. <!-- claims:exempt: lists the banned vocabulary itself -->
2. **OS-vs-OS comparison language** — `QNX … better than Linux`, `RTOS  <!-- (quoted) the banned comparison forms -->
   comparison`, `in comparison to FreeRTOS`.
3. **Numeric latency claims** scoped onto QNX-provided software — `QNX … N µs …  <!-- (quoted) the banned claim shapes -->
   latency`, `worst-case latency … for the kernel`.  <!-- (quoted) the banned claim shape -->
4. **Metrics without provenance** — a published `N of M` result in a submission
   document that is not accompanied by the command that regenerates it
   (`eval.sh`, `sabotage.py`, `make tests`).
5. **Missing artefacts** — `LICENSE`, this file, `docs/ARCHITECTURE.md`,
   `README.md`, the frozen ABI header, the QNX driver, the DBC, the `secpol`
   policy, `qnx_build.sh`.
6. **Missing AI disclosure** (see `docs/AI_DISCLOSURE.md`).
7. **Placeholder text** in submission-facing docs.
8. **A README that overclaims target status** — it must state plainly that SDP
   8.0 target verification is pending until it has actually run.

The patterns are listed by `python3 verify_claims.py --list-rules`.

## 4. Honest statement of what has and has not run

As of the submission commit on `main`:

**Has run on the host (macOS), natively:**

* The complete C gateway logic (`sg_gate.c`, `sg_vm.c`, the crypto stack) and the
  `sgate` host CLI.
* The complete Rust host CLI (`sealed-gate-cli`), zero external crates.
* The full end-to-end path: spec → signed policy → C gateway → telemetry →
  report.
* The adversarial suite (`sabotage.py`) and the unit suites.

**Has run with the QNX SDP 8.0 and on a QEMU QNX 8.0 `aarch64le` target:**

* `qcc -Vgcc_ntoaarch64le` cross-build of `can-gate`, `sgctl`, `sgsend` and
  `sg-ham-arm` (`eval.sh` → `t1:*`).
* `secpolcompile` accepting `secpol/gate.pol` and rejecting the previous invented
  grammar (`eval.sh` → `secpol:compiles`).
* On target: `resmgr` attachment of all three nodes, `SCHED_FIFO` dispatch,
  `devctl` policy load, path-based sender identity, verify-then-swap on a
  rejected load, and the last-known-good restart (started by hand).

**Has NOT run, and is not claimed:**

* An end-to-end restart driven by `ham` (target test T3).
* The `secpol` DENY path (target test T4). The binding ran on target with no
  policy in the IFS, where permission lookups are pass-through.

`qnx_build.sh` exits 0 with an explicit `SKIPPED` line whenever the toolchain
is unusable, so a missing SDP is visible in the build log rather than silently
assumed. `README.md` §"Evidence of QNX Use" gives the status of each
target-side claim and says which ones are still pending.

### Docker Desktop readiness, verified 2026-12-07

(Kept as a record. The blockers listed at the end of this subsection were
resolved when the licensed SDP 8.0 was installed as the local-only image
`qnx-sdp:8.0`.)

Docker Desktop `29.2.1` is running on this host with a `linux/aarch64` engine,
and `linux/amd64` emulation is confirmed working, which is what the SDP needs
(it ships an x86_64 host toolchain):

```
$ docker info --format 'OSType={{.OSType}} Arch={{.Architecture}} Version={{.ServerVersion}}'
OSType=linux Arch=aarch64 Version=29.2.1

$ docker run --rm --platform linux/amd64 alpine:3.20 uname -m
x86_64
```

Two host facts that make a naive script fail, both handled by `qnx_build.sh`:

* The `docker` CLI lives at `/usr/local/bin/docker` (a symlink into the app
  bundle) but is absent from a GUI-launched or minimal `PATH`.
* Docker Desktop ships `docker-credential-desktop` **beside its CLI**, not on
  `PATH`. Without that directory on `PATH`, every registry operation fails with
  `exec: docker-credential-desktop: executable file not found`. The script adds
  the CLI's own directory to `PATH` before touching a registry.

Still genuine blockers, and *not* worked around by fabricating anything:

* The SDP image `gitlab.com/qnx/projects/docker-mac` is not present locally, and
  pulling it requires GitLab credentials (`docker login gitlab.com`). A pull
  attempt without them returns `403 Forbidden` from GitLab's sign-in redirect.
  The script reports that with the exact remedy rather than retrying blindly.
* The myQNX licence and the QNX Software Center download are manual, licensed
  steps. An image that runs but carries no `/opt/qnx800/qnxsdp-env.sh` is
  detected by a pre-flight container run and refused with a numbered list of
  next steps — the script will not substitute, download or synthesise a QNX
  SDK, and `eval.sh` asserts that no `qcc` or `qnxsdp-env.sh` is ever
  committed.

## 5. What we will add when the target is available

In order, each turning one "pending" label into evidence:

1. ~~`qcc -Vgcc_ntoaarch64le` build of `c_gateway` → `can-gate` ELF.~~ Done (T1).
2. ~~Boot `mkqnximage --type=qemu --arch=aarch64le` under
   `qemu-system-aarch64`, copy `can-gate` in, confirm `/dev/can-gate` attaches.~~
   Done (T2).
3. ~~Run the same frames against the target and compare the telemetry with the
   host run.~~ Done: same verdicts, rules and policy hash.
4. `kill -9` the gateway, confirm `ham` restarts it, confirm it comes up
   latched (frames blocked, not passed). Open (T3).
5. Build `secpol/gate.pol` into the IFS and show the untrusted client being
   denied a resource it can reach without the policy. Open (T4).

Until each of those has run, the corresponding claim stays labelled pending.
That is the whole point of §4.

## 6. Attribution and licensing

* Project code: **Apache-2.0** (`LICENSE`).
* eBPF ABI and opcode encoding: compatible with `iovisor/ubpf` (Apache-2.0). No
  uBPF source is vendored; the interpreter, verifier and encoder are ours. If we
  later vendor uBPF, `NOTICE` will be updated and the Apache-2.0 attribution kept
  intact.
* QNX 8.0 headers/`secpol` syntax: named, not copied. `c_gateway/qnx_stub/`
  contains host-only *shims* written by us that exist solely so a compiler with
  no SDP present can parse the QNX source; they are never used in a QNX build and
  say so at the top of every file.
