# tests/host

Host-only checks. They read text and (for `secpol_compile.sh`) run a compiler; none of them builds or
runs the gateway itself.

| File | What it checks | Wired into `eval.sh` |
|---|---|---|
| `audit_4_6_i.sh` | Every line of the given text files (code blocks included) for published time values, rates, resource figures and OS comparisons. Exemptions: `[C]`, `(quoted)`, and main's `EXEMPT_MARK` from `verify_claims.py`. | yes, on the HTML the dashboard just generated (`dash:audit-4-6-i`, `dash:renders-gateway-telemetry`) |
| `audit_4_6_i.test.sh` | The audit catches every planted claim and passes the clean lines, so it can fail. | yes |
| `lint_secpol_class.sh` | `class can_gate { … }` in `secpol/gate.pol` equals the permission names `sg_gate_qnx.c` looks up. An empty extraction is a FAIL, not a skip: a lint that cannot see its subject must not report success. | yes (`secpol:class-matches-binding`) |
| `lint_secpol_class.test.sh` | The lint fails in both directions, ignores comments and unrelated string literals, and fails when one side is missing. | yes (`secpol:lint-self-test`) |
| `secpol_compile.sh` | Runs the real SDP 8.0 `secpolcompile` over `secpol/gate.pol` inside the local `qnx-sdp:8.0` image, and requires that its negative control (the previous revision's invented grammar) is rejected on the `->` token. Never pulls or pushes the image; `0` both halves right, `1` either wrong, `3` skipped with a reason. | yes (`secpol:compiles`; needs docker + the image, SKIP otherwise) |
| `secpol_compile.test.sh` | The compile gate can fail: a policy the compiler rejects fails the gate, prose fails it, an empty policy fails it, and a missing docker or image is a labelled skip rather than a pass. | yes (`secpol:compile-gate-self-test`) |

Run:

```sh
tests/host/audit_4_6_i.test.sh
tests/host/audit_4_6_i.sh $(git ls-files '*.md' '*.txt' '*.json' '*.toml' '*.yml' '*.pol' '*.spec')
tests/host/lint_secpol_class.test.sh
tests/host/lint_secpol_class.sh
tests/host/secpol_compile.sh        # needs docker + qnx-sdp:8.0, else SKIP
tests/host/secpol_compile.test.sh
```

Most scripts here only read text. `secpol_compile.sh` is the exception and the
reason it lives here anyway: it runs a compiler, but not ours — it drives QNX
SDP 8.0's `secpolcompile` inside a local container, so it needs no build of this
project and no target. A check that needs this project's binaries lives in
`eval.sh`.

## What was not ported here, and why

The codelab's own harnesses (`test_gate.c`, `restart_probe.c`, the torn-LKG test and the meta-sabotage loop)
exercise the **codelab's** uBPF gate core (`cg_*` ABI, `CGB1` bundles). The main gateway is a different design
(own VM, `SGSEALv1`), so those do not apply to it and are not in this folder. They live with the code they test:
`codelab/test/`, run by `codelab/test.sh`.

The equivalent guarantees for the main gateway come from its own suites: per-layer sabotage cases, the paired
spoof cases with an allow-all control, the fuel at-cap/one-below pair, and the restart cases.
