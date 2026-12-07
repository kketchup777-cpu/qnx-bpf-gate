# tests/host

Host-only checks added on `opus/integration`. They read text; none of them builds or runs the gateway.

| File | What it checks | Wired into `eval.sh` |
|---|---|---|
| `audit_4_6_i.sh` | Every line of the given text files (code blocks included) for published time values, rates, resource figures and OS comparisons. Exemptions: `[C]`, `(quoted)`, and main's `EXEMPT_MARK` from `verify_claims.py`. | not yet (plan item C12; on `818af68` it reports 12 lines, see `docs/COMPLIANCE_4_6_I.md` §5.2) |
| `audit_4_6_i.test.sh` | The audit catches 6 planted claims and passes 5 clean lines, so it can fail. | not yet (C12) |

Run:

```sh
tests/host/audit_4_6_i.test.sh
tests/host/audit_4_6_i.sh $(git ls-files '*.md' '*.txt' '*.json' '*.toml' '*.yml' '*.pol' '*.spec')
```

## What was not ported here, and why

The host harnesses from `opus/arch-codelab` (`test_gate.c`, `restart_probe.c`, the torn-LKG test and the
meta-sabotage loop) exercise the **codelab's** uBPF gate core (`cg_*` ABI, `CGB1` bundles). Main's gateway is a
different design (own VM, `SGSEALv1`), so they do not apply to it and are not in this folder. They live with the code
they test: `codelab/test/`, run by `codelab/test.sh`.

The equivalent guarantees for main come from main's own suites plus plan items C6–C9: per-layer sabotage cases, the
paired spoof cases with an allow-all control, the fuel at-cap/one-below pair, and the restart cases.
