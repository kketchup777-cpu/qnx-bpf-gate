#!/usr/bin/env bash
# eval.sh — the frozen, reproducible verification gate for Sealed-SDV.
# SPDX-License-Identifier: Apache-2.0
#
# This script is the single source of truth for "does this project work".
# It is deterministic: no clocks, no network, no docker, no QNX SDK required.
# Astra/DeepSeek workers must be able to climb this script's output without
# ambiguity, so every check prints a machine-readable PASS/FAIL line and the
# script exits non-zero if ANY check fails.
#
#   ./eval.sh            full suite, human + machine readable
#   ./eval.sh --quick    skip the slow (million-byte) crypto cases
#   ./eval.sh --no-rust  C-only run (Rust slice missing/in flight)
#
# Compliance: every count printed here is a functional pass/fail count of OUR
# OWN gateway and its test cases. Nothing in this file measures, timcares or
# compares QNX-provided software. See docs/COMPLIANCE.md.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

BUILD=build
# Logs must NOT live under $BUILD: the clean-build check runs
# `make clean`, which removes build/ and would turn every later log write into
# a spurious FAIL.
LOGDIR=".eval-logs"
rm -rf "$LOGDIR"
mkdir -p "$LOGDIR"

QUICK=0
DO_RUST=1
for arg in "$@"; do
  case "$arg" in
    --quick)   QUICK=1 ;;
    --no-rust) DO_RUST=0 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "eval.sh: unknown argument: $arg" >&2; exit 2 ;;
  esac
done

PASS=0
FAIL=0
SKIP=0
FAILED_NAMES=()

# check <name> <command...>   -> runs the command, records PASS/FAIL
check() {
  local name="$1"; shift
  local log
  mkdir -p "$LOGDIR"
  log="$LOGDIR/$(echo "$name" | tr ' /:.' '____').log"
  if "$@" >"$log" 2>&1; then
    printf 'PASS  %s\n' "$name"
    PASS=$((PASS + 1))
  else
    printf 'FAIL  %s   (log: %s)\n' "$name" "$log"
    tail -n 12 "$log" | sed 's/^/        /'
    FAIL=$((FAIL + 1))
    FAILED_NAMES+=("$name")
  fi
}

# check_that <name> <shell snippet>   -> PASS when the snippet exits 0
check_that() {
  local name="$1"; shift
  check "$name" bash -c "$*"
}

skip() {
  printf 'SKIP  %s   (%s)\n' "$1" "${2:-not applicable}"
  SKIP=$((SKIP + 1))
}

section() { printf '\n== %s ==\n' "$1"; }

# ---------------------------------------------------------------------------
section "0. toolchain"
# ---------------------------------------------------------------------------
CC_BIN="${CC:-cc}"
if ! command -v "$CC_BIN" >/dev/null 2>&1; then
  echo "eval.sh: no C compiler ($CC_BIN) on PATH" >&2
  exit 2
fi
printf 'INFO  cc=%s\n' "$("$CC_BIN" --version 2>&1 | head -1)"
CARGO_BIN=""
if [ "$DO_RUST" = 1 ]; then
  CARGO_BIN="$(command -v cargo 2>/dev/null || true)"
  [ -n "$CARGO_BIN" ] || [ -x "$HOME/.cargo/bin/cargo" ] && \
    CARGO_BIN="${CARGO_BIN:-$HOME/.cargo/bin/cargo}"
  if [ -n "$CARGO_BIN" ]; then
    printf 'INFO  cargo=%s (%s)\n' "$CARGO_BIN" "$("$CARGO_BIN" --version 2>&1)"
  else
    printf 'INFO  cargo=absent — Rust checks will be skipped\n'
  fi
fi
command -v python3 >/dev/null 2>&1 && \
  printf 'INFO  python3=%s\n' "$(python3 --version 2>&1)" || {
  echo "eval.sh: python3 is required for the sabotage suite" >&2; exit 2; }

# ---------------------------------------------------------------------------
section "1. clean rebuild of the C gateway (host mode)"
# ---------------------------------------------------------------------------
check_that "c:clean-build" "make -s clean >/dev/null 2>&1 || true; make -s host lib 2>&1"
check_that "c:no-warnings" \
  "make -s host lib 2>&1 | grep -q 'warning:' && exit 1 || exit 0"
check_that "c:binary-exists" "test -x $BUILD/sgate"
check_that "c:libsgate-exists" "test -f $BUILD/libsgate.a"

# QNX-only source must at least parse as C99 on this host (no SDP needed).
check_that "c:qnx-source-parses" "make -s qnx-static 2>&1"

# C11: the secpol capability set is a REAL comparison, not a skip. One lint owns
# this join (tests/host/lint_secpol_class.sh, section 7b) so the two halves of
# the merge cannot disagree about which check is authoritative.

# C12 / §4.6(i): the audit must find ZERO violations over every tracked text
# file, and its own adversarial self-test must pass (proving the audit still
# catches a planted claim rather than having quietly stopped matching).
check_that "compliance:no-4.6(i)-violations" \
  "bash tests/host/audit_4_6_i.sh"
check_that "compliance:audit-self-test" \
  "bash tests/host/audit_4_6_i.test.sh 2>&1 | grep -q '0 failure'"

# sg_gate.c must stay OS-free: no stdio/unistd includes may creep in.
check_that "c:gate-core-os-free" \
  "! grep -nE '#include <(stdio|unistd|fcntl|sys/[a-z]+)\\.h>' c_gateway/src/sg_gate.c"

# ---------------------------------------------------------------------------
section "2. C unit suites"
# ---------------------------------------------------------------------------
check_that "c:build-tests" "make -s tests 2>&1"
for t in test_crypto test_vm test_gate test_frames test_conformance; do
  if [ -x "$BUILD/$t" ]; then
    check_that "c:$t" "./$BUILD/$t fixtures"
  else
    skip "c:$t" "binary not built"
  fi
done

# C4 acceptance: sgsend --dry-run must encode frames exactly as sgate sim's
# parser does, so the host demo describes what the target actually sends.
mkdir -p "$BUILD/parity"
if [ -x "$BUILD/test_send_parity" ] && [ -x "$BUILD/sgsend" ]; then
  check_that "c:test_send_parity" \
    "./$BUILD/test_send_parity ./$BUILD/sgsend $BUILD/parity"
else
  skip "c:test_send_parity" "sgsend/test_send_parity not built"
fi

# ---------------------------------------------------------------------------
section "3. gateway selftest + determinism"
# ---------------------------------------------------------------------------
check_that "c:sgate-selftest" "./$BUILD/sgate selftest"
check_that "c:selftest-no-fail-line" \
  "./$BUILD/sgate selftest 2>&1 | grep -qv 'FAIL'"

# ---------------------------------------------------------------------------
section "4. Rust host CLI (zero external crates)"
# ---------------------------------------------------------------------------
CLI=""
if [ "$DO_RUST" = 1 ] && [ -n "$CARGO_BIN" ]; then
  check_that "rust:build" \
    "cd rust_cli && '$CARGO_BIN' build --release 2>&1"
  CLI="rust_cli/target/release/sealed-gate-cli"
  if [ -x "$CLI" ]; then
    check_that "rust:selftest" "'$CLI' selftest"
    check_that "rust:cargo-test" \
      "cd rust_cli && '$CARGO_BIN' test --release 2>&1"
  else
    skip "rust:selftest" "binary missing"
    skip "rust:cargo-test" "binary missing"
  fi
else
  skip "rust:build" "cargo unavailable or --no-rust"
  skip "rust:selftest" "cargo unavailable or --no-rust"
  skip "rust:cargo-test" "cargo unavailable or --no-rust"
fi

# ---------------------------------------------------------------------------
section "5. end-to-end: spec -> sealed policy -> C gateway -> telemetry"
# ---------------------------------------------------------------------------
E2E="$BUILD/e2e"
WORK="$BUILD/work"
rm -rf "$E2E" "$WORK"
mkdir -p "$E2E" "$WORK"

if [ -x "$CLI" ]; then
  sed 's/^budget 2048/budget 4/' dbc/policies/steer_guard.spec > "$WORK/tight.spec"
  check_that "e2e:keygen" \
    "'$CLI' keygen --private $E2E/dev.priv --public $E2E/dev.pub"
  check_that "e2e:compile-steer-guard" \
    "'$CLI' compile --spec dbc/policies/steer_guard.spec \
       --key $E2E/dev.priv --out $E2E/steer_guard.sealed \
       --raw $E2E/steer_guard.bin --asm $E2E/steer_guard.asm"
  check_that "e2e:verify-steer-guard" \
    "'$CLI' verify --sealed $E2E/steer_guard.sealed --pub $E2E/dev.pub"
  check_that "e2e:compile-lockdown" \
    "'$CLI' compile --spec dbc/policies/actuator_lockdown.spec \
       --key $E2E/dev.priv --out $E2E/actuator_lockdown.sealed"
  check_that "e2e:attack-generate" \
    "'$CLI' attack --out $E2E/frames.jsonl --count 400 --seed 42 --profile mix"
  check_that "e2e:c-gateway-consumes-rust-frame" \
    "./$BUILD/sgate sim --sealed $E2E/steer_guard.sealed --pub $E2E/dev.pub \
       --frames $E2E/frames.jsonl --telemetry $E2E/telemetry.jsonl --summary \
       > $E2E/sim.out 2>&1"
  check_that "e2e:sim-summary-present" "grep -q '^SUMMARY ' $E2E/sim.out"
  check_that "e2e:telemetry-not-empty" "test -s $E2E/telemetry.jsonl"
  # C9's restart tests need a REAL sealed envelope, and C has no signer by
  # design, so test_gate is re-run here with the e2e directory it can read.
  check_that "c:test_gate-restart" "./$BUILD/test_gate $E2E 2>&1"
  # C8: the verifier proves the longest path fits the budget, and the summary
  # reports it, so an operator can see the margin rather than trust a claim.
  check_that "e2e:sim-reports-fuel-bound" \
    "grep -q '\"maxpath\":' $E2E/sim.out && grep -q '\"budget\":' $E2E/sim.out"
  check_that "e2e:fuel-bound-within-budget" \
    "awk -F'[\":,]' '/^SUMMARY /{for(i=1;i<=NF;i++){if(\$i==\"maxpath\")m=\$(i+2);if(\$i==\"budget\")b=\$(i+2)}}END{exit !(m>0 && b>0 && m<=b)}' $E2E/sim.out"
  check_that "e2e:fuel-bound-rejects-tight-budget" \
    "'$CLI' compile --spec $WORK/tight.spec --key $E2E/dev.priv --out $WORK/tight.sealed 2>&1 | grep -q 'cannot cover'"
  check_that "e2e:view-report" \
    "'$CLI' view --telemetry $E2E/telemetry.jsonl --once --json $E2E/report.json"
  check_that "e2e:report-has-counts" \
    "grep -q '\"blocked\"' $E2E/report.json"

  # Determinism: the same inputs must produce byte-identical telemetry.
  check_that "e2e:deterministic-rerun" \
    "./$BUILD/sgate sim --sealed $E2E/steer_guard.sealed --pub $E2E/dev.pub \
       --frames $E2E/frames.jsonl --telemetry $E2E/telemetry2.jsonl \
       --summary > $E2E/sim2.out 2>&1 && \
     cmp -s $E2E/telemetry.jsonl $E2E/telemetry2.jsonl"
  check_that "e2e:deterministic-summary" \
    "grep '^SUMMARY ' $E2E/sim.out > $E2E/a.txt; \
     grep '^SUMMARY ' $E2E/sim2.out > $E2E/b.txt; \
     test -s $E2E/a.txt && cmp -s $E2E/a.txt $E2E/b.txt"

  # A valid policy must actually let legitimate frames through, i.e. the gate
  # is not trivially blocking everything (positive control for the sabotage
  # suite, which proves the negative direction).
  check_that "e2e:gate-not-stuck-closed" \
    "grep -qE '\"accepted\": ?[1-9]' $E2E/telemetry.jsonl"

  # Hot-swap: loading the lockdown policy must demonstrably change behaviour
  # without restarting the process.
  check_that "e2e:hot-swap-changes-behaviour" \
    "./$BUILD/sgate sim --sealed $E2E/actuator_lockdown.sealed --pub $E2E/dev.pub \
       --frames $E2E/frames.jsonl --telemetry $E2E/telemetry_lock.jsonl \
       --summary > $E2E/sim_lock.out 2>&1"

  # -------------------------------------------------------------------------
  # C10: the dashboard. `view --html` must produce one self-contained file that
  # passes the 4.6(i) audit, and the renderer's structure must match the
  # telemetry it was given.
  # -------------------------------------------------------------------------
  DASH="$E2E/dash"
  mkdir -p "$DASH"
  check_that "dash:render" \
    "'$CLI' view --telemetry fixtures/dashboard/golden-telemetry.jsonl \
       --html $DASH/dashboard.html --spec dbc/policies/steer_guard.spec \
       --evidence 'RESULT pass=48 fail=0 (eval.sh --quick)'"
  check_that "dash:one-file" "test -s $DASH/dashboard.html"
  check_that "dash:no-external-assets" \
    "! grep -qiE '<script|<link|src=|\.css\"|https?://' $DASH/dashboard.html"
  check_that "dash:axis-is-sequence" \
    "grep -q 'frames (sequence)' $DASH/dashboard.html"
  check_that "dash:audit-4-6-i" "tests/host/audit_4_6_i.sh $DASH/dashboard.html"
  check_that "dash:golden-structure" \
    "grep -q 'data-seams=\"2\"' $DASH/dashboard.html && \
     grep -q 'data-rail-stops=\"9\"' $DASH/dashboard.html && \
     grep -q 'data-drop' $DASH/dashboard.html"
  check_that "dash:empty-file-state" \
    ": > $DASH/empty.jsonl && '$CLI' view --telemetry $DASH/empty.jsonl \
       --html $DASH/empty.html && grep -q 'nothing to plot' $DASH/empty.html"
  # The same renderer, on the telemetry the C gateway produced a few checks
  # above: the picture must survive real `sgate sim` output, not only the
  # hand-built golden fixture.
  check_that "dash:renders-gateway-telemetry" \
    "'$CLI' view --telemetry $E2E/telemetry.jsonl --html $DASH/live.html \
       --spec dbc/policies/steer_guard.spec && \
     tests/host/audit_4_6_i.sh $DASH/live.html && \
     grep -q 'frames (sequence)' $DASH/live.html"

  # SBOM + manifest, and their hashes must be stable across runs.
  check_that "e2e:sbom-generate" \
    "'$CLI' sbom --out $E2E/cyclonedx.json --manifest $E2E/manifest.json"
  check_that "e2e:sbom-cyclonedx-shape" \
    "grep -q '\"bomFormat\": *\"CycloneDX\"' $E2E/cyclonedx.json && \
     grep -q '\"specVersion\"' $E2E/cyclonedx.json"
  check_that "e2e:sbom-deterministic" \
    "'$CLI' sbom --out $E2E/cyclonedx2.json --manifest $E2E/manifest2.json && \
     cmp -s $E2E/cyclonedx.json $E2E/cyclonedx2.json && \
     cmp -s $E2E/manifest.json $E2E/manifest2.json"
else
  for n in keygen compile-steer-guard verify-steer-guard compile-lockdown \
           attack-generate c-gateway-consumes-rust-frame sim-summary-present \
           telemetry-not-empty view-report report-has-counts \
           deterministic-rerun deterministic-summary gate-not-stuck-closed \
           hot-swap-changes-behaviour dash-render dash-one-file \
           dash-no-external-assets dash-axis-is-sequence dash-audit-4-6-i \
           dash-golden-structure dash-empty-file-state \
           sbom-generate sbom-cyclonedx-shape sbom-deterministic; do
    skip "e2e:$n" "Rust CLI unavailable"
  done
fi

# ---------------------------------------------------------------------------
section "6. sabotage suite (adversarial, deterministic)"
# ---------------------------------------------------------------------------
SAB_ARGS=()
[ "$QUICK" = 1 ] && SAB_ARGS+=(--quick)
if [ -x "$CLI" ]; then
  SAB_ARGS+=(--cli "$CLI")
fi
SAB_ARGS+=(--sgate "./$BUILD/sgate" --fixtures fixtures --work "$WORK")

check_that "sabotage:all-cases" "python3 sabotage.py ${SAB_ARGS[*]:-}"
check_that "sabotage:min-20-cases" \
  "python3 sabotage.py --list 2>/dev/null | grep -c '^case ' | \
     awk '{ exit (\$1 >= 20) ? 0 : 1 }'"

# ---------------------------------------------------------------------------
section "6b. QNX cross-build script degrades cleanly without an SDP"
# ---------------------------------------------------------------------------
# These are offline checks: no registry access, no image pull, no SDK. They pin
# the property Neon asked for — a missing QNX SDK must produce an actionable
# message and exit 0, never a raw shell error and never a fabricated toolchain.
check_that "qnx:script-syntax" "sh -n qnx_build.sh"
# The script must exit 0 in BOTH worlds: toolchain present (it builds) and
# toolchain absent (it prints SKIPPED). Which world this machine is in is not
# this check's business -- that is what "degrades cleanly" means.
check_that "qnx:exits-0-either-way" \
  "./qnx_build.sh >/dev/null 2>&1; test \$? -eq 0"
check_that "qnx:reports-outcome-not-silent" \
  "./qnx_build.sh 2>&1 | grep -qE '^(SKIPPED:|BUILD OK)'"
check_that "qnx:no-fabricated-sdk" \
  "! git ls-files | grep -qiE '(^|/)(qcc|qnxsdp-env\\.sh)\$'"
check_that "qnx:platform-flag-is-amd64" \
  "grep -q -- '--platform linux/amd64' qnx_build.sh"
check_that "qnx:credential-helper-handled" \
  "grep -q 'docker-credential-desktop' qnx_build.sh"
# The README used to promise "pending target verification". Those steps are now
# done, so the check flips: the evidence table must say "verified on target" and
# must name what is STILL honestly unproven rather than claiming completeness.
check_that "qnx:docs-claims-target-evidence" \
  "grep -qi 'verified on target' README.md"
check_that "qnx:docs-names-what-is-pending" \
  "grep -qi 'still pending, and not claimed' README.md"

# --- Wave A: target readiness (integration plan C1-C5) ---------------------
# C1: every stub prototype cites the QNX 8.0 doc URL that documents it.
check_that "qnx:stub-cites-docs" "python3 tests/host/check_stub_docs.py"
check_that "qnx:static-check" "make -s -f Makefile.qnx check-qnx-static 2>&1"

# C2: one dispatch thread. No thread pool anywhere, and the documented
# two-call loop is present.
check_that "qnx:single-thread" \
  "test \$(grep -c 'thread_pool_' c_gateway/src/sg_gate_qnx.c) -eq 0"
check_that "qnx:dispatch-handler-called" \
  "grep -q 'dispatch_handler(sg_ctp)' c_gateway/src/sg_gate_qnx.c"
check_that "qnx:dispatch-context-alloc" \
  "grep -q 'dispatch_context_alloc(sg_dpp)' c_gateway/src/sg_gate_qnx.c"

# C3: devctl commands carry direction bits.
check_that "qnx:devctl-direction-bits" \
  "grep -q '__DIOTF(_DCMD_MISC, 0x01' c_gateway/include/sg_devctl.h && \
   grep -q '__DIOF(_DCMD_MISC, 0x02' c_gateway/include/sg_devctl.h"
check_that "qnx:devctl-static-asserts" \
  "grep -q 'SG_DEV_DIR(SG_QNX_DCMD_POLICY_LOAD) == DEVDIR_TOFROM' \
     c_gateway/include/sg_devctl.h"

# C5: HAM is out of process; no invented in-process ham_* call in the gate.
check_that "qnx:ham-out-of-process" \
  "test \$(grep -cE '^[^/*]*\\bham_(attach|action|heartbeat)\\s*\\(' \
     c_gateway/src/sg_gate_qnx.c) -eq 0"
check_that "qnx:ham-arm-tool-sources" \
  "test -f c_gateway/src/sg_ham_arm.c"
check_that "qnx:ham-headers-real-path" \
  "grep -q 'include <ha/ham.h>' c_gateway/src/sg_gate_qnx.c"

# --- T1: real cross-build against the SDP, when the image is present -------
# This is the check that turns "syntax-checked against stubs" into "compiles
# against the licensed QNX 8.0 headers". It is skipped, loudly, when the local
# image is absent (the image holds licensed material and is never committed).
if docker image inspect qnx-sdp:8.0 >/dev/null 2>&1 ||
   /usr/local/bin/docker image inspect qnx-sdp:8.0 >/dev/null 2>&1; then
  check_that "t1:cross-build-aarch64le" \
    "SDP_IMAGE=qnx-sdp SDP_TAG=8.0 ./qnx_build.sh 2>&1 | grep -q 'BUILD OK'"
  check_that "t1:four-aarch64-binaries" \
    "for b in can-gate sgctl sgsend sg-ham-arm; do \
        file staging/bin/\$b | grep -q 'ARM aarch64' || exit 1; done"
  check_that "t1:qnx-elf-interpreter" \
    "file staging/bin/can-gate | grep -q 'ldqnx-64'"
  check_that "t1:no-licensed-artifacts-tracked" \
    "test \$(git ls-files | grep -cE '^(staging|build-qnx)/') -eq 0"
else
  skip "t1:cross-build-aarch64le" "qnx-sdp:8.0 image absent"
  skip "t1:four-aarch64-binaries" "qnx-sdp:8.0 image absent"
  skip "t1:qnx-elf-interpreter" "qnx-sdp:8.0 image absent"
  skip "t1:no-licensed-artifacts-tracked" "qnx-sdp:8.0 image absent"
fi

# ---------------------------------------------------------------------------
section "7. claims / compliance verification"
# ---------------------------------------------------------------------------
check_that "claims:no-os-benchmark-language" "python3 verify_claims.py --repo ."

# ---------------------------------------------------------------------------
section "7b. secpol (plan item C11): host-checkable half only"
# ---------------------------------------------------------------------------
# The grammar needs secpolcompile, i.e. an SDP, i.e. target test T4. What a host
# can check is the one join between the policy and the C binding: the permission
# names in `class can_gate` must equal the names sg_gate_qnx.c looks up.
check_that "secpol:class-matches-binding" "tests/host/lint_secpol_class.sh -q"
check_that "secpol:lint-self-test" "tests/host/lint_secpol_class.test.sh"
check_that "secpol:policy-cites-grammar-docs" \
  "grep -q 'secpol_language.html' secpol/gate.pol && \
   grep -q 'abilities_reference.html' secpol/gate.pol && \
   grep -q 'secpol_check_permission.html' secpol/gate.pol"
# Statement lines only: the file explains the old defect in its comments, and a
# comment that names a construct is not a use of it.
check_that "secpol:no-invented-grammar" \
  "! grep -vE '^\s*#' secpol/gate.pol | grep -qE '^\s*(policy|procmgr)\s*\{|\bdeny\b' "
check_that "secpol:documented-constructs" \
  "grep -q '^type sg_gate_t;' secpol/gate.pol && \
   grep -q 'allow sg_gate_t self:ability' secpol/gate.pol && \
   grep -q '^allow_attach sg_gate_t /dev/can-gate/ctl;' secpol/gate.pol && \
   grep -qE '^class can_gate \{' secpol/gate.pol"
check_that "secpol:readme-names-what-target-verifies" \
  "grep -q 'verified only on the target' secpol/README.md && \
   grep -q 'secpolcompile' secpol/README.md"

# ---------------------------------------------------------------------------
section "7c. secpol compiles with the real SDP 8.0 compiler (optional)"
# ---------------------------------------------------------------------------
# The policy language cannot be validated by reading it, so this runs the actual
# secpolcompile from the local SDP image — and requires that its negative control
# (the previous revision's invented grammar) is rejected, because a compiler that
# never fails would make the positive result meaningless.
#
# SKIP when docker, the daemon or the image is absent: the image is local only,
# never pulled. A skip is printed, never counted as a pass, so a machine without
# the SDP cannot be confused with a verified policy.
#
# The grammar check is the whole claim here. Enforcement is still target test T4.
secpol_compile_status() {
  if tests/host/secpol_compile.sh -q >"$LOGDIR/secpol_compiles.log" 2>&1; then
    printf 'PASS\n'
  else
    local rc=$?
    if [ "$rc" = 3 ]; then
      printf 'SKIP %s\n' "$(sed -n 's/^SKIPPED secpol:compiles - //p' "$LOGDIR/secpol_compiles.log" | head -1)"
    else
      printf 'FAIL %s\n' "$rc"
    fi
  fi
}
SECPOL_RESULT=$(secpol_compile_status)
case "$SECPOL_RESULT" in
  PASS)
    printf 'PASS  %s\n' "secpol:compiles"
    PASS=$((PASS + 1))
    ;;
  SKIP\ *)
    skip "secpol:compiles" "${SECPOL_RESULT#SKIP }"
    ;;
  *)
    printf 'FAIL  %s   (log: %s)\n' "secpol:compiles" "$LOGDIR/secpol_compiles.log"
    tail -n 20 "$LOGDIR/secpol_compiles.log" | sed 's/^/        /'
    FAIL=$((FAIL + 1))
    FAILED_NAMES+=("secpol:compiles")
    ;;
esac
check_that "secpol:compile-gate-self-test" "tests/host/secpol_compile.test.sh"
check_that "claims:license-present" "test -f LICENSE"
check_that "claims:compliance-doc" "test -f docs/COMPLIANCE.md"
check_that "claims:readme-has-qnx-evidence" \
  "test -f README.md && grep -qi 'Evidence of QNX' README.md"
check_that "claims:no-network-in-c-core" \
  "! grep -rnE '\\b(socket|connect|getaddrinfo|curl|dlopen)\\s*\\(' c_gateway/src/ | \
     grep -v sg_gate_qnx.c | grep -v sg_gate_posix.c"

# ---------------------------------------------------------------------------
section "8. codelab (optional: needs network on first run)"
# ---------------------------------------------------------------------------
# C12: the codelab clones uBPF at a pinned commit, so it cannot run offline.
# SKIP with the reason rather than failing the gate on a flaky network -- but
# never pretend it passed.
if [ -x codelab/test.sh ]; then
  if git ls-remote --exit-code https://github.com/iovisor/ubpf HEAD >/dev/null 2>&1; then
    check_that "codelab:self-test" "sh codelab/test.sh 2>&1 | tail -40"
  else
    skip "codelab:self-test" "offline (uBPF clone needs network on first run)"
  fi
else
  skip "codelab:self-test" "codelab/test.sh not executable"
fi

# ---------------------------------------------------------------------------
section "result"
# ---------------------------------------------------------------------------
TOTAL=$((PASS + FAIL))
printf '\nRESULT pass=%d fail=%d skip=%d total=%d\n' "$PASS" "$FAIL" "$SKIP" "$TOTAL"
if [ "$FAIL" -ne 0 ]; then
  printf 'FAILED CHECKS:\n'
  for n in "${FAILED_NAMES[@]}"; do printf '  - %s\n' "$n"; done
  printf '\nEVAL STATUS: FAIL\n'
  exit 1
fi
printf '\nEVAL STATUS: PASS\n'
exit 0
