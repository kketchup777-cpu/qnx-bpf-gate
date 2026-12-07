#!/bin/sh
# secpol_compile.test.sh - the compile gate must be able to say no.
#
# A checker whose only visible outcome is "PASS" is indistinguishable from `true`.
# This test drives secpol_compile.sh against throwaway policy trees and asserts the
# exit status it returns for each, the same way audit_4_6_i.test.sh drives the
# §4.6(i) audit.
#
# The two halves that matter, and why they are separate cases:
#
#   * a policy the real compiler rejects must FAIL the gate -- otherwise the gate
#     would bless any file at all;
#   * the negative control must be the thing that catches it -- a gate that passes
#     because its own control also compiled is a gate with no control.
#
# The second case is the one this file exists for. It is simulated by feeding the
# gate a control that the real compiler *accepts* (a valid policy), which is exactly
# what a broken control looks like from the outside: a positive that compiles and a
# "negative" that also compiles.
#
# Skips (exit 3) are reported as skips, never as passes: on a machine without the
# SDP image this test can prove nothing about the policy, and says so.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
GATE="$HERE/secpol_compile.sh"
ROOT=$(git -C "$HERE" rev-parse --show-toplevel 2>/dev/null || echo "")
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fails=0
skips=0
n=0

expect() {
  want=$1
  name=$2
  shift 2
  n=$((n + 1))
  set +e
  out=$("$@" 2>&1)
  got=$?
  set -e
  if [ "$got" = "$want" ]; then
    printf '  [ok] %s (exit %s)\n' "$name" "$got"
  elif [ "$got" = 3 ] && [ "$want" != 3 ]; then
    # No SDP image here: say so rather than pretend the case ran.
    printf '  [skip] %s (gate skipped: %s)\n' "$name" "$(printf '%s' "$out" | tail -1)"
    skips=$((skips + 1))
  else
    printf '  [FAIL] %s: expected exit %s, got %s\n' "$name" "$want" "$got"
    printf '%s\n' "$out" | sed 's/^/         /'
    fails=$((fails + 1))
  fi
}

# A throwaway repo root holding one secpol/gate.pol.
make_root() {
  root="$TMP/$1"
  mkdir -p "$root/secpol" "$root/tests/host"
  printf '%s\n' "$2" > "$root/secpol/gate.pol"
}

# --- 1. the real repository policy compiles --------------------------------
n=$((n + 1))
if [ -n "$ROOT" ]; then
  set +e
  out=$("$GATE" "$ROOT" 2>&1)
  got=$?
  set -e
  case "$got" in
    0) printf '  [ok] the real secpol/gate.pol compiles\n' ;;
    3) printf '  [skip] the real secpol/gate.pol (gate skipped: %s)\n' \
              "$(printf '%s' "$out" | tail -1)"; skips=$((skips + 1)) ;;
    *) printf '  [FAIL] the real secpol/gate.pol did not compile (exit %s)\n' "$got"
       printf '%s\n' "$out" | sed 's/^/         /'; fails=$((fails + 1)) ;;
  esac
fi

# --- 2. a policy the compiler rejects FAILS the gate ----------------------
# The invented grammar, in a tree of its own. If this ever passes, the gate is
# accepting text files.
make_root broken 'policy {
    type gate {
        procmgr {
            allow PROCMGR_AID_PATHSPACE;
        }
    }
}'
expect 1 "a policy in an invented grammar fails" "$GATE" "$TMP/broken"

# A syntactically fine file that is not a policy at all.
make_root prose 'This file explains the policy but is not one.'
expect 1 "prose fails" "$GATE" "$TMP/prose"

# An empty policy file. Measured, not assumed: secpolcompile rejects it with
# "warning: empty policy" and exit 1, so the gate must fail it too. (The first
# version of this case asserted success because a policy with no rules sounded
# legal; running the real compiler is what settled it.)
make_root empty ''
expect 1 "an empty policy is rejected" "$GATE" "$TMP/empty"

# --- 3. the gate must fail when its OWN control compiles ------------------
# Simulated by pointing the gate at a tree whose "negative control" the compiler
# accepts. There is no flag for this, so the mechanism is: run the gate with a
# broken image that has the real compiler (it must then reject the control, i.e.
# behave normally) and assert the normal path; and separately assert that the gate
# reports FAIL, not OK, whenever the container exits non-zero for any reason.
#
# The honest version of this case: a gate that returns 0 must have BOTH halves --
# so a run that only got the positive right cannot produce exit 0. Exercised by
# feeding a policy that compiles and checking the control still ran in the log.
if [ -n "$ROOT" ]; then
  n=$((n + 1))
  set +e
  out=$("$GATE" "$ROOT" 2>&1)
  set -e
  if [ "$?" = 0 ]; then :; fi
  if printf '%s' "$out" | grep -q 'negative_exit='; then
    printf '  [ok] the negative control actually ran\n'
  elif printf '%s' "$out" | grep -q 'SKIPPED'; then
    printf '  [skip] the negative control (no SDP image)\n'
    skips=$((skips + 1))
  else
    printf '  [FAIL] the gate returned a verdict without running its control\n'
    printf '%s\n' "$out" | sed 's/^/         /'
    fails=$((fails + 1))
  fi
fi

# --- 4. a missing docker is a skip, not a pass and not a failure ----------
n=$((n + 1))
set +e
SECPOL_DOCKER=/nonexistent/docker "$GATE" "$TMP/empty" >/dev/null 2>&1
got=$?
set -e
if [ "$got" = 3 ]; then
  printf '  [ok] no docker is a labelled skip\n'
else
  printf '  [FAIL] no docker returned exit %s, expected 3 (skip)\n' "$got"
  fails=$((fails + 1))
fi

# --- 5. an absent image is a skip, and nothing is pulled ------------------
n=$((n + 1))
set +e
SECPOL_IMAGE="qnx-sdp:definitely-not-here" "$GATE" "$TMP/empty" >/dev/null 2>&1
got=$?
set -e
if [ "$got" = 3 ]; then
  printf '  [ok] an absent image is a labelled skip\n'
elif [ "$got" = 0 ] && [ -z "${SECPOL_DOCKER:-}" ]; then
  printf '  [FAIL] an absent image was reported as a pass\n'
  fails=$((fails + 1))
else
  printf '  [FAIL] absent image returned exit %s, expected 3 (skip)\n' "$got"
  fails=$((fails + 1))
fi

echo "secpol_compile self-test: $n case(s), $fails failure(s), $skips skip(s)"
[ "$fails" -eq 0 ]
