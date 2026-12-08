#!/bin/sh
# secpol_compile.test.sh - the compile gate must be able to say no.
#
# Compile real and malformed inputs, verify that the negative control ran, and
# distinguish compiler unavailability from a failed policy compile.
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

# secpolcompile rejects an empty policy.
make_root empty ''
expect 1 "an empty policy is rejected" "$GATE" "$TMP/empty"

# The gate's successful output must include a nonzero negative-control status.
if [ -n "$ROOT" ]; then
  n=$((n + 1))
  rc=0; out=$("$GATE" "$ROOT" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -Eq '^ +negative_exit=[1-9][0-9]*$'; then
    printf '  [ok] the negative control actually ran\n'
  elif [ "$rc" -eq 3 ]; then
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
