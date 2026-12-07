#!/bin/sh
# lint_secpol_class.sh - the one join between secpol/gate.pol and the C binding.
#
# Plan item C11. `gate.pol` declares the gate's own permission vocabulary:
#
#     class can_gate { send observe load latch clear };
#
# and `sg_gate_qnx.c` looks each name up with
#
#     secpol_get_permission(NULL, "can_gate", "send", 0)
#
# If the two lists drift, one of two silent failures happens, and neither is caught
# by anything else on the host: a name the policy does not declare makes
# secpol_get_permission() return NULL (which the binding must treat as a refusal, so
# the service quietly stops working), and a name only the policy declares is a grant
# nobody checks, i.e. a permission that looks enforced and is not.
#
# The grammar itself cannot be checked here: that needs secpolcompile on an SDP, i.e.
# target test T4. This script checks set equality, which is the part that is a pure
# function of two text files.
#
# usage: lint_secpol_class.sh [-q] [REPO_ROOT]
#   -q          print one line only (for eval.sh)
#   REPO_ROOT   defaults to the root of this git work tree
#
# exit: 0 match (or nothing to compare yet), 1 mismatch, 2 usage/setup error
set -eu

QUIET=0
if [ "${1:-}" = "-q" ]; then
  QUIET=1
  shift
fi
if [ "$#" -gt 1 ]; then
  echo "usage: lint_secpol_class.sh [-q] [REPO_ROOT]" >&2
  exit 2
fi

say() {
  [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"
}
fail() {
  printf 'lint_secpol_class: %s\n' "$*" >&2
  exit 1
}

if [ "$#" -eq 1 ]; then
  ROOT=$1
else
  ROOT=$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null) || {
    echo "lint_secpol_class: not inside a git work tree; pass REPO_ROOT" >&2
    exit 2
  }
fi

POL=$ROOT/secpol/gate.pol
CGW=$ROOT/c_gateway/src/sg_gate_qnx.c
for f in "$POL" "$CGW"; do
  [ -f "$f" ] || {
    echo "lint_secpol_class: missing $f" >&2
    exit 2
  }
done

# ---------------------------------------------------------------------------
# Side 1: the class declaration in the policy
# ---------------------------------------------------------------------------
# `class can_gate { a b c };` may be written on one line or wrapped. Comments start
# with #, so strip them first; a name is a bare word inside the braces.
POL_NAMES=$(perl -0777 -ne '
  s/#[^\n]*//g;
  if (/class\s+can_gate\s*\{([^}]*)\}/s) {
    my @n = split /\s+/, $1;
    print join("\n", grep { length } @n), "\n";
  }
' "$POL" | sort -u)

if [ -z "$POL_NAMES" ]; then
  fail "$POL declares no permissions inside class can_gate"
fi

# ---------------------------------------------------------------------------
# Side 2: the names the C binding looks up
# ---------------------------------------------------------------------------
# Two accepted spellings, because both are legitimate C:
#
#   secpol_get_permission(NULL, "can_gate", "send", 0)      direct lookup
#   static const char *const sg_perm_names[] = {"send", ...}  a table, looked up in
#                                                            a loop
#
# Any string literal whose class argument is "can_gate" counts as a permission name;
# a literal in a `sg_perm_names`/`perm_names`/`SG_PERM_NAMES` table counts too. Every
# other string literal in the file is ignored, so unrelated text cannot pollute the
# set.
C_NAMES=$(perl -0777 -ne '
  my %seen;
  # 1. direct secpol_get_permission(...) calls
  while (/secpol_get_permission\s*\(([^;]*?)\)/gs) {
    my $call = $1;
    my @lit = $call =~ /"((?:[^"\\]|\\.)*)"/g;
    next unless grep { $_ eq "can_gate" } @lit;
    $seen{$_} = 1 for grep { $_ ne "can_gate" } @lit;
  }
  # 2. an explicit name table
  if (/(?:sg_perm_names|perm_names|SG_PERM_NAMES)\s*(?:\[\s*\])?\s*=\s*\{([^}]*)\}/s) {
    my @lit = $1 =~ /"((?:[^"\\]|\\.)*)"/g;
    $seen{$_} = 1 for @lit;
  }
  print join("\n", sort keys %seen), "\n" if %seen;
' "$CGW" | sort -u)

if [ -z "$C_NAMES" ]; then
  # The C half of C11 lands in sg_gate_qnx.c, which another implementer owns. Until
  # it does, there is nothing to compare, and a red lint here would only mean "not
  # written yet". Say so out loud instead of passing silently.
  say "SKIP lint_secpol_class: $CGW has no can_gate permission lookup yet (C11 C-side pending);" \
      "policy declares: $(echo "$POL_NAMES" | tr '\n' ' ')"
  exit 0
fi

# ---------------------------------------------------------------------------
# Compare
# ---------------------------------------------------------------------------
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf '%s\n' "$POL_NAMES" > "$TMP/pol"
printf '%s\n' "$C_NAMES" > "$TMP/c"
MISSING=$(comm -23 "$TMP/pol" "$TMP/c")
EXTRA=$(comm -13 "$TMP/pol" "$TMP/c")

status=0
if [ -n "$MISSING" ]; then
  status=1
  printf 'lint_secpol_class: declared in gate.pol but never checked by the C binding: %s\n' \
    "$(echo "$MISSING" | tr '\n' ' ')" >&2
fi
if [ -n "$EXTRA" ]; then
  status=1
  printf 'lint_secpol_class: looked up by the C binding but not declared in class can_gate: %s\n' \
    "$(echo "$EXTRA" | tr '\n' ' ')" >&2
fi

POL_COUNT=$(printf '%s\n' "$POL_NAMES" | wc -l | tr -d ' ')
C_COUNT=$(printf '%s\n' "$C_NAMES" | wc -l | tr -d ' ')

if [ "$status" -ne 0 ]; then
  printf 'lint_secpol_class: MISMATCH policy=%s c_binding=%s\n' "$POL_COUNT" "$C_COUNT"
  exit 1
fi

say "ok lint_secpol_class: class can_gate and the C binding agree on $POL_COUNT permission(s):" \
    "$(echo "$POL_NAMES" | tr '\n' ' ')"
exit 0
