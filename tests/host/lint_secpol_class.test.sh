#!/bin/sh
# lint_secpol_class.test.sh - the lint must catch drift in both directions and must
# not invent a verdict when one side is still being written.
#
# A checker nobody has seen fail proves nothing (same reasoning as
# audit_4_6_i.test.sh). Each case below builds a throwaway repo root with a
# secpol/gate.pol and a c_gateway/src/sg_gate_qnx.c and asserts the exit status the
# lint returns for it.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
LINT="$HERE/lint_secpol_class.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fails=0
n=0

# make_case NAME POLICY_CLASS_LIST C_BODY
make_case() {
  root="$TMP/$1"
  mkdir -p "$root/secpol" "$root/c_gateway/src"
  printf 'type sg_gate_t;\nclass can_gate { %s };\n' "$2" > "$root/secpol/gate.pol"
  printf '%s\n' "$3" > "$root/c_gateway/src/sg_gate_qnx.c"
  printf '%s' "$root"
}

expect() {
  want=$1
  name=$2
  root=$3
  n=$((n + 1))
  set +e
  out=$("$LINT" -q "$root" 2>&1)
  got=$?
  set -e
  if [ "$got" -eq "$want" ]; then
    echo "  [ok] $name (exit $got)"
  else
    echo "  [FAIL] $name: expected exit $want, got $got"
    echo "$out" | sed 's/^/         /'
    fails=$((fails + 1))
  fi
}

# --- cases -----------------------------------------------------------------
DIRECT='int main(void){
  p_send   = secpol_get_permission(NULL, "can_gate", "send", 0);
  p_observe = secpol_get_permission(NULL, "can_gate", "observe", 0);
  p_load   = secpol_get_permission(NULL, "can_gate", "load", 0);
  p_latch  = secpol_get_permission(NULL, "can_gate", "latch", 0);
  p_clear  = secpol_get_permission(NULL, "can_gate", "clear", 0);
}'

expect 0 "matching lists, direct calls" \
  "$(make_case ok_direct 'send observe load latch clear' "$DIRECT")"

# A table instead of five call sites is the other legitimate spelling.
expect 0 "matching lists, name table" \
  "$(make_case ok_table 'send observe load latch clear' \
    'static const char *const sg_perm_names[] = {"send","observe","load","latch","clear"};')"

# The policy declares a permission nothing checks: a grant that only looks enforced.
expect 1 "policy declares more than C checks" \
  "$(make_case pol_extra 'send observe load latch clear commit' "$DIRECT")"

# The C side checks a permission the policy never declares: derived from a doc drift,
# this is the one that silently locks the service out on the target.
expect 1 "C checks more than policy declares" \
  "$(make_case c_extra 'send observe load latch' "$DIRECT")"

# Pre-C7 naming (stage/commit, as the codelab uses) must not silently pass.
expect 1 "codelab spelling is not our class" \
  "$(make_case codelab 'send observe stage commit' "$DIRECT")"

# Comments in the policy must not pollute the set. (A `#` comment runs to end of line,
# so it may sit on a line of its own inside the braces; a trailing `#` after the last
# name would swallow the closing `};` and is a syntax error, not a comment.)
root="$TMP/commented"; mkdir -p "$root/secpol" "$root/c_gateway/src"
printf 'class can_gate {\n  send observe load latch clear\n  # commit is deliberately not a permission yet\n};\n' \
  > "$root/secpol/gate.pol"
printf '%s\n' "$DIRECT" > "$root/c_gateway/src/sg_gate_qnx.c"
expect 0 "commented-out name is ignored" "$root"

# A whole commented-out class line must not shadow the real one.
root="$TMP/comment_line"; mkdir -p "$root/secpol" "$root/c_gateway/src"
printf '# class can_gate { send observe stage commit };\nclass can_gate { send observe load latch clear };\n' \
  > "$root/secpol/gate.pol"
printf '%s\n' "$DIRECT" > "$root/c_gateway/src/sg_gate_qnx.c"
expect 0 "commented class line ignored" "$root"

# A wrapped declaration (the form a formatter produces) must still parse.
expect 0 "wrapped class declaration" \
  "$(make_case wrapped '
    send
    observe
    load
    latch
    clear
  ' "$DIRECT")"

# Unrelated string literals in the C file must not be mistaken for permission names.
NOISY="$DIRECT
static const char *path = \"/dev/can-gate/ctl\";
static const char *cls  = \"can_gate\";
static const char *other = \"observe_path_that_is_not_a_permission\";
void g2(void){ q = secpol_get_permission(NULL, \"some_other_class\", \"unrelated\", 0); }"
expect 0 "unrelated literals ignored" \
  "$(make_case noise 'send observe load latch clear' "$NOISY")"

# The C binding now EXISTS, so a source with no extractable names is an extractor
# failure, not pending work. This case used to expect exit 0 ("pending is a
# skip"), which is exactly how the lint passed over a complete binding that
# spelled its names with #define SG_PERM_X. A lint that cannot see its subject
# must fail.
expect 1 "unreadable C binding fails" \
  "$(make_case pending 'send observe load latch clear' 'int main(void){ return 0; }')"

# And the #define spelling must be understood, since that is what the driver uses.
DEFINES='#define SG_PERM_SEND "send"
#define SG_PERM_OBSERVE "observe"
#define SG_PERM_LOAD "load"
#define SG_PERM_LATCH "latch"
#define SG_PERM_CLEAR "clear"'
expect 0 "define spelling is understood" \
  "$(make_case defines 'send observe load latch clear' "$DEFINES")"
expect 1 "define spelling still catches drift" \
  "$(make_case defines_drift 'send observe load latch' "$DEFINES")"

# No class at all is a broken policy file, not a silent pass.
root="$TMP/no_class"; mkdir -p "$root/secpol" "$root/c_gateway/src"
printf 'type sg_gate_t;\n' > "$root/secpol/gate.pol"
printf '%s\n' "$DIRECT" > "$root/c_gateway/src/sg_gate_qnx.c"
expect 1 "policy without the class fails" "$root"

# And the real repository must be consistent.
n=$((n + 1))
root=$(git -C "$HERE" rev-parse --show-toplevel 2>/dev/null || echo "")
if [ -n "$root" ]; then
  set +e
  "$LINT" -q "$root" >/dev/null 2>&1
  got=$?
  set -e
  if [ "$got" -eq 0 ]; then
    echo "  [ok] the real work tree is consistent"
  else
    echo "  [FAIL] the real work tree is inconsistent (exit $got)"
    "$LINT" "$root" 2>&1 | sed 's/^/         /'
    fails=$((fails + 1))
  fi
fi

echo "lint_secpol_class self-test: $n case(s), $fails failure(s)"
[ "$fails" -eq 0 ]
