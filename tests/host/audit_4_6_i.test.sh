#!/bin/sh
# audit_4_6_i.test.sh - the audit must catch every planted claim and pass every clean line.
# A checker that cannot fail proves nothing; this is the test that shows it can.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
A="$HERE/audit_4_6_i.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

# one planted claim per file, so each must be caught on its own
i=0
while IFS= read -r line; do
  i=$((i + 1))
  printf '%s\n' "$line" > "$tmp/planted$i.md"
  if "$A" "$tmp/planted$i.md" >/dev/null 2>&1; then
    echo "  [FAIL] not caught: $line"; fails=$((fails + 1))
  else
    echo "  [ok] caught: $line"
  fi
done <<'PLANTED'
The gate adds 12 µs per frame.
Median latency was low.
QNX vs Linux: same test.
ham restarts the gate within 40 ms.
The filter ran 3x faster after the change.
CPU % of procnto stayed flat.
PLANTED

i=0
while IFS= read -r line; do
  i=$((i + 1))
  printf '%s\n' "$line" > "$tmp/clean$i.md"
  if "$A" "$tmp/clean$i.md" >/dev/null 2>&1; then
    echo "  [ok] passes: $line"
  else
    echo "  [FAIL] false positive: $line"; fails=$((fails + 1))
  fi
done <<'CLEAN'
37 of 37 planted faults produced the expected layer.
printf("%.24s %5s", x);
cg-actuator runs a 10 ms loop [C]
Quoted ruling about 40 ms (quoted)
CLEAN

# main's exemption marker, assembled at run time so this file does not contain it literally
mark="claims"":exempt"
printf 'budget 2048 instructions <!-- %s: instruction count, not time -->\n' "$mark" > "$tmp/marker.md"
if "$A" "$tmp/marker.md" >/dev/null 2>&1; then
  echo "  [ok] passes: line with main's exemption marker"
else
  echo "  [FAIL] main's exemption marker not honoured"; fails=$((fails + 1))
fi

echo "audit_4_6_i self-test: $fails failure(s)"
[ "$fails" -eq 0 ]
