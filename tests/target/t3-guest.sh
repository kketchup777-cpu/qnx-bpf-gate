#!/bin/sh
# One death/restart. No cleanup signals: HAM is armed until snapshot disposal.
set -eu
[ "$#" -eq 3 ] && [ "$1" = --disposable ] || { echo 'usage: sh t3-guest.sh --disposable /staged-input-dir /new-run-dir' >&2; exit 2; }
. "$(dirname "$0")/target-common.sh"
stage=$2; run=$3
# HAM accepts a single command string. Refuse paths requiring shell quoting.
for path in "$stage" "$run"; do
    case $path in *[!A-Za-z0-9_./-]*|'') die 'unsafe HAM pathname';; /*) :;; *) die 'absolute paths required';; esac
done
check_guest
processes=$(pidin -F '%a %N') || die 'cannot enumerate guest services'
if printf '%s\n' "$processes" | awk '$2 ~ /(^|\/)ham$/ {seen=1} END {exit !seen}'; then
    die 'refusing a guest with an existing HAM service'
fi
for f in ham can-gate sg-ham-arm sgctl sgsend secpol secpolpush; do [ -x "$stage/$f" ] || die "missing $f"; done
for f in t3.bin libham.so.2 steer_guard.sealed dev.pub; do [ -s "$stage/$f" ] || die "missing $f"; done
for path in /etc/sealed-sdv/active.sealed /proc/boot/secpol.bin; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || die "refusing existing $path"
done
umask 077
mkdir "$run" || die 'run directory must be new'
export PATH="$stage:/proc/boot:/system/bin"
export LD_LIBRARY_PATH="$stage:/proc/boot:/system/lib:/system/lib/dll"
gate=$stage/can-gate
on=/proc/boot/on
telemetry=$run/frames.log
printf '%s\n' '{"cid":288,"dlc":8,"flags":0,"seq":1,"data":"1000060000000000"}' > "$run/frame.jsonl"
: > "$telemetry"
ln -sP "$stage/t3.bin" /proc/boot/secpol.bin
"$stage/ham" -t none </dev/null >/dev/null 2>&1 &
sleep 1
"$stage/secpolpush" "$stage/t3.bin"
"$stage/secpol" -Q
ctl() { "$on" -T sg_admin_t "$stage/sgctl" "$@"; }
restart="$on -T sg_gate_t $gate -k $stage/dev.pub -l $telemetry"
"$on" -T sg_gate_t "$gate" -k "$stage/dev.pub" -l "$telemetry" </dev/null >"$run/gate.log" 2>&1 &
wait_ctl
p1=$(gate_pid "$gate") || die 'no unique typed original gate'
ctl load "$stage/steer_guard.sealed"; ctl clear
before=$(ctl info); expect "$before" "$info_prefix latched=0 panic_reason=0"
"$stage/sg-ham-arm" "$p1" "$restart"
[ "$(gate_pid "$gate")" = "$p1" ] || die 'armed PID no longer owns typed gate'
printf 'SIGKILL registered sg_gate_t PID=%s\n' "$p1"
kill -9 "$p1"
n=0
until p2=$(gate_pid "$gate") && [ "$p2" != "$p1" ]; do
    n=$((n + 1)); [ "$n" -lt 10 ] || die 'no distinct typed replacement'; sleep 1
done
wait_ctl
printf 'HAM replacement sg_gate_t PID=%s\n' "$p2"
after=$(ctl info); expect "$after" "$info_prefix latched=1 panic_reason=7"
ctl clear
baseline=$(ctl stats); expect "$baseline" "$(stats 0 0 1)"
"$on" -T sg_chassis_t "$stage/sgsend" chassis "$run/frame.jsonl"
"$on" -T sg_infotain_t "$stage/sgsend" infotainment "$run/frame.jsonl"
final=$(ctl stats); expect "$final" "$(stats 1 1 1)"
check_decisions "$telemetry"
[ "$(gate_pid "$gate")" = "$p2" ] || die 'replacement changed during verification'
echo 'PASS T3: one HAM restart, latched LKG, two post-clear decisions'
