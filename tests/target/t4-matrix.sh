#!/bin/sh
# Trusted post-start hook; the three client roles do not launch other roles.
set -eu
[ "$#" -eq 3 ] || { echo 'usage: sh t4-matrix.sh open|secure /ifs-bin-dir /new-output-prefix' >&2; exit 2; }
. "$(dirname "$0")/target-common.sh"
mode=$1; bin=$2; run=$3
case $mode in open|secure) :;; *) die 'mode must be open or secure';; esac
for path in "$bin" "$run"; do case $path in /*) :;; *) die 'absolute paths required';; esac; done
check_guest
[ -s /etc/sealed-sdv/active.sealed ] && [ -s "$bin/t4-pub" ] || die 'missing boot envelope or public key'
for exe in can-gate sgctl t4-probe; do [ -x "$bin/$exe" ] || die "missing $exe"; done
if [ "$mode" = secure ]; then
    [ -s /proc/boot/secpol.bin ] && [ ! -e /dev/secpolgenerate/policy ] || die 'secure prerequisites not met'
    secpol -q -v || die 'policy validation failed'
    query=$(secpol -Q); printf '%s\n' "$query"
    printf '%s\n' "$query" | grep -Eq '^policy id:[[:xdigit:]]+ \(immutable\)$' || die 'policy is not immutable'
else
    [ -e /dev/secpolgenerate/policy ] || die 'expected an open learning image'
fi
# /dev/shmem need only support flat files. Never reuse a prior run's output.
umask 077
( set -C; : > "$run.telemetry" && : > "$run.gate.log" ) || die 'output prefix must be unused'
on=/proc/boot/on
gate=$bin/can-gate
ctl() { "$on" -u 777:0 -T sg_admin_t "$bin/sgctl" "$@"; }
probe() { "$on" -u 777:0 -T "$1" "$bin/t4-probe" "$1" "$2" "$3"; }
"$on" -T sg_gate_t "$gate" -k "$bin/t4-pub" -l "$run.telemetry" </dev/null >"$run.gate.log" 2>&1 &
wait_ctl
pid=$(gate_pid "$gate") || die 'expected one sg_gate_t gate'
printf 'sg_gate_t PID=%s mode=%s\n' "$pid" "$mode"
base=/dev/can-gate
probe sg_admin_t "$base/ctl" allow
info=$(ctl info); expect "$info" "$info_prefix latched=0 panic_reason=0"
before=$(ctl stats); expect "$before" "$(stats 0 0 0)"
probe sg_chassis_t "$base/in/chassis" allow
first=$(ctl stats); expect "$first" "$(stats 1 0 0)"
probe sg_infotain_t "$base/in/infotainment" allow
both=$(ctl stats); expect "$both" "$(stats 1 1 0)"
check_decisions "$run.telemetry"
if [ "$mode" = open ]; then echo 'T4 learning only: positive operations complete'; exit 0; fi
info_before=$(ctl info); expect "$info_before" "$info"
probe sg_infotain_t "$base/in/chassis" deny
probe sg_chassis_t "$base/in/infotainment" deny
probe sg_infotain_t "$base/ctl" deny
probe sg_chassis_t "$base/ctl" deny
probe sg_admin_t "$base/in/chassis" deny
probe sg_admin_t "$base/in/infotainment" deny
after=$(ctl stats); expect "$after" "$both"
info_after=$(ctl info); expect "$info_after" "$info_before"
[ "$(gate_pid "$gate")" = "$pid" ] || die 'gate changed during verification'
echo 'PASS T4: secure matrix; six EPERM opens left stats and info unchanged'
