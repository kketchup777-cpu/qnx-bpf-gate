# Sourced by the two guest scripts, not a target test by itself.
die() { printf '%s\n' "$*" >&2; exit 1; }

# pidin on SDP 8 may omit the initial slash from an executable path.
# Never select a PID by substring or accept several matching processes.
gate_pid() {
    rows=$(pidin -f an_) || return 1
    printf '%s\n' "$rows" | awk -v path="$1" '
        ($2 == path || "/" $2 == path) && $3 == "sg_gate_t" {
            count++; pid=$1
        }
        END { if (count != 1 || pid !~ /^[1-9][0-9]*$/ || pid == 1) exit 1; print pid }'
}

expect() {
    [ "$1" = "$2" ] || die "expected: $2; observed: $1"
    printf '%s\n' "$1"
}

stats() { printf 'accepted=%s blocked=%s dropped=0 faults=0 tamper=0 runs=1 panics=%s nonce=0' "$1" "$2" "$3"; }
info_prefix='abi=1 generation=1 insn=28 budget=2048 rules=5 policy=0x9feab53c'

# Check the two gateway decisions, not the clients' successful write counts.
check_decisions() {
    awk '
        function field(k,v) { return $0 ~ ("[,{]\"" k "\":" v "[,}]") }
        { print }
        !field("cid",288) || !field("policy",2682959164) || !field("gen",1) || !field("latched",0) { bad=1 }
        NR == 1 && !(field("port",1) && field("verdict",0) && field("rule",0)) { bad=1 }
        NR == 2 && !(field("port",2) && field("verdict",1) && field("rule",2)) { bad=1 }
        END { exit (bad || NR != 2) }' "$1" || die 'expected two ordered steering decisions: chassis accept, infotainment block (rule 2)'
}

check_guest() {
    [ "$(uname -s)" = QNX ] || die 'requires a disposable QNX guest'
    [ "$(id -u)" = 0 ] || die 'requires trusted root launcher'
    # Looking up a typed node can fail even when a service is present.
    processes=$(pidin -F '%a %N') || die 'cannot enumerate guest services'
    if printf '%s\n' "$processes" | awk '$2 ~ /(^|\/)can-gate$/ {seen=1} END {exit !seen}'; then
        die 'refusing an existing can-gate service'
    fi
    for path in /dev/can-gate /dev/shmem/sealed-sdv.lkg /dev/shmem/sealed-sdv.lkg.epoch; do
        [ ! -e "$path" ] || die "not a fresh guest: $path"
    done
}

# Use the actual typed admin open; stat/waitfor of an ingress node is not
# a readiness check. The bound is for giving up, not a measured QNX result.
wait_ctl() {
    tries=0
    until ctl info >/dev/null 2>&1; do
        tries=$((tries + 1)); [ "$tries" -lt 10 ] || die 'typed admin info unavailable'
        sleep 1
    done
}
