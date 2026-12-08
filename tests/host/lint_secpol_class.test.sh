#!/bin/sh
# Mutate copies of the shipped fragment/binding; exercise actual handlers separately.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/secpol" "$tmp/c_gateway/src"
policy=secpol/gate.pol
binding=c_gateway/src/sg_gate_qnx.c
"$here/lint_secpol_class.sh" "$root"
mutate() {
    label=$1; file=$2; expression=$3
    cp "$root/$policy" "$tmp/$policy"
    cp "$root/$binding" "$tmp/$binding"
    perl -pi -e "$expression" "$tmp/$file"
    if cmp -s "$tmp/$file" "$root/$file"; then echo "unchanged fixture: $label" >&2; exit 1; fi
    rc=0; "$here/lint_secpol_class.sh" -q "$tmp" >/dev/null 2>&1 || rc=$?
    [ "$rc" = 1 ] || { echo "lint failed to diagnose $label (status $rc)" >&2; exit 1; }
    printf '  [ok] rejected %s\n' "$label"
}
mutate 'shared send permission' "$policy" 's/\bsend_(chassis|infotainment)\b/send/g'
mutate 'cross-ingress grant' "$policy" 's/^allow sg_infotain_t sg_gate_t:can_gate send_infotainment;/allow sg_infotain_t sg_gate_t:can_gate send_chassis;/'
mutate 'missing observer grant' "$policy" 's/^allow sg_admin_t sg_gate_t:can_gate observe;//'
mutate 'extra control grant' "$policy" 's/^(allow sg_admin_t sg_gate_t:can_gate clear;)/$1\nallow sg_infotain_t sg_gate_t:can_gate clear;/'
mutate 'grouped broad grant' "$policy" 's/^allow sg_chassis_t sg_gate_t:can_gate/allow { sg_chassis_t sg_infotain_t } sg_gate_t:can_gate/'
mutate 'wrong object type' "$policy" 's/^allow sg_chassis_t sg_gate_t:can_gate/allow sg_chassis_t sg_admin_t:can_gate/'
mutate 'producer allowed to publish chassis node' "$policy" 's/^allow_attach sg_gate_t (.*chassis);/allow_attach sg_infotain_t $1;/'
mutate 'missing dispatch ability' "$policy" 's/public_channel pathspace/pathspace/'
mutate 'policy-only permission' "$policy" 's/^class can_gate \{/class can_gate { stray/'
mutate 'unused permission constant' "$binding" 's/^(\s*)sg_perm_load = sg_qnx_perm\(SG_PERM_LOAD\);/$1\/\*sg_perm_load = sg_qnx_perm(SG_PERM_LOAD);*\//'
mutate 'swapped permission handles' "$binding" 's/sg_qnx_perm\(SG_PERM_SEND_CHASSIS\)/sg_qnx_perm(SG_PERM_SEND_INFOTAINMENT)/g'
mutate 'non-strict fallback' "$binding" 's/SECPOL_PERM_STRICT/0u/g'

# Link the production handlers and core; substitute QNX IPC and policy decisions.
# Discard unused target-only setup code instead of mocking the whole OS.
case $(uname -s) in Darwin) gc=-Wl,-dead_strip ;; *) gc=-Wl,--gc-sections ;; esac
cd "$root"
cc=${CC:-cc}
"$cc" -std=c99 -O2 -ffunction-sections -fdata-sections "$gc" \
    -DSG_QNX_STATIC_CHECK=1 -I c_gateway/qnx_stub -I c_gateway/include \
    "$here/lint_secpol_handlers.c" \
    c_gateway/src/sg_gate.c c_gateway/src/sg_vm.c c_gateway/src/sg_sign.c \
    c_gateway/src/sg_ed25519.c c_gateway/src/sg_sha256.c c_gateway/src/sg_sha512.c \
    c_gateway/src/sg_crc32.c -o "$tmp/check-handlers"
"$tmp/check-handlers"
