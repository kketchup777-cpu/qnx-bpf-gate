#!/bin/sh
# Check the application fragment (not an arbitrary merged QNX system policy).
# Usage: lint_secpol_class.sh [-q] [REPO_ROOT]
set -eu
quiet=0
if [ "${1:-}" = -q ]; then quiet=1; shift; fi
[ "$#" -le 1 ] || exit 2
root=${1:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel)}
exec python3 - "$root" "$quiet" <<'PY'
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
policy = re.sub(r'#[^\n]*', '', (root / 'secpol/gate.pol').read_text())
c = re.sub(r'/\*.*?\*/|//[^\n]*', '', (root / 'c_gateway/src/sg_gate_qnx.c').read_text(), flags=re.S)
roles = {'sg_chassis_t': {'send_chassis'}, 'sg_infotain_t': {'send_infotainment'},
         'sg_admin_t': {'observe', 'load', 'latch', 'clear'}}
expected = {(role, p) for role, perms in roles.items() for p in perms}
names = {p for _, p in expected}

def require(test, message):
    if not test:
        sys.exit('lint_secpol_class: ' + message)

classes = re.findall(r'\bclass\s+can_gate\s*\{([^}]+)\}\s*;', policy)
require(len(classes) == 1 and set(classes[0].split()) == names, 'wrong can_gate vocabulary')
# Extract actual strict lookups, not unused macro definitions or examples in comments.
require(re.search(r'secpol_get_permission\(\s*sg_secpol\s*,\s*"can_gate"\s*,\s*name\s*,\s*SECPOL_PERM_STRICT\s*\)', c),
        'missing strict permission lookup')
defs = dict(re.findall(r'^#define\s+(SG_PERM_\w+)\s+"(\w+)"', c, re.M))
lookups = re.findall(r'\bsg_perm_(\w+)\s*=\s*sg_qnx_perm\(\s*(SG_PERM_\w+)\s*\)', c)
require({(slot, defs.get(symbol)) for slot, symbol in lookups} == {(n, n) for n in names},
        'binding lookup names or destinations differ from the class')

# The standalone fragment deliberately uses explicit rules. Fail on unfamiliar
# syntax rather than silently ignoring grouped, wildcard or indirect grants.
system_rules = {
    'allow { sg_chassis_t sg_infotain_t sg_admin_t } sg_gate_t:channel connect',
    'allow sg_gate_t self:ability { public_channel pathspace }',
    *(f'allow_attach sg_gate_t /dev/can-gate/{path}' for path in ('ctl', 'in/chassis', 'in/infotainment')),
}
grants, seen = set(), set()
for statement in policy.split(';'):
    s = ' '.join(statement.split())
    if not s or s.startswith(('type ', 'class ')):
        continue
    if s in system_rules:
        seen.add(s)
        continue
    m = re.fullmatch(r'allow (\w+) sg_gate_t\s*:\s*can_gate (\w+)', s)
    require(m, f'unexpected or indirect grant: {s}')
    grants.add(m.groups())
require(seen == system_rules, f'missing attach, channel or ability rule: {sorted(system_rules-seen)}')
require(grants == expected, f'wrong can_gate grants: missing={sorted(expected-grants)}, extra={sorted(grants-expected)}')
if sys.argv[2] != '1':
    print('ok lint_secpol_class: six strict lookups and six role-specific grants')
PY
