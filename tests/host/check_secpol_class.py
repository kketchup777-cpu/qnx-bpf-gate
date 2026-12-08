#!/usr/bin/env python3
"""Compare the secpol capability set the driver enforces against gate.pol.

SPDX-License-Identifier: Apache-2.0

This is a real comparison, not a SKIP. A secpol policy and the code that checks
it can disagree in two ways, and both are silent failures on a target:

  * gate.pol grants a permission that no code checks. The policy looks stricter
    or looser than it is, and a reviewer auditing the .pol file is auditing a
    fiction.
  * the code demands a permission that gate.pol never grants. Every client is
    refused, so the gate is dead, and the only symptom is EPERM at run time.

The set is read from two places:

  sg_gate_qnx.c   the SG_PERM_* string literals passed to secpol_get_permission()
  gate.pol        the members of `class can_gate { ... }`

Exit status: 0 when the two sets are equal and non-empty, 1 otherwise.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DRIVER = REPO / "c_gateway" / "src" / "sg_gate_qnx.c"
POLICY = REPO / "secpol" / "gate.pol"

PERM_RE = re.compile(r'#define\s+SG_PERM_[A-Z_]+\s+"([a-z_]+)"')


def driver_permissions() -> set[str]:
    text = DRIVER.read_text(encoding="utf-8")
    return set(PERM_RE.findall(text))


def policy_permissions() -> set[str]:
    text = POLICY.read_text(encoding="utf-8")
    # Strip block comments first: the file documents the grammar in prose and
    # those words must not be mistaken for grants.
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    # secpol also uses `#` for line comments (the documented examples do), and a
    # `# ... { ... }` line would otherwise be read as the class body.
    text = re.sub(r"(?m)^\s*#[^\n]*$", "", text)

    m = re.search(r"class\s+can_gate\s*\{([^}]*)\}\s*;", text, flags=re.S)
    if m is None:
        return set()
    body = m.group(1)
    out: set[str] = set()
    # The documented secpol form is a bare list:
    #   class can_gate { send observe load latch clear };
    # A one-member-per-line form is also readable by the same parser because the
    # separator may be whitespace or a newline; `allow X;`/`deny X;` lines appear
    # in an earlier draft and are accepted too so this lint never silently reads
    # zero permissions out of a file that does grant them.
    for token in re.split(r"[\s;]+", body):
        token = token.strip()
        if not token or token in ("allow", "deny"):
            continue
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", token):
            # Anything that is not a plain identifier came from prose or a
            # malformed line; report it rather than counting it as a grant.
            out.add(token)
            continue
        out.add(token)
    return out


def main() -> int:
    drv = driver_permissions()
    pol = policy_permissions()

    problems: list[str] = []
    if not drv:
        problems.append(f"no SG_PERM_* literals found in {DRIVER.name}")
    if not pol:
        problems.append(f"no `class can_gate {{ ... }}` found in {POLICY.name}")

    only_driver = sorted(drv - pol)
    only_policy = sorted(pol - drv)
    for name in only_driver:
        problems.append(
            f"{name!r}: the driver checks it but gate.pol never grants it, so "
            f"every client is refused"
        )
    for name in only_policy:
        problems.append(
            f"{name!r}: gate.pol grants it but no code checks it, so the policy "
            f"overstates the gate"
        )

    if problems:
        print("secpol class mismatch:")
        for p in problems:
            print(f"  - {p}")
        return 1

    print(f"secpol class can_gate: {len(drv)} permissions, driver == gate.pol")
    for name in sorted(drv):
        print(f"  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
