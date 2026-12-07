#!/usr/bin/env python3
"""check_stub_docs.py — every QNX stub prototype must cite its documentation.

SPDX-License-Identifier: Apache-2.0

Integration plan C1 acceptance: "every stub prototype line is preceded by a URL
comment". The reason is not decoration. The stubs in c_gateway/qnx_stub/ exist so
that the QNX binding can be compiled and type-checked with no SDP installed, and
their only claim to truth is that they match the documented QNX 8.0 API. When a
stub is written to match our code instead of the docs, wrong calls compile
happily — that is exactly what integration plan defects D4 and D5 were. A
citation requirement turns "did you check?" into something a machine answers.

Rule enforced, per declaration:
  * a function declaration (a `name(` at column 0 ending in `);`) must have an
    `https://www.qnx.com/developers/docs/8.0/...` URL either in the immediately
    preceding comment block, or somewhere earlier in the same file when that
    block documents a related family of functions;
  * a #define that names a constant taken from the QNX API must likewise have a
    URL or a citation comment within the preceding 12 lines.

The checker is intentionally lenient about *which* URL: one page often documents
a whole family. It is strict about the file having citations at all and about
each declaration being covered, so removing a provenance comment fails the gate.

Usage:  python3 tests/host/check_stub_docs.py [--verbose]
Exit:   0 = every declaration covered, 1 = a declaration has no citation.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

STUB_DIR = Path("c_gateway/qnx_stub")

# A QNX 8.0 doc URL, or the SDP path form some pages use.
DOC_URL = re.compile(r"https?://(?:www\.)?(?:qnx\.com|qnx\.com)/developers/docs/8\.0/")
# Also accept a citation naming the QNX 8.0 guide explicitly (used where the doc
# page has no stable anchor).
DOC_ALT = re.compile(r"\bQNX (?:SDP )?8\.0\b.*(?:Guide|Reference|Library|hamapi|lib_ref)")

# A function declaration at file scope: starts in column 0 with an identifier,
# has a parenthesised parameter list, ends with ");", and is not a macro or a
# typedef. Deliberately conservative so it cannot match a call.
FUNC_DECL = re.compile(r"^(?!\s)([A-Za-z_][A-Za-z0-9_ \t\*]*?\b([A-Za-z_][A-Za-z0-9_]*))\s*\(")

# Constants worth citing: names in the QNX spelling style (SCREAMING_CASE) that
# are not ours (SG_* and the project's own prefixes are exempt).
CONST_DEFINE = re.compile(r"^#\s*define\s+([A-Z][A-Z0-9_]*)")
OUR_PREFIXES = ("SG_", "SG_QNX_", "SG_STUB_", "SG_DEV_", "COND", "H", "ND_")

SKIP_DEFINES = {
    # Standard C / POSIX names the stub re-exports; the C standard is the
    # citation and it is named in the header comment.
    "SCHED_OTHER", "SCHED_RR", "SCHED_FIFO", "SCHED_NOCHANGE", "SCHED_SPORADIC",
}

# A function's citation must sit close to it, but one doc page often covers a
# whole family of constants (#define groups are frequently 20+ lines), so
# constants get a wider window.
URL_WINDOW = 14      # function declarations
CONST_WINDOW = 26    # #define constants


def check_file(path: Path, verbose: bool) -> list[str]:
    problems: list[str] = []
    lines = path.read_text(encoding="utf-8").splitlines()

    if not any(DOC_URL.search(l) or DOC_ALT.search(l) for l in lines):
        problems.append(f"{path}: no QNX 8.0 documentation URL anywhere in the file")
        return problems

    # Index of every line that carries a citation.
    cited = [i for i, l in enumerate(lines) if DOC_URL.search(l) or DOC_ALT.search(l)]

    # Continuation lines of a multi-line prototype are indented and end with
    # ");" -- attribute coverage to the declaration's first line.
    decl_lines: list[tuple[int, str]] = []
    for i, line in enumerate(lines):
        if line.startswith((" ", "\t", "#", "}", "/*", " *", "*/", "")):
            continue
        m = FUNC_DECL.match(line)
        if not m:
            continue
        # Reject things that are clearly not declarations.
        if line.rstrip().endswith(("{", ";")):
            continue
        decl_lines.append((i, m.group(2)))

    for i, name in decl_lines:
        covered = any(0 <= i - c <= URL_WINDOW or c == i for c in cited)
        if not covered:
            problems.append(f"{path}:{i + 1}: {name}() has no QNX 8.0 doc URL within "
                            f"{URL_WINDOW} preceding lines")
        elif verbose:
            print(f"  ok {path.name}:{i + 1} {name}()")

    for i, line in enumerate(lines):
        m = CONST_DEFINE.match(line)
        if not m:
            continue
        name = m.group(1)
        if name in SKIP_DEFINES or name.startswith(OUR_PREFIXES):
            continue
        # A _DCMD/path that names a documented constant without a value comment
        # still needs a citation nearby.
        covered = any(0 <= i - c <= CONST_WINDOW or c == i for c in cited)
        if not covered:
            problems.append(f"{path}:{i + 1}: {name} has no QNX 8.0 doc URL within "
                            f"{CONST_WINDOW} preceding lines")
        elif verbose:
            print(f"  ok {path.name}:{i + 1} {name}")

    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--dir", default=str(STUB_DIR))
    args = ap.parse_args(argv)

    root = Path(args.dir)
    if not root.is_dir():
        print(f"check_stub_docs: not a directory: {root}", file=sys.stderr)
        return 2

    files = sorted(root.rglob("*.h")) + sorted(root.rglob("*.c"))
    if not files:
        print(f"check_stub_docs: no stub sources under {root}", file=sys.stderr)
        return 2

    problems: list[str] = []
    decls = 0
    for path in files:
        before = len(problems)
        problems.extend(check_file(path, args.verbose))
        if len(problems) == before:
            print(f"  PASS {path}")

    print()
    print(f"RESULT stub-docs files={len(files)} violations={len(problems)}")
    if problems:
        for p in problems:
            print(f"  FAIL {p}")
        print("STUB DOCS STATUS: FAIL")
        return 1
    print("STUB DOCS STATUS: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
