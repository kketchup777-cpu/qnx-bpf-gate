#!/usr/bin/env python3
"""render.py - build docs/CODELAB.md from CODELAB.tmpl.md, pasting each {{file:PATH}} from this folder.

    python3 codelab/render.py           write ../docs/CODELAB.md
    python3 codelab/render.py --check   exit 1 if docs/CODELAB.md is not what the sources render to

The codelab's code blocks are therefore always the files that test.sh compiles and runs.
"""
import pathlib, re, sys

here = pathlib.Path(__file__).resolve().parent
out_path = here.parent / "docs" / "CODELAB.md"
tmpl = (here / "CODELAB.tmpl.md").read_text()
rendered = re.sub(r"\{\{file:([^}]+)\}\}", lambda m: (here / m.group(1)).read_text().rstrip("\n"), tmpl)
if "{{" in rendered:
    sys.exit("render.py: unresolved placeholder")
if "--check" in sys.argv:
    if out_path.read_text() != rendered:
        sys.exit("render.py: docs/CODELAB.md is out of date; run python3 codelab/render.py")
    print("render.py: docs/CODELAB.md matches the sources")
else:
    out_path.write_text(rendered)
    print(f"render.py: wrote {out_path} ({len(rendered.splitlines())} lines)")
