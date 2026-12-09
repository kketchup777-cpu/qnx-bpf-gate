#!/usr/bin/env python3
"""export_pr.py - export the rendered codelab in the layout the qnx/codelabs repository expects.

    python3 codelab/export_pr.py [OUT_DIR]     default OUT_DIR: ../codelab-pr (next to this repository)

Writes OUT_DIR/markdown/<id>/<id>.md from the template (rendered exactly as render.py does). Every relative
link points into this repository, so it becomes an absolute GitHub URL; the export fails if a relative link
remains or if a link points at a file this repository does not have.
"""
import pathlib, re, sys

REPO_URL = "https://github.com/kketchup777-cpu/qnx-bpf-gate/blob/main/"
here = pathlib.Path(__file__).resolve().parent
repo = here.parent
docs = repo / "docs"                                   # render.py writes docs/CODELAB.md; links are relative to it

tmpl = (here / "CODELAB.tmpl.md").read_text()
text = re.sub(r"\{\{file:([^}]+)\}\}", lambda m: (here / m.group(1)).read_text().rstrip("\n"), tmpl)
if "{{" in text:
    sys.exit("export_pr.py: unresolved placeholder")
meta = dict(l.split(": ", 1) for l in text.split("\n\n", 1)[0].splitlines())
cid = meta["id"]

LINK = re.compile(r"(\]\()([^)\s]+)(\))")             # inline markdown links and images


def absolute(target):
    if re.match(r"^(https?:|mailto:|#)", target):
        return target
    path, _, frag = target.partition("#")
    resolved = (docs / path).resolve()
    rel = resolved.relative_to(repo)                  # raises if the link leaves the repository
    if not resolved.exists():
        sys.exit(f"export_pr.py: link target missing in the repository: {target}")
    return REPO_URL + rel.as_posix() + ("#" + frag if frag else "")


out_lines, fence = [], None
for line in text.split("\n"):
    m = re.match(r"^\s*(?:>\s*)?(```+|~~~+)", line)
    if m:
        fence = None if fence and m.group(1).startswith(fence) else (fence or m.group(1))
    if fence is None and not m:
        line = LINK.sub(lambda k: k.group(1) + absolute(k.group(2)) + k.group(3), line)
    out_lines.append(line)
out = "\n".join(out_lines)

# Link scan: outside code blocks, no link may stay relative.
fence, left = None, []
for line in out.split("\n"):
    m = re.match(r"^\s*(?:>\s*)?(```+|~~~+)", line)
    if m:
        fence = None if fence and m.group(1).startswith(fence) else (fence or m.group(1))
        continue
    if fence is None:
        left += [t for t in LINK.findall(line) if not re.match(r"^(https?:|mailto:|#)", t[1])]
if left:
    sys.exit(f"export_pr.py: relative links remain: {[t[1] for t in left]}")

out_dir = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else repo.parent / "codelab-pr"
dest = out_dir / "markdown" / cid / f"{cid}.md"
dest.parent.mkdir(parents=True, exist_ok=True)
dest.write_text(out)
print(f"export_pr.py: wrote {dest} ({len(out.splitlines())} lines, 0 relative links)")
