"""Reconstruct only the reviewed T4 merge. Never consume an arbitrary SDK delta."""
import argparse
import hashlib
import re
from pathlib import Path

SEED = "a23fd110b389cfe4c3b20cafb9cec9c471723de73ab8cd2f49859525cfb44e86"
DELTA = "6dcc844ad35792266249b91f67c0ddf896a158698301c601c060eeae6b905333"
MERGED = "331daae2e3b80e1e24b13d0be77a8158e796259709ce971b8316b14701cb009d"


def checked_bytes(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"unreviewed input: {path}; review the full policy before continuing")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("seed", "learned", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    seed = checked_bytes(args.seed, SEED)
    delta = checked_bytes(args.learned, DELTA)
    # Match the original text-mode merge, including its newline normalization.
    delta = delta.decode().replace("\r\n", "\n").replace("\r", "\n")
    delta, count = re.subn(r"allow_link default\s*\{\s*/proc/boot/libsecpol\.so\.1\s*\};", "", delta)
    merged = seed + b"\n" + delta.encode()
    if count != 1 or hashlib.sha256(merged).hexdigest() != MERGED:
        raise SystemExit("refusing output: not the reviewed secure merge")
    with args.output.open("xb") as output:
        output.write(merged)
    print(f"{MERGED}  {args.output}")


if __name__ == "__main__":
    main()
