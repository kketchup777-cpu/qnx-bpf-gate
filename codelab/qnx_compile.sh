#!/bin/sh
# codelab/qnx_compile.sh - compile the codelab's QNX programs with the real QNX SDP 8.0 qcc.
#
# It follows the tutorial literally: it lays out the lab folder the "Set up the lab" step
# creates, applies the uBPF patch, extracts the Makefile printed in CODELAB.tmpl.md, and runs
#     make ARCH=aarch64le && make ARCH=aarch64le ham
# inside the local qnx-sdp:8.0 image. It passes when can-gate, cg-ctl, cg-send and cg-ham-arm
# are aarch64 ELF files and the build printed no warnings.
#
# Everything is built in a temporary folder outside the repository and deleted on exit: the
# outputs are licensed QNX binaries and must never be committed. The image is local only; this
# script never pulls, pushes or logs in, and the container runs with --network none.
#
# usage: codelab/qnx_compile.sh [-q]
# exit:  0 built   1 build failed   3 skipped (reason on stdout: no docker, no image, no uBPF clone)
set -eu
QUIET=0
[ "${1:-}" = "-q" ] && QUIET=1
HERE=$(cd "$(dirname "$0")" && pwd)
UBPF_COMMIT=59f74ef200ccb346a9d6e0b67bfc361f8afea12e
IMAGE=${CODELAB_SDP_IMAGE:-qnx-sdp:8.0}
ARCH=aarch64le

skip() { printf 'SKIPPED codelab:qnx-compile - %s\n' "$1"; exit 3; }

DOCKER=""
for c in "${CODELAB_DOCKER:-}" "$(command -v docker 2>/dev/null || true)" /usr/local/bin/docker \
         /opt/homebrew/bin/docker /Applications/Docker.app/Contents/Resources/bin/docker; do
  if [ -n "$c" ] && [ -x "$c" ]; then DOCKER=$c; break; fi
done
[ -n "$DOCKER" ] || skip "no docker binary"
"$DOCKER" info >/dev/null 2>&1 || skip "docker daemon not reachable"
"$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 || "$DOCKER" image inspect "docker.io/library/$IMAGE" >/dev/null 2>&1 \
  || skip "local image $IMAGE absent (local only; never pulled)"
[ -d "$HERE/.build/ubpf/.git" ] || skip "uBPF not cloned yet (codelab/test.sh clones it on first run)"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
L=$TMP/lab
mkdir -p "$L/include" "$L/gate" "$L/tools" "$L/compat" "$L/patches" "$L/build"
cp "$HERE/include/cangate.h" "$L/include/"
cp "$HERE"/gate/*.c "$HERE"/gate/*.h "$L/gate/"
cp "$HERE"/tools/*.c "$L/tools/"
cp "$HERE"/compat/*.h "$L/compat/"
cp "$HERE"/patches/*.patch "$L/patches/"
git clone -q "$HERE/.build/ubpf" "$L/ubpf"
git -C "$L/ubpf" checkout -q "$UBPF_COMMIT"
(cd "$L" && git -C ubpf apply ../patches/0001-ubpf-generic-posix-seed.patch)
awk '/^```make$/{f=1;next} f&&/^```$/{exit} f' "$HERE/CODELAB.tmpl.md" >"$L/Makefile"
[ -s "$L/Makefile" ] || { echo "qnx_compile: no make block in CODELAB.tmpl.md" >&2; exit 1; }

set +e
"$DOCKER" run --rm --pull=never --network none --platform linux/amd64 -v "$L:/lab" -w /lab "$IMAGE" \
  sh -c ". /opt/qnx800/qnxsdp-env.sh >/dev/null 2>&1 || exit 9; command -v qcc >/dev/null || exit 9;
         make ARCH=$ARCH && make ARCH=$ARCH ham" >"$TMP/make.log" 2>&1
RC=$?
set -e
[ "$RC" = 9 ] && skip "image $IMAGE has no QNX SDP 8.0 environment"
if [ "$RC" -ne 0 ]; then
  sed 's/^/  /' "$TMP/make.log" >&2
  echo "qnx_compile: FAILED (make exit $RC)" >&2
  exit 1
fi
if grep -qiE 'warning:|error:' "$TMP/make.log"; then
  grep -iE 'warning:|error:' "$TMP/make.log" | sed 's/^/  /' >&2
  echo "qnx_compile: FAILED (compiler diagnostics)" >&2
  exit 1
fi
for b in can-gate cg-ctl cg-send cg-ham-arm; do
  f=$L/build/$ARCH/$b
  if ! file "$f" | grep -q 'ARM aarch64'; then
    echo "qnx_compile: FAILED ($b missing or not an aarch64 ELF)" >&2
    exit 1
  fi
done
[ "$QUIET" = 1 ] || echo "ok codelab:qnx-compile - tutorial Makefile built can-gate cg-ctl cg-send cg-ham-arm for $ARCH with no warnings"
exit 0
