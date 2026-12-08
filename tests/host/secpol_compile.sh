#!/bin/sh
# secpol_compile.sh - compile secpol/gate.pol with the real QNX 8.0 secpolcompile.
#
# The policy language
# cannot be validated by reading it: `secpolcompile` is the only authority, and it
# is the compiler that decides whether the file is a policy or a text file that
# looks like one. So this script runs the real compiler, inside the local SDP
# container, on the real file.
#
# It checks two things, and the second is what makes the first mean anything:
#
#   1. secpol/gate.pol compiles: exit 0, and the output is a binary policy
#      container, not an empty file and not echoed text.
#   2. a *negative control* does not compile: a deliberately malformed policy must
#      exit non-zero. Without it, a compiler that failed to start, or an image
#      with a stub in place of the tool, would look exactly like a pass.
#
# The negative control is the previous revision's invented grammar (`policy { }`,
# per-type `procmgr { }`). A successful positive alone is not sufficient.
#
# WHAT THIS DOES NOT PROVE. A successful compile says the file is syntactically a
# QNX 8.0 security policy. It says nothing about whether the policy is *enforced*,
# which needs a booted secure target.
#
# The SDP image is local and must stay local: this script never pulls, never
# pushes and never logs in. If the image is absent it skips.
#
# Environment:
#   SECPOL_IMAGE     image to compile in       (default qnx-sdp:8.0, local only)
#   SECPOL_PLATFORM  --platform value          (default linux/amd64)
#   SECPOL_DOCKER    path to the docker CLI    (default: PATH, then the app bundle)
#
# usage: secpol_compile.sh [-q] [REPO_ROOT]
#   -q          print one line on success (for eval.sh)
#   REPO_ROOT   defaults to the root of this git work tree
#
# exit: 0 compiled and the negative control was rejected
#       1 either half failed
#       3 skipped, with the reason on stdout (no docker, no daemon, no image)
set -eu

QUIET=0
if [ "${1:-}" = "-q" ]; then
  QUIET=1
  shift
fi
if [ "$#" -gt 1 ]; then
  echo "usage: secpol_compile.sh [-q] [REPO_ROOT]" >&2
  exit 2
fi

# Docker Desktop installs its CLI outside /usr/local/bin on macOS. A machine that
# has the app but not the symlink is the common case, so it is looked for here
# rather than reported as "docker missing".
find_docker() {
  # An explicit override, so the skip paths are testable and so a machine with an
  # unusual install can be pointed at its CLI. Empty means "search".
  if [ -n "${SECPOL_DOCKER:-}" ]; then
    [ -x "$SECPOL_DOCKER" ] && { printf '%s\n' "$SECPOL_DOCKER"; return 0; }
    return 1
  fi
  if command -v docker >/dev/null 2>&1; then
    command -v docker
    return 0
  fi
  for candidate in \
    /Applications/Docker.app/Contents/Resources/bin/docker \
    "$HOME/Applications/Docker.app/Contents/Resources/bin/docker" \
    /usr/local/bin/docker \
    /opt/homebrew/bin/docker
  do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

skip() {
  # Exit 3 and a reason on stdout: eval.sh turns that into a labelled SKIP, so a
  # missing image is never mistaken for a verified policy.
  printf 'SKIPPED secpol:compiles - %s\n' "$1"
  exit 3
}

DOCKER=$(find_docker) || skip "no docker binary (looked on PATH and in Docker Desktop's app bundle)"

if [ "$#" -eq 1 ]; then
  ROOT=$1
else
  ROOT=$(git -C "$(dirname "$0")" rev-parse --show-toplevel 2>/dev/null) || {
    echo "secpol_compile: not inside a git work tree; pass REPO_ROOT" >&2
    exit 2
  }
fi

POL=$ROOT/secpol/gate.pol
[ -f "$POL" ] || {
  echo "secpol_compile: missing $POL" >&2
  exit 2
}

IMAGE=${SECPOL_IMAGE:-qnx-sdp:8.0}
# The SDP host tools are built for x86_64; on an arm64 Mac the image runs under
# emulation. Asking for the platform explicitly is what makes the run work on an
# aarch64 engine, and it also documents why it works.
PLATFORM=${SECPOL_PLATFORM:-linux/amd64}

# The daemon may be installed but stopped. `docker info` fails fast in that case;
# `docker image inspect` would do too, but the message from `info` is the one that
# tells the reader to start Docker Desktop.
if ! "$DOCKER" info --format '{{.ServerVersion}}' >/dev/null 2>&1; then
  skip "docker daemon not reachable (start Docker Desktop)"
fi

# Docker 29 resolves short names for `run` but not for `image inspect`, so try the
# fully-qualified form too. Without this the policy silently SKIPs on a machine that
# has the image and can run it, which would let a broken grammar ship unverified.
image_present() {
  "$DOCKER" image inspect "$1" >/dev/null 2>&1 && return 0
  case $1 in
    */*) return 1 ;;
  esac
  "$DOCKER" image inspect "docker.io/library/$1" >/dev/null 2>&1
}

if ! image_present "$IMAGE"; then
  skip "local image $IMAGE absent (it is local only; this script never pulls)"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# ---------------------------------------------------------------------------
# The negative control, written here rather than committed
# ---------------------------------------------------------------------------
# A committed `bogus.pol` would eventually be read as a real policy by someone
# grepping the tree. Generating it also keeps the control honest: this is exactly
# the construct set the old file used, and it must not compile.
# Comments are `#` in this language, so the control is commented the same way as
# the real file: the rejection must come from the *constructs*, not from the
# comment syntax. (The first version of this control used `/* */` and the compiler
# stopped at line 1, which would have let a broken control look like a pass.)
cat > "$TMP/invented-grammar.pol" <<'EOF'
# Invalid constructs:
# a top-level policy block, a per-type procmgr block, and a deny statement.
# None of these are in the QNX 8.0 policy language, so the real compiler must
# reject every one of them. If it ever accepts this, this check means nothing.
policy {
    type gate {
        procmgr {
            allow PROCMGR_AID_PATHSPACE;
        }
    }
    deny infotainment -> "/dev/can-gate" {
        devctl;
    }
}
EOF

# ---------------------------------------------------------------------------
# Run both compiles in one container: one image start, one shared tool
# ---------------------------------------------------------------------------
# The repository is mounted read-only at /p; the compiler writes only inside the
# container. `--network none` because a policy compiler needs no network, and the
# image is already local.
set +e
OUT=$("$DOCKER" run --pull=never --rm --network none --platform "$PLATFORM" \
        -v "$ROOT:/p:ro" -v "$TMP:/work" "$IMAGE" sh -lc '
  # The SDP image normally has the host tools on PATH already; source the preset
  # only if it does not, so this works on a differently-configured image too.
  if ! command -v secpolcompile >/dev/null 2>&1; then
    . /opt/qnx800/qnxsdp-env.sh >/dev/null 2>&1 || true
  fi
  command -v secpolcompile >/dev/null 2>&1 || { echo "NO-COMPILER"; exit 9; }

  echo "== positive: /p/secpol/gate.pol"
  secpolcompile -o /work/gate.bin /p/secpol/gate.pol
  pos=$?
  echo "positive_exit=$pos"
  [ "$pos" -eq 0 ] || exit 10

  echo "== negative: /work/invented-grammar.pol"
  neg_out=$(secpolcompile -o /work/negative.bin /work/invented-grammar.pol 2>&1)
  neg=$?
  echo "$neg_out"
  echo "negative_exit=$neg"
  # The control must FAIL. A zero here means the compiler accepted an invented
  # grammar, so the positive result above would mean nothing.
  [ "$neg" -ne 0 ] || exit 11
  # ...and it must fail on the constructs this control was built to test, not on
  # some accident of formatting. The arrow is the giveaway: it is the token the
  # old file used for its cross-type deny, and it does not exist in this language.
  printf "%s" "$neg_out" | grep -q "invalid token" || exit 14
  printf "%s" "$neg_out" | grep -q -- "->" || exit 15

  # A binary policy container, not an empty file and not echoed source.
  sz=$(wc -c < /work/gate.bin)
  echo "compiled_bytes=$sz"
  [ "$sz" -gt 0 ] || exit 12
  if cmp -s /work/gate.bin /p/secpol/gate.pol; then
    echo "!! compiler output equals the source"
    exit 13
  fi
  exit 0
' 2>&1)
RC=$?
set -e

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
printf '%s\n' "$OUT" | sed 's/^/  /' >&2

case "$RC" in
  0) ;;
  9) skip "the image has no secpolcompile (wrong or stub image)" ;;
  *)
    printf 'secpol_compile: FAILED (container exit %s)\n' "$RC" >&2
    exit 1
    ;;
esac

BYTES=$(printf '%s\n' "$OUT" | sed -n 's/^compiled_bytes=//p' | tail -1)
POS=$(printf '%s\n' "$OUT" | sed -n 's/^positive_exit=//p' | tail -1)
NEG=$(printf '%s\n' "$OUT" | sed -n 's/^negative_exit=//p' | tail -1)

if [ "$QUIET" -eq 0 ]; then
  printf 'ok secpol:compiles - SDP 8.0 secpolcompile accepted secpol/gate.pol (%s bytes, exit %s); negative control rejected (exit %s)\n' \
    "${BYTES:-?}" "${POS:-?}" "${NEG:-?}"
fi
exit 0
