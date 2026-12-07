#!/bin/sh
# qnx_build.sh — cross-build the Sealed-SDV gateway for QNX 8.0 aarch64le.
# SPDX-License-Identifier: Apache-2.0
#
# Contract (see docs/CONTRACTS.md §1, slice F):
#
#   * POSIX sh, `set -eu`.
#   * Host-verifiable: `sh -n qnx_build.sh` must pass, and running it on a
#     machine with no QNX SDP and no running Docker must exit 0 with a single
#     clearly-labelled SKIPPED line. It is a *build* script, so "toolchain
#     absent" is reported, never escalated into a failure.
#   * Never destroys anything: no rm -rf of tracked paths, no git operations, no
#     writes outside STAGE/OBJ. Re-running it is idempotent.
#
# Environment overrides:
#   SDP_IMAGE   SDP container image         (default gitlab.com/qnx/projects/docker-mac)
#   SDP_TAG     image tag                   (default latest)
#   QNX_ENV     qnxsdp-env.sh inside image  (default /opt/qnx800/qnxsdp-env.sh)
#   QNX_PULL    1 = pull the SDP image when absent (default 0: report SKIPPED)
#   STAGE       staging dir                 (default staging)
#   OBJ         object dir                  (default build-qnx)
#   SEALED      sealed policy to stage      (default build/active.sealed)

set -eu

REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$REPO_DIR"

SDP_IMAGE=${SDP_IMAGE:-gitlab.com/qnx/projects/docker-mac}
SDP_TAG=${SDP_TAG:-latest}
QNX_ENV=${QNX_ENV:-/opt/qnx800/qnxsdp-env.sh}
QNX_PULL=${QNX_PULL:-0}
STAGE=${STAGE:-staging}
OBJ=${OBJ:-build-qnx}
SEALED=${SEALED:-build/active.sealed}

DOCKER_SOCK=${DOCKER_SOCK:-/var/run/docker.sock}

say() { printf '%s\n' "$*"; }
skip() {
    # The acceptance contract: absent toolchain => exit 0, one loud SKIPPED line.
    say "SKIPPED: $*"
    say "SKIPPED: nothing was built, nothing was destroyed, exit status 0."
    exit 0
}

say "== Sealed-SDV QNX 8.0 cross-build =="
say "repo:      $REPO_DIR"
say "image:     $SDP_IMAGE:$SDP_TAG"
say "staging:   $STAGE"
say "objects:   $OBJ"
say ""

# ---------------------------------------------------------------------------
# 1. Toolchain detection
# ---------------------------------------------------------------------------
# Find the docker CLI even when /usr/local/bin is not on this shell's PATH (a
# GUI-launched or minimal PATH does not include Docker Desktop's symlink).
DOCKER=$(command -v docker 2>/dev/null || true)
if [ -z "$DOCKER" ]; then
    for cand in /usr/local/bin/docker /opt/homebrew/bin/docker \
                "$HOME/.docker/bin/docker" \
                /Applications/Docker.app/Contents/Resources/bin/docker; do
        if [ -x "$cand" ]; then
            DOCKER=$cand
            break
        fi
    done
fi

# The acceptance contract: absent toolchain => exit 0, one loud SKIPPED line.
if [ ! -e "$DOCKER_SOCK" ]; then
    skip "docker sock absent ($DOCKER_SOCK) — Docker is not running on this machine"
fi

if [ -z "$DOCKER" ]; then
    skip "docker sock present but no docker CLI found (looked on PATH and in the Docker Desktop app bundle)"
fi

# A socket file exists while the daemon is stopped (this MacBook's state): check
# the daemon, not the socket.
if ! "$DOCKER" info >/dev/null 2>&1; then
    skip "docker sock absent/not serving ($DOCKER_SOCK present but 'docker info' failed) — start Docker Desktop, then re-run"
fi

say "docker:    $DOCKER"
say "daemon:    $("$DOCKER" version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"

# Docker Desktop keeps its credential helper next to the CLI rather than on the
# default PATH; without it any registry access fails with
# "exec: docker-credential-desktop: executable file not found". Put the CLI's own
# directory on PATH so registry operations work in a minimal environment.
DOCKER_BIN_DIR=$(dirname -- "$DOCKER")
case "$PATH" in
    *":$DOCKER_BIN_DIR:"*|*":$DOCKER_BIN_DIR"|"$DOCKER_BIN_DIR:"*) ;;
    *) PATH=$DOCKER_BIN_DIR:$PATH; export PATH ;;
esac

# Is there a native SDP on this host? Then we do not need the container at all.
if command -v qcc >/dev/null 2>&1; then
    MODE=native
    say "toolchain: native qcc on PATH"
elif "$DOCKER" image inspect "$SDP_IMAGE:$SDP_TAG" >/dev/null 2>&1; then
    MODE=docker
    say "toolchain: docker image present locally"
elif [ "$QNX_PULL" = 1 ]; then
    MODE=docker
    say "toolchain: image absent — pulling $SDP_IMAGE:$SDP_TAG (several GB)"
    if ! PULL_OUT=$("$DOCKER" pull --platform linux/amd64 \
                        "$SDP_IMAGE:$SDP_TAG" 2>&1); then
        say "$PULL_OUT" | tail -5
        skip "cannot obtain the SDP image $SDP_IMAGE:$SDP_TAG (docker pull failed)"
    fi
else
    # Absent image and no opt-in to a multi-GB pull. This is a toolchain-
    # availability problem, not a build failure: report it and exit 0.
    skip "SDP image $SDP_IMAGE:$SDP_TAG not present locally; re-run with QNX_PULL=1 to fetch it, or preload a local image via SDP_IMAGE=..."
fi

say ""

# ---------------------------------------------------------------------------
# 2. Run the build inside the SDP toolchain
# ---------------------------------------------------------------------------
# The container gets the repo mounted read-write because it only writes into
# $OBJ and $STAGE, and the QNX build does not need root. --platform linux/amd64
# is required on Apple silicon: the SDP ships an x86_64 host toolchain.
run_in_sdp() {
    if [ "$MODE" = native ]; then
        # shellcheck disable=SC1090  # path comes from the user's environment
        . "$QNX_ENV"
        sh -eu -c "$1"
    else
        "$DOCKER" run --rm -i \
            --platform linux/amd64 \
            -v "$REPO_DIR":/work \
            -w /work \
            -e QNX_ENV="$QNX_ENV" \
            -e OBJ="$OBJ" \
            -e STAGE="$STAGE" \
            -e SEALED="$SEALED" \
            "$SDP_IMAGE:$SDP_TAG" \
            sh -eu -c 'set -eu; . "$QNX_ENV"; eval "$1"' sh "$1"
    fi
}

# The build body. Kept in one quoted string so native and container runs execute
# byte-identical commands (one build definition, two execution environments).
BUILD_BODY='
set -eu

say() { printf "%s\n" "$*"; }

command -v qcc >/dev/null 2>&1 || { say "ERROR: qcc not found after sourcing $QNX_ENV"; exit 1; }
say "qcc:       $(command -v qcc)"
say "qcc ver:   $(qcc -V 2>&1 | head -1 || true)"

mkdir -p "$OBJ" "$STAGE/bin" "$STAGE/secpol" "$STAGE/lib" "$STAGE/etc/sealed-sdv"

# --- cross-compile -----------------------------------------------------------
# Makefile.qnx excludes sg_gate_posix.c (host driver) and includes the QNX
# driver; C99, -Wall -Wextra -Werror, aarch64le.
make -f Makefile.qnx \
    QCC=qcc \
    OBJ="$OBJ" \
    STAGE="$STAGE" \
    all

# --- verify the binary actually exists before reporting anything ------------
if [ ! -f "$STAGE/bin/can-gate" ]; then
    say "ERROR: make reported success but $STAGE/bin/can-gate is missing"
    exit 1
fi

# --- report the ELF header with the SDP readelf ------------------------------
say ""
say "== ELF header ($STAGE/bin/can-gate) =="
READELF=$(command -v ntoaarch64-readelf || true)
[ -n "$READELF" ] || READELF=$(command -v readelf || true)
if [ -n "$READELF" ]; then
    "$READELF" -h "$STAGE/bin/can-gate" | sed -n "1,12p"
else
    say "note: no readelf in the SDP environment; skipped (non-fatal)"
fi
say ""
say "== dynamic section (must be empty: static link) =="
if [ -n "$READELF" ]; then
    "$READELF" -d "$STAGE/bin/can-gate" 2>/dev/null | sed -n "1,20p" \
        || say "no dynamic section (expected for a statically linked QNX binary)"
fi

# --- stage policy + secpol ---------------------------------------------------
cp -f secpol/gate.pol "$STAGE/secpol/gate.pol"
if [ -f "${SEALED:-}" ]; then
    cp -f "$SEALED" "$STAGE/etc/sealed-sdv/active.sealed"
    say "staged:    ${SEALED} -> $STAGE/etc/sealed-sdv/active.sealed"
else
    say "note:      no sealed policy at ${SEALED:-<unset>} — target will boot into"
    say "note:      the built-in block-everything fail-safe (see secpol/README.md §6)"
fi

say ""
say "== staged tree =="
find "$STAGE" -type f | sort
say ""
say "BUILD OK: $STAGE/bin/can-gate (aarch64le, QNX 8.0)"
say "next:      secpol/README.md §2-§4 (compile policy, build IFS, verify with pidin)"
'

say "== building (mode: $MODE) =="
run_in_sdp "$BUILD_BODY"

say ""
say "== done =="
say "staging: $STAGE"
say "objects: $OBJ"
say "Target-side verification is documented in secpol/README.md (§4 confinement,"
say "§7 API checklist). This script never installs to a target and never"
say "destroys anything."
