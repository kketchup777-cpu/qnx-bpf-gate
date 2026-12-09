#!/bin/sh
# qnx_build.sh — cross-build the Sealed-SDV gateway for QNX 8.0 aarch64le.
# SPDX-License-Identifier: Apache-2.0
#
# Build contract:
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
#   CODELAB     1 = also compile the codelab's QNX programs (can-gate, cg-*) with
#               the tutorial's own Makefile via codelab/qnx_compile.sh (default 0;
#               ./eval.sh runs the same check as codelab:qnx-compile-aarch64le)
#
# Notes on registry access (macOS, Docker Desktop):
#   * The SDP image lives on GitLab, so `QNX_PULL=1` needs a `docker login
#     gitlab.com` (or a GitLab deploy token) in that Docker credential store.
#     Without it GitLab answers the manifest HEAD with a 403 and there is
#     nothing this script can do — it reports that and exits 0.
#   * Docker Desktop ships `docker-credential-desktop` beside its CLI, not on
#     PATH. That helper is added to PATH below, because otherwise *any* pull
#     fails with "exec: docker-credential-desktop: executable file not found".
#   * The SDP itself (myQNX licence + QNX Software Center download) is a manual
#     step. This script never fetches, fabricates or substitutes a QNX SDK: an
#     image that merely looks like the SDP is detected and refused below.

set -eu

REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$REPO_DIR"

# Prefer the licensed, local-only SDP image. Never publish this image.
DEFAULT_SDP_IMAGE=gitlab.com/qnx/projects/docker-mac
# Docker 29 resolves a short name for `run` but not for `image inspect`, so also
# try the fully-qualified form. Without this the build picks the upstream image on
# a machine that already has the local one, and then tries to pull it.
image_present() {
    "$1" image inspect "$2" >/dev/null 2>&1 && return 0
    case $2 in */*) return 1 ;; esac
    "$1" image inspect "docker.io/library/$2" >/dev/null 2>&1
}

if image_present docker qnx-sdp:8.0 || image_present /usr/local/bin/docker qnx-sdp:8.0 ||
   image_present /Applications/Docker.app/Contents/Resources/bin/docker qnx-sdp:8.0; then
    DEFAULT_SDP_IMAGE=qnx-sdp
    DEFAULT_SDP_TAG=8.0
else
    DEFAULT_SDP_TAG=latest
fi
SDP_IMAGE=${SDP_IMAGE:-$DEFAULT_SDP_IMAGE}
SDP_TAG=${SDP_TAG:-$DEFAULT_SDP_TAG}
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

# A socket file exists while the daemon is stopped (common on macOS): check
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
elif image_present "$DOCKER" "$SDP_IMAGE:$SDP_TAG"; then
    MODE=docker
    say "toolchain: docker image present locally"
elif [ "$QNX_PULL" = 1 ]; then
    MODE=docker
    say "toolchain: image absent — pulling $SDP_IMAGE:$SDP_TAG (several GB)"
    if ! PULL_OUT=$("$DOCKER" pull --platform linux/amd64 \
                        "$SDP_IMAGE:$SDP_TAG" 2>&1); then
        say "$PULL_OUT" | tail -5
        case "$PULL_OUT" in
            *403*|*Forbidden*|*unauthorized*|*Unauthorized*|*"sign_in"*)
                say ""
                say "The registry refused the request. GitLab serves this image"
                say "only to authenticated clients, so the pull needs credentials:"
                say "  docker login gitlab.com          # account or deploy token"
                say "Then re-run: QNX_PULL=1 ./qnx_build.sh"
                say "Alternatively preload a local SDP image and pass SDP_IMAGE/SDP_TAG."
                skip "cannot obtain $SDP_IMAGE:$SDP_TAG — registry requires authentication (403)"
                ;;
            *credential*)
                say ""
                say "The Docker credential helper is missing or not executable."
                say "  Docker Desktop keeps it at:"
                say "    /Applications/Docker.app/Contents/Resources/bin/docker-credential-desktop"
                say "  Add that directory to PATH, or fix credsStore in ~/.docker/config.json."
                skip "cannot obtain $SDP_IMAGE:$SDP_TAG — Docker credential helper unavailable"
                ;;
            *)
                skip "cannot obtain the SDP image $SDP_IMAGE:$SDP_TAG (docker pull failed)"
                ;;
        esac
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

# Pre-flight the *inside* of the image. A container that runs but carries no
# QNX SDK must produce an actionable message, not a raw
# "can't open .../qnxsdp-env.sh". This is the case a half-configured
# docker-mac image hits, and the case that must fail cleanly.
if [ "$MODE" = docker ]; then
    set +e
    PREFLIGHT=$("$DOCKER" run --rm --platform linux/amd64 \
                    -v "$REPO_DIR":/work:ro \
                    -w /work \
                    -e QNX_ENV="$QNX_ENV" \
                    "$SDP_IMAGE:$SDP_TAG" \
                    sh -c 'if [ -r "$QNX_ENV" ]; then echo "sdk-env: present"; else echo "sdk-env: ABSENT"; fi; command -v qcc >/dev/null 2>&1 && echo "qcc: on-path" || echo "qcc: not-on-path"; ls -d /opt/qnx800 /opt/qnx8* 2>/dev/null | head -3' 2>&1)
    PREFLIGHT_RC=$?
    set -e
    if [ "$PREFLIGHT_RC" -ne 0 ]; then
        say "$PREFLIGHT" | tail -5
        skip "cannot execute the SDP container ($SDP_IMAGE:$SDP_TAG); see the error above"
    fi
    if say "$PREFLIGHT" | grep -q 'sdk-env: ABSENT'; then
        say ""
        say "SDP container has no QNX SDK at $QNX_ENV."
        say "Next steps (manual, on purpose — the SDP is licensed material):"
        say "  1. Sign in to myQNX and accept the QNX Everywhere non-commercial"
        say "     licence; keep only ONE active licence on the account."
        say "  2. In QNX Software Center (inside the linux/amd64 container or via"
        say "     the QSC CLI), install the Linux 64-bit Host Tools + SDP 8.0"
        say "     into /opt/qnx800 so that $QNX_ENV exists."
        say "  3. Or point QNX_ENV at the qnxsdp-env.sh of an existing SDP, or"
        say "     set SDP_IMAGE/SDP_TAG to an image that already has one."
        say "  4. Re-run: ./qnx_build.sh"
        skip "QNX SDP 8.0 not installed in the container (no $QNX_ENV) — nothing to compile against"
    fi
    say "toolchain: SDP environment found in the container"
fi

# The build body. Kept in one quoted string so native and container runs execute
# byte-identical commands (one build definition, two execution environments).
BUILD_BODY='
set -eu

say() { printf "%s\n" "$*"; }

if ! command -v qcc >/dev/null 2>&1; then
    say "ERROR: qcc not found after sourcing $QNX_ENV"
    say ""
    say "The SDP environment script ran but put no compiler on PATH, which means"
    say "the QNX 8.0 Host Tools are not installed in this container (or QNX_ENV"
    say "points at the wrong file). Install the SDP via QNX Software Center so"
    say "that \$QNX_ENV/bin/qcc exists, or set SDP_IMAGE/SDP_TAG to an image that"
    say "already carries the Host Tools. Nothing was built; nothing was modified."
    exit 1
fi
say "qcc:       $(command -v qcc)"
say "qcc ver:   $(qcc -V 2>&1 | head -1 || true)"

mkdir -p "$OBJ" "$STAGE/bin" "$STAGE/secpol" "$STAGE/lib" "$STAGE/etc/sealed-sdv"

# --- cross-compile -----------------------------------------------------------
# Makefile.qnx excludes sg_gate_posix.c (host driver) and includes the QNX
# driver; C99, -Wall -Wextra -Werror, aarch64le.
# `install` builds everything (resource manager and its three clients) and stages the whole
# tree, so the demo does not need a second manual copy step.
make -f Makefile.qnx \
    QCC=qcc \
    OBJ="$OBJ" \
    STAGE="$STAGE" \
    SEALED="${SEALED:-build/active.sealed}" \
    install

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
say "== target shared-library dependencies =="
if [ -n "$READELF" ]; then
    "$READELF" -d "$STAGE/bin/can-gate" 2>/dev/null | sed -n "1,20p" \
        || say "no dynamic section reported"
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

# --- optional: the codelab's QNX programs ------------------------------------
# Separate teaching programs (upstream uBPF), built in a temporary folder outside
# the repository by codelab/qnx_compile.sh and deleted afterwards. A missing uBPF
# clone or SDP image is a skip, never a pass.
if [ "${CODELAB:-0}" = 1 ]; then
    say ""
    say "== codelab (CODELAB=1) =="
    CL_RC=0
    sh ./codelab/qnx_compile.sh || CL_RC=$?
    case "$CL_RC" in
        0) say "CODELAB BUILD OK: can-gate, cg-ctl, cg-send, cg-ham-arm (aarch64le, QNX 8.0)" ;;
        3) say "SKIPPED: codelab compile (see the reason above); the gateway build is unaffected" ;;
        *) say "ERROR: codelab compile failed (exit $CL_RC)"; exit 1 ;;
    esac
fi

say ""
say "== done =="
say "staging: $STAGE"
say "objects: $OBJ"
say "Target-side verification is documented in secpol/README.md (§4 confinement,"
say "§7 API checklist). This script never installs to a target and never"
say "destroys anything."
