#!/usr/bin/env bash

# build-compat-binary.sh builds the tapd-integrated binary from a specific
# git tag for backward compatibility testing. Built binaries are cached in
# a local directory so subsequent invocations are instant.
#
# A release is shipped in litd, which builds it against its own lnd version
# rather than the one the tag pins, and the lnd version affects the channel
# protocol. The binary is therefore built against the given lnd and lndclient
# versions, which should be those of the litd release that ships the tag.
#
# Usage:
#   ./scripts/build-compat-binary.sh <version-tag> <lnd-version> \
#       <lndclient-version> [cache-dir]
#
# Examples:
#   ./scripts/build-compat-binary.sh v0.8.9 v0.21.8-beta v0.21.0-2
#   ./scripts/build-compat-binary.sh v0.8.9 v0.21.8-beta v0.21.0-2 \
#       /tmp/compat-bins
#
# The script prints the absolute path to the built binary on success.

set -euo pipefail

if [ $# -lt 3 ]; then
    echo "Usage: $0 <version-tag> <lnd-version> <lndclient-version>" \
        "[cache-dir]" >&2
    exit 1
fi

VERSION_TAG="$1"
LND_VERSION="$2"
LNDCLIENT_VERSION="$3"

# Resolve the cache dir to an absolute path up front: the build below runs from
# a temporary worktree, so a relative path would resolve against the wrong
# directory (and write the binary somewhere that gets cleaned up).
CACHE_DIR="${4:-${HOME}/.tapd-compat-bins}"
mkdir -p "${CACHE_DIR}"
CACHE_DIR="$(cd "${CACHE_DIR}" && pwd)"

# Build tags must match the itest harness (see ITEST_TAGS in
# make/testing_flags.mk) so the historical integrated binary exposes the same
# lnd RPC subservers the harness drives (routerrpc, walletrpc, signrpc,
# invoicesrpc, ...). tapd itself requires these lnd subservers to function, so
# a binary built without them would not even start. Build tags do not affect
# the wire protocol, which is what backward compatibility testing validates.
# Override with TAPD_COMPAT_TAGS if a historical version needs a different set.
BUILD_TAGS="${TAPD_COMPAT_TAGS:-dev monitoring integration itest \
autopilotrpc chainrpc invoicesrpc peersrpc routerrpc signrpc verrpc \
walletrpc watchtowerrpc wtclientrpc btcd}"

BINARY_NAME="tapd-integrated-${VERSION_TAG}-lnd-${LND_VERSION}"
BINARY_NAME="${BINARY_NAME}-lndclient-${LNDCLIENT_VERSION}"
BINARY_PATH="${CACHE_DIR}/${BINARY_NAME}"

# If the binary already exists in the cache, skip the build.
if [ -x "${BINARY_PATH}" ]; then
    echo "${BINARY_PATH}"
    exit 0
fi

# We need the repo root to create a temporary worktree.
REPO_ROOT="$(git rev-parse --show-toplevel)"
WORK_DIR="$(mktemp -d)"

cleanup() {
    # Remove the worktree and temp directory.
    git -C "${REPO_ROOT}" worktree remove --force "${WORK_DIR}" \
        >/dev/null 2>&1 || true
    rm -rf "${WORK_DIR}" 2>/dev/null || true
}
trap cleanup EXIT

echo "Building tapd-integrated at ${VERSION_TAG} against lnd" \
    "${LND_VERSION} and lndclient ${LNDCLIENT_VERSION}..." >&2

# Create a detached worktree at the requested tag. This avoids touching
# the developer's working copy. Redirect stdout to stderr: 'git worktree add'
# prints a "HEAD is now at ..." line to stdout, and stdout is reserved for the
# final binary path that the caller captures.
git -C "${REPO_ROOT}" worktree add --detach "${WORK_DIR}" "${VERSION_TAG}" 1>&2

# Switch the worktree to the requested lnd and lndclient versions, then build
# the integrated binary inside it. CGO is disabled for portability, matching
# the itest build.
(
    cd "${WORK_DIR}"
    go get "github.com/lightningnetwork/lnd@${LND_VERSION}" \
        "github.com/lightninglabs/lndclient@${LNDCLIENT_VERSION}" 1>&2
    CGO_ENABLED=0 go build -tags="${BUILD_TAGS}" \
        -o "${BINARY_PATH}" \
        ./cmd/tapd-integrated
)

chmod +x "${BINARY_PATH}"

echo "Cached ${BINARY_NAME} at ${BINARY_PATH}" >&2
echo "${BINARY_PATH}"
