#!/usr/bin/env bash
# The exit servers' NetBird client: NB_VERSION plus the WebSocket patch and the 30 s reconnect cap (stock gRPC cannot
# pass Cloudflare; netbird-grpc-websocket.patch), ECH to the host in NB_ECH_HOST, and the ICE first-round fix
# (netbird-ice-first-round.patch).
# Output: build/netbird-<version>-hopper.gz and build/SHA256SUMS, for publish.sh.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# Two layouts: in this repo the shared patch set sits in ../../netbird-patches and the output goes to ../build/;
# in the public repo's patches/ folder everything sits beside this script and the output goes to ../build/.
if [ -f "$here/../../netbird-patches/versions.env" ]; then shared=$(cd "$here/../../netbird-patches" && pwd); pdir=$shared/patches
else shared=$here; pdir=$here; fi
source "$shared/versions.env"
source "$shared/lib.sh"
NB_SRC=${NB_SRC:-$HOME/src/netbird}
GO_ROOT=${GO_ROOT:-$GO_SERVER}
NAME=netbird-${NB_VERSION#v}-hopper
export GOTOOLCHAIN=local
export PATH=$GO_ROOT/bin:$PATH

build=${BUILD_DIR:-$here/../build}
mkdir -p "$build"; build=$(cd "$build" && pwd)
wt=$build/exit-client-src

ensure_rev "$NB_SRC" https://github.com/netbirdio/netbird.git "refs/tags/$NB_VERSION" || exit 1
cleanup() { worktree_drop "$NB_SRC" "$wt"; }
cleanup
worktree_add "$NB_SRC" "$wt" "$NB_VERSION"
trap cleanup EXIT
[ -z "$(git -C "$wt" status --porcelain)" ] || { echo "worktree is not clean" >&2; exit 1; }
apply_patches "$pdir" "$shared/patches.list" exit "$wt"
# Hopper's own packages the exit client compiles (DNS over HTTPS, ECH), beside the patches.
mkdir -p "$wt/hopper" && copy_new_files "$shared/hopper" "$wt/hopper"
git -C "$wt" diff --stat

cd "$wt"
rm -f "$build/$NAME"
# Static without cgo, as NetBird's own Linux release builds it, so the machine's libc does not matter.
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X github.com/netbirdio/netbird/version.version=${NB_VERSION#v}" \
  -o "$build/$NAME" ./client > "$build/$NAME.log" 2>&1 || { cat "$build/$NAME.log" >&2; exit 1; }
file "$build/$NAME" | grep -q "statically linked" || { echo "$NAME is not statically linked" >&2; exit 1; }

gzip -9 -n -c "$build/$NAME" > "$build/$NAME.gz"
(cd "$build" && sha256sum "$NAME") > "$build/$NAME.sha256"
# One client per NetBird version: each build replaces the file and its sums.
(cd "$build" && sha256sum "$NAME.gz" && cat "$build/$NAME.sha256") > "$build/SHA256SUMS"
ls -l "$build/$NAME.gz"
cat "$build/SHA256SUMS"
