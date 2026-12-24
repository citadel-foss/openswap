#!/usr/bin/env bash
# Builds the patched ldk-server the live Lightning tests run and prints its
# path. Point LDK_SERVER_EXEC at it:
#
#   export LDK_SERVER_EXEC="$(tests/build_ldk_server.sh)"
#   cargo nextest run --all-features --test integration -E 'test(live_ldk)'
#
# Upstream ldk-server cannot set a hold invoice's min_final_cltv_expiry_delta,
# which a swap-out maker needs (see docs/lightning.md). The fork Cargo.toml pins
# adds it and expects an ldk-node with the matching method next to it, so this
# checks out both and applies that method from tests/patches.
#
# Usage: tests/build_ldk_server.sh [build-dir]   (default: target/ldk-server)
# The first build takes a while. Re-running rebuilds only what changed, and
# refuses a checkout with edits in it: the binary has to match the pins.
set -euo pipefail

cd "$(dirname "$0")/.."
PATCH="$PWD/tests/patches/ldk-node-min-final-cltv-expiry-delta.patch"
SERVER_URL=https://github.com/citadel-foss/ldk-server
# The revision openswap builds its client from, so the two cannot drift apart.
SERVER_REV="$(sed -n "s|^ldk-server-client = .*$SERVER_URL\", rev = \"\([0-9a-f]*\)\".*|\1|p" Cargo.toml)"
NODE_URL=https://github.com/lightningdevkit/ldk-node
NODE_REV=056447c28221be02c3d39f8c6ae430a67ebbd850
[ -n "$SERVER_REV" ] || { echo "no $SERVER_URL revision in Cargo.toml" >&2; exit 1; }

BUILD="${1:-target/ldk-server}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
TARGET="${CARGO_TARGET_DIR:-$BUILD/target}"

# Leaves $BUILD/$1 at revision $3 of $2, with the patch $4 (if any) committed
# on top. A checkout already there is not rewritten, or cargo would rebuild it.
checkout() {
    local dir="$BUILD/$1" want="$3" edits
    git init -q "$dir"
    edits="$(git -C "$dir" status --porcelain --untracked-files=all)"
    if [ -n "$edits" ]; then
        printf '%s has changes this script did not make:\n%s\nUndo them, or delete it to start over.\n' \
            "$dir" "$edits" >&2
        exit 1
    fi
    if ! git -C "$dir" cat-file -e "$3^{commit}" 2>/dev/null; then
        git -C "$dir" fetch -q --depth 1 "$2" "$3"
    fi
    if [ -n "${4:-}" ]; then
        want="$(patched_commit "$dir" "$3" "$4")"
    fi
    if [ "$(git -C "$dir" rev-parse -q --verify HEAD)" != "$want" ]; then
        git -C "$dir" checkout -q --detach "$want"
    fi
    # ldk-server's build script watches this file, and cargo rebuilds it every
    # time while the file is missing.
    [ -e "$dir/.git/packed-refs" ] || git -C "$dir" pack-refs --all
}

# Commits patch $3 on top of revision $2 in $1, leaving the files alone, and
# prints the commit. Author and dates are fixed so the same revision and patch
# always give the same commit.
patched_commit() (
    export GIT_INDEX_FILE="$1/.git/patched-index"
    export GIT_AUTHOR_NAME=openswap GIT_AUTHOR_EMAIL=openswap GIT_AUTHOR_DATE='@0 +0000'
    export GIT_COMMITTER_NAME=openswap GIT_COMMITTER_EMAIL=openswap GIT_COMMITTER_DATE='@0 +0000'
    # Chained: `set -e` does not reach into a command substitution.
    git -C "$1" read-tree "$2" &&
        git -C "$1" apply --cached "$3" &&
        tree="$(git -C "$1" write-tree)" &&
        git -C "$1" commit-tree -p "$2" -m "${3##*/}" "$tree"
)

checkout ldk-server "$SERVER_URL" "$SERVER_REV"
checkout ldk-node "$NODE_URL" "$NODE_REV" "$PATCH"

# Cargo is asked where it put the binary: a build target or a cargo config
# moves it.
EXE="$(cargo build --locked --manifest-path "$BUILD/ldk-server/Cargo.toml" \
    -p ldk-server --bin ldk-server --target-dir "$TARGET" \
    --message-format=json-render-diagnostics |
    sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')"
[ -x "$EXE" ] || { echo "cargo reported no ldk-server binary: '$EXE'" >&2; exit 1; }
echo "$EXE"
