#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Source trees of the build set (decision D-11). Infrastructure, not test
# logic: it runs where the rdkcentral/hotspot clone is, and leaves two
# plain trees for harness/build-lab.sh. It changes no branch of the clone.
#
# Usage: make-src.sh <hotspot-clone> <out>
#
#   <out>/up     develop 39c772c, as published
#   <out>/fixed  develop 39c772c with the five fix branches merged in a
#                temporary clone: aob/snoop-hostname-len (0bc4de2),
#                aob/snoop-option-bounds (5285e35), aob/snoop-client-mac
#                (b4b4887), aob/snoop-client-option82 (24fad14, on top of
#                aob/snoop-option-bounds and aob/snoop-client-mac), aob/snoop-recv-enobufs (4741b0b).
#                A conflict stops the script.
#
# <out>/SOURCES lists the commits and the tree of each.
set -e
[ $# -eq 2 ] || { sed -n '6,17p' "$0"; exit 2; }
REPO=$(cd "$1" && pwd); OUT=$2
BASE=39c772c
# aob/snoop-client-option82 carries the commits of aob/snoop-option-bounds
# and aob/snoop-client-mac, so it stands for both in the merge.
BRANCHES="aob/snoop-hostname-len aob/snoop-client-option82 aob/snoop-recv-enobufs"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
rm -rf "$OUT/up" "$OUT/fixed"
mkdir -p "$OUT/up" "$OUT/fixed"
git -C "$REPO" archive "$BASE" | tar -x -C "$OUT/up"
git clone -q "$REPO" "$TMP/fixed"
git -C "$TMP/fixed" checkout -q --detach "$BASE"
for b in $BRANCHES; do
    git -C "$TMP/fixed" -c user.name=hotspot-ts -c user.email=hotspot-ts@localhost \
        merge -q --no-edit "origin/$b"
done
git -C "$TMP/fixed" archive HEAD | tar -x -C "$OUT/fixed"
{
    echo "up    $(git -C "$REPO" rev-parse "$BASE") tree $(git -C "$REPO" rev-parse "$BASE^{tree}")"
    for b in $BRANCHES; do
        echo "fix   $b $(git -C "$REPO" rev-parse "$b")"
    done
    echo "fixed tree $(git -C "$TMP/fixed" rev-parse "HEAD^{tree}")"
} > "$OUT/SOURCES"
cat "$OUT/SOURCES"
