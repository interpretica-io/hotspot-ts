#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Build set of hotspot-ts (decision D-11). Infrastructure, not test logic:
# it runs once on the host of the agents before the suite, and the
# deployment/install_manifest test checks what it left.
#
# Usage: build-lab.sh <src> <out>
#
#   <src>   the trees of harness/make-src.sh: <src>/up (rdkcentral/hotspot
#           develop 39c772c), <src>/fixed (the same with the three fix
#           branches merged) and <src>/SOURCES
#   <out>   the build set, HOTSPOT_TS_BUILD of the run
#
# The image HOTSPOT_TS_IMAGE (default aob-hotspot:24.04: Ubuntu 24.04 with
# libnetfilter-queue, safeclib and rbus 2.7.0 with rtrouted) is built from
# harness/lab/Dockerfile when it is missing. The Docker network
# HOTSPOT_TS_NET (default hslab, internal, 172.18.0.0/16) is made when it
# is missing (decision D-2). Every snooper is built in the image with
# harness/lab/build.sh: upstream and fixed, plain and with ASan.
set -e
[ $# -eq 2 ] || { sed -n '6,20p' "$0"; exit 2; }
SRC=$(realpath "$1"); OUT=$(realpath -m "$2")
HERE=$(dirname "$(realpath "$0")")
IMAGE=${HOTSPOT_TS_IMAGE:-aob-hotspot:24.04}
NET=${HOTSPOT_TS_NET:-hslab}
ME="$(id -u):$(id -g)"
docker image inspect "$IMAGE" >/dev/null 2>&1 ||
    docker build -t "$IMAGE" "$HERE/lab"
docker network inspect "$NET" >/dev/null 2>&1 ||
    docker network create --internal --subnet 172.18.0.0/16 "$NET"
rm -rf "$OUT/bin"
mkdir -p "$OUT/bin"
for b in up:vuln fixed:fixed; do
    tree=${b%%:*}; name=${b##*:}
    for san in plain asan; do
        suffix=; [ $san = asan ] && suffix=.asan
        docker run --rm -u "$ME" -v "$SRC/$tree:/s:ro" -v "$HERE/lab:/lab:ro" \
            -v "$OUT/bin:/o" "$IMAGE" \
            sh /lab/build.sh /s "/o/snooper.$name$suffix" $san
    done
done
cp "$SRC/SOURCES" "$OUT/bin/SOURCES"
chmod -R go-w "$OUT"
chmod 755 "$OUT"/bin/snooper.*
chmod 644 "$OUT/bin/SOURCES"
ls -l "$OUT/bin"
