#!/bin/sh
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Build one snooper of the build set (decision D-11): the upstream file
# source/hotspotfd/dhcpsnooper.c of a hotspot tree, unchanged, with the lab
# driver snooper_main.c and the platform headers of stubs/ (decision D-10).
# It runs in the lab image, which has libnetfilter-queue, safeclib and
# rbus. The two defines are those of an XB8 build with OneWifi; the
# snooper itself does not test them.
#
# Usage: build.sh <hotspot-src> <out-binary> [asan]
set -e
SRC=$1; OUT=$2; SAN=$3
LAB=$(dirname "$0")
CFLAGS="-g -O1 -fno-omit-frame-pointer -D_XB8_PRODUCT_REQ_ -DRDK_ONEWIFI -D__686__"
[ "$SAN" = asan ] && CFLAGS="$CFLAGS -fsanitize=address"
cc $CFLAGS -I"$LAB/stubs" -I"$SRC/source/hotspotfd/include" \
   -I/usr/local/include/rbus -I/usr/local/include \
   -o "$OUT" "$LAB/snooper_main.c" "$SRC/source/hotspotfd/dhcpsnooper.c" \
   -L/usr/local/lib -lnetfilter_queue -lnfnetlink -lrbus -lsafec -lpthread
