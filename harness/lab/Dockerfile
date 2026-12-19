# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
# Build image for the hotspot DHCP snooper lab (rdkcentral/hotspot).
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential cmake git ca-certificates autoconf automake libtool pkg-config \
    libnetfilter-queue-dev libnfnetlink-dev libcjson-dev libjansson-dev libmsgpack-dev zlib1g-dev \
    iproute2 iptables python3 python3-scapy tcpdump && rm -rf /var/lib/apt/lists/*
# safeclib: the bounds-checked C11 Annex K functions that RDK-B builds link (safec).
RUN git clone --depth 1 https://github.com/rurban/safeclib /src/safeclib && cd /src/safeclib && \
    ./build-aux/autogen.sh && ./configure --disable-doc --disable-wchar --prefix=/usr/local && \
    make -j"$(nproc)" && make install && ldconfig
# rbus, the version the hotspot CI builds with.
RUN git clone --depth 1 --branch v2.7.0 https://github.com/rdkcentral/rbus /src/rbus && \
    cmake -S /src/rbus -B /src/rbus/build -DBUILD_FOR_DESKTOP=ON -DCMAKE_BUILD_TYPE=Release -DBUILD_RBUS_SAMPLE_APPS=OFF -DBUILD_RBUS_TEST_APPS=OFF \
      -DCMAKE_INSTALL_PREFIX=/usr/local && cmake --build /src/rbus/build -j"$(nproc)" && \
    cmake --install /src/rbus/build && ldconfig
