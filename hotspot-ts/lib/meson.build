# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
sources = [
    'hotspot_ts.c',
    'hotspot_ts_dhcp.c',
    'hotspot_ts_io.c',
    'hotspot_ts_rpc.c',
]
ts_lib = static_library('ts_lib', sources,
                        dependencies: test_deps,
                        include_directories: lib_dir)
