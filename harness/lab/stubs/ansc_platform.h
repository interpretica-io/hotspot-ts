/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/* Lab stub of the CCSP platform header: tracing goes to stderr. */
#ifndef LAB_ANSC_PLATFORM_H
#define LAB_ANSC_PLATFORM_H
#include <stdio.h>
#define UNREFERENCED_PARAMETER(x) (void)(x)
#define BOOL int
#define TRUE 1
#define FALSE 0
#define LAB_TRACE(lvl, ...) do { fprintf(stderr, "[" lvl "] "); fprintf(stderr, __VA_ARGS__); } while (0)
#define CcspTraceError(x)   LAB_TRACE("ERROR", x_unwrap x)
#define CcspTraceWarning(x) LAB_TRACE("WARN", x_unwrap x)
#define CcspTraceInfo(x)    LAB_TRACE("INFO", x_unwrap x)
#define x_unwrap(...) __VA_ARGS__
#endif
