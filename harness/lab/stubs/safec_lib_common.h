/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/* Lab copy of the RDK safec wrapper, for the real safeclib. */
#ifndef LAB_SAFEC_LIB_COMMON_H
#define LAB_SAFEC_LIB_COMMON_H
#include <safeclib/safe_lib.h>
#include <safeclib/safe_mem_lib.h>
#include <safeclib/safe_str_lib.h>
#include <stdio.h>
#define ERR_CHK(rc) do { if ((rc) != EOK) fprintf(stderr, "safec error %d at %s:%d\n", (int)(rc), __FILE__, __LINE__); } while (0)
#endif
