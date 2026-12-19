/** @file
 * @brief hotspot-ts suite epilogue
 *
 * Every test removes its containers. The epilogue removes the ones a test
 * left behind when it was killed.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_TEST_NAME "epilogue"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

int
main(int argc, char **argv)
{
    hotspot_ts_ctx ctx;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_STEP("Remove the containers of the gateway, the client and the "
              "server");
    CHECK_RC(hotspot_ts_ctx_init(&ctx, "vuln", "plain"));
    CHECK_RC(hotspot_ts_leftovers_remove(&ctx));
    TEST_SUCCESS;

cleanup:
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
