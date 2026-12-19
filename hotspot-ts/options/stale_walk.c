/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Options: a Discover without END after a long one
 *
 * The snooper walks the options of a client message up to 576 bytes from
 * the start of the message, whatever the length of the packet, in a
 * receive buffer that keeps the bytes of the packets before it
 * (findings-intake F-4). Message A is a long Discover with a site option
 * (224) of 200 bytes of 0xA5. Message B, sent next, is a Discover of the
 * same client with option 53 only, with or without an END option. What
 * the snooper passes for B must hold the options of B and its own option
 * 82, and none of the bytes of A.
 *
 * Known-bad control: A to a port with no hook arrives with its option
 * 224, and the check must find it.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "options/stale_walk"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

#define MARK        0xa5
#define MARK_LEN    200

/* What of message A is in a relayed message: its option or its bytes. */
static bool
has_a(const te_dbuf *got, const hotspot_ts_dhcp *res, te_string *what)
{
    size_t i;
    size_t run = 0;

    if (hotspot_ts_dhcp_find(res, HOTSPOT_TS_OPT_MARKER) != NULL)
    {
        te_string_append(what, "option 224 of the message before");
        return true;
    }
    for (i = 0; i < got->len; i++)
    {
        run = got->ptr[i] == MARK ? run + 1 : 0;
        if (run >= 16)
        {
            te_string_append(what, "bytes of option 224 of the message "
                             "before");
            return true;
        }
    }
    if (hotspot_ts_dhcp_find(res, HOTSPOT_TS_OPT_HOST_NAME) != NULL)
    {
        te_string_append(what, "the hostname of the message before");
        return true;
    }
    return false;
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    bool               end;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    hotspot_ts_dhcp    res;
    te_dbuf            a = TE_DBUF_INIT(0);
    te_dbuf            b = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_string          why = TE_STRING_INIT;
    uint8_t            mark[MARK_LEN];
    uint8_t            type = HOTSPOT_TS_DISCOVER;
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_BOOL_PARAM(end);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    memset(mark, MARK, sizeof(mark));
    hotspot_ts_dhcp_base(&a, type, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_opt(&a, HOTSPOT_TS_OPT_MARKER, mark, sizeof(mark));
    hotspot_ts_dhcp_end(&a);
    hotspot_ts_dhcp_start(&b, type, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_opt(&b, HOTSPOT_TS_OPT_MSG_TYPE, &type, 1);
    if (end)
        hotspot_ts_dhcp_end(&b);

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));

    TEST_STEP("Known-bad control: A to a port with no hook");
    CHECK_RC(hotspot_ts_control_send(&ctx, &flow, &a, &got));
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    if (!has_a(&got, &res, &why))
        TEST_FAIL("the check does not find option 224 in A");
    te_string_reset(&why);

    TEST_STEP("Send A, then B %s END", end ? "with" : "without");
    send_rc = hotspot_ts_client_send(&ctx, &flow, &a, &got);
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("message A did not pass the snooper");
    CHECK_RC(send_rc);
    send_rc = hotspot_ts_client_send(&ctx, &flow, &b, &got);
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 500, &seen);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (seen.n < 2)
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "handle message B");
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("message B did not pass the snooper");
    CHECK_RC(send_rc);

    TEST_STEP("Check what passed for B");
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    hotspot_ts_dhcp_log("relayed B", &res);
    if (has_a(&got, &res, &why))
        TEST_VERDICT("relayed B carries %s", te_string_value(&why));
    if (!hotspot_ts_dhcp_relayed_ok(&res, type, HOTSPOT_TS_CL_MAC, &why))
        TEST_VERDICT("relayed B: %s", te_string_value(&why));
    TEST_SUCCESS;

cleanup:
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&b);
    te_dbuf_free(&a);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
