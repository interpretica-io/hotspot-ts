/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Options: a server reply longer than 576 bytes
 *
 * snoop_removeRelayAgentOptions() removes option 82 from a server reply.
 * A walk that ends at 576 bytes of the message, the room the snooper keeps
 * for adding options, would leave option 82 in a longer reply (a review
 * comment on the bounds fix); this test guards against it. The server
 * sends an Offer with option 82 near the start, options that run past 576
 * bytes and a last option 224 before END. The relayed Offer must lose
 * option 82 and keep every other option.
 *
 * Known-bad control: the same Offer to a port with no hook arrives whole,
 * with option 82 and option 224, so the checks of the test see both.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "options/remove_long"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

#define OPT_LAST    224
#define YIADDR      "172.20.20.20"

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    unsigned int       size;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_dhcp    res;
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_string          why = TE_STRING_INIT;
    static uint8_t     fill[200];
    static const char  last[] = "last option of the reply";
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(size);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));

    TEST_STEP("Build an Offer of about %u bytes with option 82 first", size);
    memset(fill, 'f', sizeof(fill));
    hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_OFFER, HOTSPOT_TS_CL_MAC, YIADDR);
    hotspot_ts_dhcp_agent(&msg, HOTSPOT_TS_CIRCUIT, HOTSPOT_TS_CL_MAC);
    while (msg.len + sizeof(fill) + 2 + sizeof(last) + 3 < size)
        hotspot_ts_dhcp_opt(&msg, 250, fill, sizeof(fill));
    hotspot_ts_dhcp_opt(&msg, OPT_LAST, last, strlen(last));
    hotspot_ts_dhcp_end(&msg);
    RING("Offer of %zu bytes", msg.len);

    TEST_STEP("Known-bad control: the Offer to a port with no hook");
    CHECK_RC(hotspot_ts_control_send(&ctx, &flow, &msg, &got));
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    if (hotspot_ts_dhcp_find(&res, HOTSPOT_TS_OPT_AGENT) == NULL ||
        hotspot_ts_dhcp_find(&res, OPT_LAST) == NULL)
        TEST_FAIL("control: the unhooked Offer lacks option 82 or %u",
                  OPT_LAST);

    TEST_STEP("Send the Offer from the server through the snooper");
    send_rc = hotspot_ts_server_send(&ctx, &flow, &msg, &got);
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
    {
        hotspot_ts_outcome_get(&ctx, 0, &out);
        hotspot_ts_outcome_verdict(&out);
        TEST_VERDICT("the Offer did not pass the snooper");
    }
    CHECK_RC(send_rc);
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    hotspot_ts_dhcp_log("relayed Offer", &res);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (hotspot_ts_dhcp_find(&res, HOTSPOT_TS_OPT_AGENT) != NULL)
        TEST_VERDICT("relayed Offer: option 82 is still there");
    if (hotspot_ts_dhcp_find(&res, OPT_LAST) == NULL)
        TEST_VERDICT("relayed Offer: the options after 576 bytes are lost");
    if (!hotspot_ts_dhcp_reply_ok(&res, HOTSPOT_TS_OFFER, &why))
        TEST_VERDICT("relayed Offer: %s", te_string_value(&why));
    TEST_SUCCESS;

cleanup:
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
