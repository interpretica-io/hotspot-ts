/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Relay: a client that sends its own option 82
 *
 * A relay agent that trusts no client must not forward the Relay Agent
 * Information a client wrote (RFC 3046, section 2.1; the snooper runs in
 * forward_and_replace mode). The client sends a Discover with an option
 * 82 of its own ("evil" as the circuit ID), before option 53 or after it,
 * or before it behind two PAD options. With option 82 first, byte 270 that
 * the snooper once read as the type holds the circuit ID sub-option code 1,
 * a Discover by chance; the PAD options move option 53 off that byte.
 * What reaches the server side must carry exactly one option 82: the
 * snooper's, with its circuit ID and the client's MAC address.
 *
 * Known-bad control: the same Discover to a port with no hook arrives with
 * the client's option 82, and the check must reject it.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "relay/client_option82"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

/* A Discover with the client's own option 82 before or after option 53. */
static void
make_msg(te_dbuf *msg, bool before, bool padded)
{
    static const uint8_t pads[] = { 0, 0 };
    static const uint8_t evil[] = { 1, 4, 'e', 'v', 'i', 'l' };
    static const char    host[] = "abc";
    uint8_t              type = HOTSPOT_TS_DISCOVER;

    hotspot_ts_dhcp_start(msg, type, HOTSPOT_TS_CL_MAC, NULL);
    if (padded)
        hotspot_ts_dhcp_raw(msg, pads, sizeof(pads));
    if (before)
        hotspot_ts_dhcp_opt(msg, HOTSPOT_TS_OPT_AGENT, evil, sizeof(evil));
    hotspot_ts_dhcp_opt(msg, HOTSPOT_TS_OPT_MSG_TYPE, &type, 1);
    if (!before)
        hotspot_ts_dhcp_opt(msg, HOTSPOT_TS_OPT_AGENT, evil, sizeof(evil));
    hotspot_ts_dhcp_opt(msg, HOTSPOT_TS_OPT_HOST_NAME, host, strlen(host));
    hotspot_ts_dhcp_end(msg);
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    const char        *place;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    hotspot_ts_dhcp    res;
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_string          why = TE_STRING_INIT;
    bool               before;
    bool               padded;
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(place);
    before = strcmp(place, "after") != 0;
    padded = strcmp(place, "padded") == 0;
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));
    make_msg(&msg, before, padded);

    TEST_STEP("Known-bad control: the Discover to a port with no hook");
    CHECK_RC(hotspot_ts_control_send(&ctx, &flow, &msg, &got));
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    if (hotspot_ts_dhcp_agent_is_snooper(&res, HOTSPOT_TS_CL_MAC, &why))
        TEST_FAIL("the check took the client's option 82 for the "
                  "snooper's");
    RING("control: %s", te_string_value(&why));
    te_string_reset(&why);

    TEST_STEP("Send the Discover with option 82 %s option 53", place);
    send_rc = hotspot_ts_client_send(&ctx, &flow, &msg, &got);
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
    {
        hotspot_ts_outcome_get(&ctx, 0, &out);
        hotspot_ts_outcome_verdict(&out);
        TEST_VERDICT("the Discover did not pass the snooper");
    }
    CHECK_RC(send_rc);
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 500, &seen);
    if (seen.n == 0)
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "handle the Discover");
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    hotspot_ts_dhcp_log("relayed Discover", &res);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (!hotspot_ts_dhcp_agent_is_snooper(&res, HOTSPOT_TS_CL_MAC, &why))
        TEST_VERDICT("relayed Discover: %s", te_string_value(&why));
    TEST_SUCCESS;

cleanup:
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
