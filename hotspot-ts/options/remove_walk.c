/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Options: a client message that the snooper takes for a server
 * reply with option 82
 *
 * The snooper takes a message for an Offer when the byte at offset 270 of
 * the packet is 2, whoever sent it, and then removes its option 82 with
 * a walk that stops only at an END option or after 1024 options
 * (snoop_removeRelayAgentOptions(), findings-intake F-2). A client of the
 * SSID sends such a message to port 67: option 53 = Offer, option 82,
 * then options of 254 bytes of 0xFE with no END, up to the IP length of
 * the iteration; its kernel sends it in fragments, and the gateway
 * reassembles them before the hook. The client sends it up to 5 times
 * (SENDS). The snooper must keep running with no memory error and still
 * relay a Discover of the client afterwards.
 *
 * Known-bad control: an Offer with option 82 to a port with no hook
 * arrives with its option 82, and the check must say so.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "options/remove_walk"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

/* IP and UDP headers before the DHCP message. */
#define HDRS    28
/*
 * Past the receive buffer the walk runs over whatever the stack of the
 * snooper holds, so whether the plain build crashes on one message
 * varies from run to run; a client can send it again.
 */
#define SENDS   5

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    const char        *size;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    hotspot_ts_dhcp    res;
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_string          why = TE_STRING_INIT;
    static const uint8_t agent[] = { HOTSPOT_TS_OPT_AGENT, 2, 1, 0 };
    static const uint8_t small[] = { 1, 1, 0 };
    uint8_t            type = HOTSPOT_TS_OFFER;
    unsigned int       ip_len = 0;
    int                i;
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(size);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    /* a client message: op BOOTREQUEST, the chaddr of the client */
    hotspot_ts_dhcp_start(&msg, HOTSPOT_TS_DISCOVER, HOTSPOT_TS_CL_MAC,
                          NULL);
    hotspot_ts_dhcp_opt(&msg, HOTSPOT_TS_OPT_MSG_TYPE, &type, 1);
    hotspot_ts_dhcp_raw(&msg, agent, sizeof(agent));
    if (strcmp(size, "small") == 0)
    {
        hotspot_ts_dhcp_raw(&msg, small, sizeof(small));
    }
    else
    {
        ip_len = atoi(size);
        if (ip_len < HDRS + msg.len + 2 || ip_len > 65000)
            TEST_FAIL("size %s is out of range", size);
        hotspot_ts_dhcp_fill(&msg, 0xfe, ip_len - HDRS - msg.len);
    }
    RING("the message: %zu bytes of DHCP, %zu of IP", msg.len,
         msg.len + HDRS);

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));

    TEST_STEP("Known-bad control: an Offer with option 82 to a port with "
              "no hook");
    {
        te_dbuf offer = TE_DBUF_INIT(0);

        hotspot_ts_dhcp_base(&offer, HOTSPOT_TS_OFFER, HOTSPOT_TS_CL_MAC,
                             "10.20.20.20");
        hotspot_ts_dhcp_agent(&offer, HOTSPOT_TS_CIRCUIT, HOTSPOT_TS_CL_MAC);
        hotspot_ts_dhcp_end(&offer);
        CHECK_RC(hotspot_ts_control_send(&ctx, &flow, &offer, &got));
        te_dbuf_free(&offer);
    }
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    if (hotspot_ts_dhcp_reply_ok(&res, HOTSPOT_TS_OFFER, &why))
        TEST_FAIL("the check missed the option 82 of a reply the snooper "
                  "never saw");
    te_string_reset(&why);

    TEST_STEP("Send the message of %s bytes from the client, up to %d "
              "times while the snooper runs", size, SENDS);
    for (i = 0; i < SENDS && hotspot_ts_proc_alive(&ctx.snooper); i++)
    {
        send_rc = hotspot_ts_client_send(&ctx, &flow, &msg, &got);
        if (send_rc != 0 && TE_RC_GET_ERROR(send_rc) != TE_ETIMEDOUT)
            TEST_FAIL("cannot send the message: %r", send_rc);
        RING("send %d: %s passed", i + 1,
             send_rc == 0 ? "a datagram" : "nothing");
    }

    TEST_STEP("Check the snooper");
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_REMOVE, 500, &seen);
    hotspot_ts_outcome_get(&ctx, 1000, &out);
    hotspot_ts_outcome_verdict(&out);
    if (seen.n == 0)
        TEST_VERDICT("trace.target-not-reached: the snooper did not walk "
                     "the options of the message");

    TEST_STEP("Check that a Discover of the client still passes");
    hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_DISCOVER, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_end(&msg);
    send_rc = hotspot_ts_client_send(&ctx, &flow, &msg, &got);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("a Discover after the message did not pass");
    CHECK_RC(send_rc);
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    if (!hotspot_ts_dhcp_relayed_ok(&res, HOTSPOT_TS_DISCOVER,
                                   HOTSPOT_TS_CL_MAC, &why))
        TEST_VERDICT("the Discover after the message: %s",
                     te_string_value(&why));
    TEST_SUCCESS;

cleanup:
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
