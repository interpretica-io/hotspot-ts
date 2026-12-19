/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Options: UDP packets to port 67 too short for a DHCP message
 *
 * The handler of the snooper reads the client MAC address at offsets
 * 56..61 of each packet and the message type at offset 270, whatever the
 * length of the packet (findings-intake F-5). A packet shorter than that
 * gets the bytes an earlier packet left in the receive buffer. The client
 * first sends a whole Discover, then a UDP packet of the IP length of the
 * iteration with a payload of 0x5A bytes. A packet that is no DHCP
 * message must pass as it was sent: the snooper has nothing to add to it.
 *
 * Known-bad control: the Discover before it passes changed (the snooper
 * added its option 82), and the comparison must see that.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "options/short_packet"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

#define HDRS    28

static bool
same(const te_dbuf *a, const te_dbuf *b)
{
    return a->len == b->len && (a->len == 0 ||
                                memcmp(a->ptr, b->ptr, a->len) == 0);
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    unsigned int       ip_len;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    te_dbuf            primer = TE_DBUF_INIT(0);
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(ip_len);
    if (ip_len < HDRS)
        TEST_FAIL("an IP length below %d has no UDP header", HDRS);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    hotspot_ts_dhcp_base(&primer, HOTSPOT_TS_DISCOVER, HOTSPOT_TS_CL_MAC,
                         NULL);
    hotspot_ts_dhcp_end(&primer);
    hotspot_ts_dhcp_fill(&msg, 0x5a, ip_len - HDRS);

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));

    TEST_STEP("Send a whole Discover first");
    send_rc = hotspot_ts_client_send(&ctx, &flow, &primer, &got);
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("the Discover before the short packet did not pass");
    CHECK_RC(send_rc);

    TEST_STEP("Known-bad control: the Discover passed changed");
    if (same(&got, &primer))
        TEST_FAIL("the comparison does not see the option 82 the snooper "
                  "added");

    TEST_STEP("Send a UDP packet of IP length %u", ip_len);
    send_rc = hotspot_ts_client_send(&ctx, &flow, &msg, &got);
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 500, &seen);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (seen.n < 2)
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "handle the short packet");
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("the short packet did not pass the snooper");
    CHECK_RC(send_rc);
    if (!same(&got, &msg))
    {
        TEST_ARTIFACT("sent %zu bytes of UDP payload, %zu passed",
                      msg.len, got.len);
        if (got.len > msg.len)
            TEST_VERDICT("the short packet passed longer, with bytes the "
                         "client did not send");
        TEST_VERDICT("the short packet passed changed");
    }
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    te_dbuf_free(&primer);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
