/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Relay: a burst of datagrams from one client
 *
 * dhcp_snooper_init() reads the NFQUEUE socket until recv() fails and then
 * calls exit(), which ends the whole process (findings-intake F-10). When
 * the client sends faster than the snooper handles packets, the socket
 * fills up, the kernel drops packets and recv() fails with ENOBUFS. The
 * client sends short datagrams to port 67 as fast as it can. The snooper
 * must keep running and relay the next Discover with its option 82.
 *
 * Known-bad control: the user_dropped counter of the queue must grow
 * during the burst, or the burst never filled the socket and the test
 * proves nothing.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "relay/burst"

#include "te_config.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "tapi_test.h"
#include "te_sleep.h"
#include "hotspot_ts.h"

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    unsigned int       seconds;
    unsigned int       size;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_dhcp    res;
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_string          why = TE_STRING_INIT;
    unsigned long      drop0 = 0;
    unsigned long      drop1 = 0;
    uint64_t           sent = 0;
    bool               bound;
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(seconds);
    TEST_GET_UINT_PARAM(size);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));
    CHECK_RC(hotspot_ts_queue_drops(&ctx, HOTSPOT_TS_QUEUE, &bound,
                                    &drop0));
    if (!bound)
        TEST_FAIL("the snooper holds no queue %u", HOTSPOT_TS_QUEUE);

    TEST_STEP("Send datagrams of %u bytes to port 67 for %u s", size,
              seconds);
    CHECK_RC(hotspot_ts_burst(&ctx, HOTSPOT_TS_GW_IP, 67, size, seconds,
                              &sent));
    te_motivated_msleep(1000, "let the snooper take what is queued");
    hotspot_ts_drain(&ctx, HOTSPOT_TS_SIDE_GW, flow.gw67);

    TEST_STEP("Check the snooper and the drops of the queue");
    hotspot_ts_outcome_get(&ctx, 0, &out);
    CHECK_RC(hotspot_ts_queue_drops(&ctx, HOTSPOT_TS_QUEUE, &bound,
                                    &drop1));
    TEST_ARTIFACT("%" PRIu64 " bytes sent; queue %s, user_dropped %lu "
                  "before, %lu after; snooper %s", sent,
                  bound ? "bound" : "unbound", drop0, drop1,
                  out.running ? "running" : "ended");
    hotspot_ts_outcome_verdict(&out);
    if (drop1 <= drop0)
        TEST_VERDICT("trace.target-not-reached: the kernel dropped no "
                     "packet of the queue");

    TEST_STEP("Send a Discover after the burst");
    hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_DISCOVER, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_end(&msg);
    send_rc = hotspot_ts_client_send(&ctx, &flow, &msg, &got);
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("after the burst the Discover did not pass the snooper");
    CHECK_RC(send_rc);
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    hotspot_ts_dhcp_log("relayed Discover", &res);
    if (!hotspot_ts_dhcp_agent_is_snooper(&res, HOTSPOT_TS_CL_MAC, &why))
        TEST_VERDICT("after the burst, relayed Discover: %s",
                     te_string_value(&why));
    TEST_SUCCESS;

cleanup:
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
