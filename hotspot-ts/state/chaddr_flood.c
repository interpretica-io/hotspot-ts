/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief State: one client, many chaddr values
 *
 * The snooper keeps a DHCP state for every address it finds in the chaddr
 * field and removes one only when a later message for the same address
 * comes (findings-intake F-6). The client sends Discovers each with
 * another invented address, the count of the iteration. The snooper must
 * not keep a state for an address that sent nothing: one client must not
 * grow the memory of the gateway. The count of states (the lab driver
 * walks the list, decision D-12) and the resident set of the snooper go to
 * the log and to charts.
 *
 * Known-bad control: a Discover with the client's own address must give
 * one state, or the count proves nothing.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "state/chaddr_flood"

#include "te_config.h"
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
    unsigned int       count;
    hotspot_ts_ctx     ctx;
    hotspot_ts_outcome out;
    hotspot_ts_gw_opt  opt = { .log_level = 1 };
    te_dbuf            msg = TE_DBUF_INIT(0);
    unsigned int       states0 = 0;
    unsigned int       states1 = 0;
    unsigned int       rss0 = 0;
    unsigned int       rss1 = 0;
    unsigned int       hwm = 0;
    unsigned int       i;
    char               mac[32];
    int                s;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(count);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s, debug lines off",
              hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, &opt));
    s = hotspot_ts_udp(&ctx, HOTSPOT_TS_SIDE_CL, 68);

    TEST_STEP("Known-bad control: a Discover with the client's address");
    hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_DISCOVER, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_end(&msg);
    CHECK_RC(hotspot_ts_send(&ctx, HOTSPOT_TS_SIDE_CL, s, HOTSPOT_TS_GW_IP,
                             67, msg.ptr, msg.len));
    te_motivated_msleep(500, "let the snooper take the Discover");
    CHECK_RC(hotspot_ts_states(&ctx, &states0));
    if (states0 != 1)
        TEST_FAIL("control: %u client states after one Discover", states0);
    CHECK_RC(hotspot_ts_snooper_mem(&ctx, &rss0, &hwm));

    TEST_STEP("Send %u Discovers, each with another chaddr", count);
    for (i = 0; i < count; i++)
    {
        te_snprintf(mac, sizeof(mac), "02:00:00:dd:%02x:%02x",
                    (i >> 8) & 0xff, i & 0xff);
        hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_DISCOVER, mac, NULL);
        hotspot_ts_dhcp_end(&msg);
        ctx.cl_net->silent = true;
        CHECK_RC(hotspot_ts_send(&ctx, HOTSPOT_TS_SIDE_CL, s,
                                 HOTSPOT_TS_GW_IP, 67, msg.ptr, msg.len));
        /* Keep below the rate that fills the queue socket (F-10). */
        if (i % 100 == 99)
            te_msleep(20);
    }
    te_motivated_msleep(2000, "let the snooper take the Discovers");

    TEST_STEP("Count the states and read the memory of the snooper");
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    CHECK_RC(hotspot_ts_states(&ctx, &states1));
    CHECK_RC(hotspot_ts_snooper_mem(&ctx, &rss1, &hwm));
    TEST_ARTIFACT("client states: %u before, %u after %u Discovers; "
                  "resident set %u KiB before, %u KiB after (peak %u KiB)",
                  states0, states1, count, rss0, rss1, hwm);
    hotspot_ts_chart("hotspot-state", "client_states",
                     "Client states after the Discovers", states1);
    hotspot_ts_chart("hotspot-state", "rss_growth_kb",
                     "Growth of the resident set of the snooper, KiB",
                     (double)rss1 - (double)rss0);
    if (states1 > states0)
        TEST_VERDICT("the snooper keeps a client state for each address a "
                     "client wrote into chaddr");
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
