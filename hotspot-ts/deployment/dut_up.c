/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the snooper up as the gateway runs it
 *
 * Start the lab as every other test does: the gateway container with the
 * NFQUEUE rule of service_gre.sh, rtrouted and the snooper, the client
 * and the server containers on the lab network (decisions D-1, D-2).
 * Check that the snooper bound its queue, that the lab driver registered
 * the event on rbus, that a subscriber in the place of OneWifi gets the
 * subscription through, that each container has the address the tests
 * use, and that the snooper still runs with no sanitizer report after a
 * pause. The resident set of the snooper goes to a chart.
 *
 * Known-bad control: a subscription to an event nobody provides must
 * fail, or the check of the subscription proves nothing.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/dut_up"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "te_sleep.h"
#include "te_str.h"
#include "hotspot_ts.h"

#define BOGUS_EVENT "Device.X_HOTSPOT_TS.NoSuchEvent"

static void
check_ip(tapi_container *c, const char *name, const char *want)
{
    te_string v = TE_STRING_INIT;
    char      ip[64];

    CHECK_RC(tapi_container_inspect(c,
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                30000, &v));
    te_strlcpy(ip, te_string_value(&v), sizeof(ip));
    ip[strcspn(ip, " \r\n")] = '\0';
    te_string_free(&v);
    if (strcmp(ip, want) != 0)
        TEST_VERDICT("container %s has address %s, not %s", name, ip, want);
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    hotspot_ts_ctx     ctx;
    hotspot_ts_outcome out;
    unsigned int       rss = 0;
    unsigned int       hwm = 0;
    int                handle = -1;
    int                sub_rc = 0;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));

    TEST_STEP("Check the addresses of the containers");
    check_ip(ctx.gw, HOTSPOT_TS_GW, HOTSPOT_TS_GW_IP);
    check_ip(ctx.cl, HOTSPOT_TS_CL, HOTSPOT_TS_CL_IP);
    check_ip(ctx.srvc, HOTSPOT_TS_SRV, HOTSPOT_TS_SRV_IP);

    TEST_STEP("Subscribe to the event of the snooper as OneWifi does");
    CHECK_RC(hotspot_ts_bus_subscribe(&ctx));

    TEST_STEP("Known-bad control: subscribe to an event nobody provides");
    CHECK_RC(rpc_hotspot_bus_sub_start(ctx.bus, ctx.gw_pid, BOGUS_EVENT,
                                       "hotspot-ts-control", &handle,
                                       &sub_rc));
    CHECK_RC(rpc_hotspot_bus_sub_stop(ctx.bus, handle));
    if (sub_rc == 0)
        TEST_FAIL("rbus took a subscription to %s: the check of the "
                  "subscription proves nothing", BOGUS_EVENT);
    RING("the subscription to %s failed with %d, as it must", BOGUS_EVENT,
         sub_rc);

    TEST_STEP("Check that the snooper runs clean after a pause");
    te_motivated_msleep(2000, "let the snooper settle");
    CHECK_RC(hotspot_ts_snooper_mem(&ctx, &rss, &hwm));
    RING("snooper resident set %u KiB, peak %u KiB", rss, hwm);
    hotspot_ts_chart("hotspot-deployment", "snooper_rss_kb",
                     "Resident set of the snooper at start, KiB", rss);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    TEST_SUCCESS;

cleanup:
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
