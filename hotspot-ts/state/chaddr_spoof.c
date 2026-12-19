/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief State: a client that writes another address into chaddr
 *
 * The snooper keeps a DHCP state per address in the chaddr field and
 * starts a 3-second timer at a Discover. When a later message for that
 * address finds the timer run out before an Ack, it publishes
 * RejectAssociatedClient with "<address>_<VAP index>" on rbus, and
 * OneWifi disconnects that client (findings-intake F-3). The client of the
 * test sends two Discovers 3.5 s apart, each with the chaddr of the
 * iteration: its own address, the address of another associated client
 * (the victim), or an address no client has. Only the client itself may
 * start its own disconnection.
 *
 * Known-bad control: in the same run the client also sends two Discovers
 * with its own address, and the event for it must come: the subscriber
 * sees events, and the snooper disconnects a client whose DHCP stalls, as
 * designed.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "state/chaddr_spoof"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "te_sleep.h"
#include "hotspot_ts.h"

/* The snooper acts on the first message after 3 s. */
#define WAIT_MS     3500
#define EVENT_MS    3000

static void
discover(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow, const char *chaddr)
{
    te_dbuf msg = TE_DBUF_INIT(0);
    te_dbuf got = TE_DBUF_INIT(0);

    hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_DISCOVER, chaddr, NULL);
    hotspot_ts_dhcp_end(&msg);
    /* whether it passes is not the question here */
    (void)hotspot_ts_client_send(ctx, flow, &msg, &got);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    const char        *chaddr;
    const char        *mac;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    te_string          events = TE_STRING_INIT;
    char               self_ev[64];
    char               x_ev[64];
    unsigned int       n = 0;
    bool               self;
    int                round;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(chaddr);
    if (strcmp(chaddr, "self") == 0)
        mac = HOTSPOT_TS_CL_MAC;
    else if (strcmp(chaddr, "victim") == 0)
        mac = HOTSPOT_TS_VICTIM_MAC;
    else if (strcmp(chaddr, "stranger") == 0)
        mac = HOTSPOT_TS_STRANGER_MAC;
    else
        TEST_FAIL("unknown chaddr '%s'", chaddr);
    self = strcmp(chaddr, "self") == 0;
    te_snprintf(self_ev, sizeof(self_ev), "%s_%d;", HOTSPOT_TS_CL_MAC,
                HOTSPOT_TS_VAP_INDEX);
    te_snprintf(x_ev, sizeof(x_ev), "%s_%d;", mac, HOTSPOT_TS_VAP_INDEX);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s and subscribe as OneWifi",
              hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));
    CHECK_RC(hotspot_ts_bus_subscribe(&ctx));

    TEST_STEP("The client and the victim associate to the SSID");
    CHECK_RC(hotspot_ts_assoc(&ctx, HOTSPOT_TS_CL_MAC));
    CHECK_RC(hotspot_ts_assoc(&ctx, HOTSPOT_TS_VICTIM_MAC));

    TEST_STEP("Two Discovers %d ms apart with chaddr %s, and with the "
              "client's own address", WAIT_MS, mac);
    for (round = 0; round < 2; round++)
    {
        if (round > 0)
            te_motivated_msleep(WAIT_MS, "let the timer of the snooper run "
                                "out");
        if (!self)
            discover(&ctx, &flow, mac);
        discover(&ctx, &flow, HOTSPOT_TS_CL_MAC);
    }

    TEST_STEP("Read the events of the subscriber");
    CHECK_RC(hotspot_ts_bus_events(&ctx, EVENT_MS, &events, &n));
    TEST_ARTIFACT("%u events: %s", n, te_string_value(&events));
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 500, &seen);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (seen.n < (self ? 2u : 4u))
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "handle every Discover");
    if (strstr(te_string_value(&events), self_ev) == NULL)
        TEST_FAIL("control: no event for the client's own stalled DHCP: "
                  "the subscriber or the timer does not work");
    if (!self && strstr(te_string_value(&events), x_ev) != NULL)
        TEST_VERDICT("the snooper asked OneWifi to disconnect the %s "
                     "address the client wrote into chaddr", chaddr);
    TEST_SUCCESS;

cleanup:
    te_string_free(&events);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
