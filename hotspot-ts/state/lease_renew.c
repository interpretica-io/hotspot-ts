/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief State: a client that got its lease and renews it
 *
 * The snooper closes the DHCP state of a client only when the Ack gives
 * the address 172.20.20.20; with any other address the timer of the
 * Discover keeps running, and the next message of the client 3 s or more
 * later makes the snooper publish RejectAssociatedClient for it
 * (findings-intake F-9). The client runs a whole exchange with the server
 * (Discover, Offer, Request, Ack with the address of the iteration), then
 * renews 3.5 s later with a Request. A client that got its lease must not
 * be disconnected when it renews.
 *
 * Known-bad control: the Discover of an exchange the server never answers
 * is followed by a Discover 3.5 s later, and the event for the client
 * must come, or the absence of the event proves nothing.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "state/lease_renew"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "te_sleep.h"
#include "hotspot_ts.h"

#define WAIT_MS     3500
#define EVENT_MS    3000

static void
client(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow, uint8_t type)
{
    te_dbuf msg = TE_DBUF_INIT(0);
    te_dbuf got = TE_DBUF_INIT(0);

    hotspot_ts_dhcp_base(&msg, type, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_end(&msg);
    if (hotspot_ts_client_send(ctx, flow, &msg, &got) != 0)
        TEST_VERDICT("a client message did not pass the snooper");
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
}

static void
server(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow, uint8_t type,
       const char *yiaddr)
{
    te_dbuf msg = TE_DBUF_INIT(0);
    te_dbuf got = TE_DBUF_INIT(0);

    hotspot_ts_dhcp_base(&msg, type, HOTSPOT_TS_CL_MAC, yiaddr);
    hotspot_ts_dhcp_agent(&msg, HOTSPOT_TS_CIRCUIT, HOTSPOT_TS_CL_MAC);
    hotspot_ts_dhcp_end(&msg);
    if (hotspot_ts_server_send(ctx, flow, &msg, &got) != 0)
        TEST_VERDICT("a server reply did not pass the snooper");
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    const char        *yiaddr;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    te_string          events = TE_STRING_INIT;
    char               self_ev[64];
    unsigned int       n = 0;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(yiaddr);
    te_snprintf(self_ev, sizeof(self_ev), "%s_%d;", HOTSPOT_TS_CL_MAC,
                HOTSPOT_TS_VAP_INDEX);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s and subscribe as OneWifi",
              hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));
    CHECK_RC(hotspot_ts_bus_subscribe(&ctx));
    CHECK_RC(hotspot_ts_assoc(&ctx, HOTSPOT_TS_CL_MAC));

    TEST_STEP("Known-bad control: a Discover nobody answers, and another "
              "%d ms later", WAIT_MS);
    client(&ctx, &flow, HOTSPOT_TS_DISCOVER);
    te_motivated_msleep(WAIT_MS, "let the timer of the snooper run out");
    client(&ctx, &flow, HOTSPOT_TS_DISCOVER);
    CHECK_RC(hotspot_ts_bus_events(&ctx, EVENT_MS, &events, &n));
    if (strstr(te_string_value(&events), self_ev) == NULL)
        TEST_FAIL("control: no event for a stalled DHCP exchange");
    te_string_reset(&events);

    TEST_STEP("A whole exchange with the address %s", yiaddr);
    /* the control's state went with its event: this Discover starts a
     * new one */
    client(&ctx, &flow, HOTSPOT_TS_DISCOVER);
    server(&ctx, &flow, HOTSPOT_TS_OFFER, yiaddr);
    client(&ctx, &flow, HOTSPOT_TS_REQUEST);
    server(&ctx, &flow, HOTSPOT_TS_ACK, yiaddr);

    TEST_STEP("Renew %d ms later", WAIT_MS);
    te_motivated_msleep(WAIT_MS, "a renewal comes later than 3 s");
    client(&ctx, &flow, HOTSPOT_TS_REQUEST);
    CHECK_RC(hotspot_ts_bus_events(&ctx, EVENT_MS, &events, &n));
    TEST_ARTIFACT("%u events after the renewal: %s", n,
                  te_string_value(&events));
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (strstr(te_string_value(&events), self_ev) != NULL)
        TEST_VERDICT("the snooper asked OneWifi to disconnect a client "
                     "that got its lease");
    TEST_SUCCESS;

cleanup:
    te_string_free(&events);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
