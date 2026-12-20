/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief State: a forged reply for a client whose timer runs
 *
 * The snooper checks the 3-second timer of a client state on every message
 * for that chaddr, and an expired timer before an Ack publishes
 * RejectAssociatedClient (findings-intake F-3). A message of type Offer or
 * Ack, or of a type the snooper does not know, carries no proof of who
 * sent it. The client sends its own Discover, waits 3.5 s and then sends
 * such a message with its own chaddr from the client side. Only a message
 * of the client itself may let its timer expire, so the forged message
 * must raise no event.
 *
 * Known-bad control: a Discover of the client after the forged message
 * must raise the event for the stalled DHCP on every build, or the timer
 * and the subscriber prove nothing.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "state/reply_spoof"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "te_sleep.h"
#include "hotspot_ts.h"

#define WAIT_MS     3500
#define EVENT_MS    2000
/* A DHCP message type the snooper does not handle (RFC 6926 LEASEQUERYDONE). */
#define TYPE_OTHER  13

static void
send_msg(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow, uint8_t type)
{
    te_dbuf msg = TE_DBUF_INIT(0);
    te_dbuf got = TE_DBUF_INIT(0);

    hotspot_ts_dhcp_base(&msg, type, HOTSPOT_TS_CL_MAC, NULL);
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
    const char        *type;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    te_string          ev1 = TE_STRING_INIT;
    te_string          ev2 = TE_STRING_INIT;
    char               self_ev[64];
    unsigned int       n1 = 0;
    unsigned int       n2 = 0;
    uint8_t            t;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(type);
    if (strcmp(type, "offer") == 0)
        t = HOTSPOT_TS_OFFER;
    else if (strcmp(type, "ack") == 0)
        t = HOTSPOT_TS_ACK;
    else if (strcmp(type, "other") == 0)
        t = TYPE_OTHER;
    else
        TEST_FAIL("unknown type '%s'", type);
    te_snprintf(self_ev, sizeof(self_ev), "%s_%d;", HOTSPOT_TS_CL_MAC,
                HOTSPOT_TS_VAP_INDEX);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s and subscribe as OneWifi",
              hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));
    CHECK_RC(hotspot_ts_bus_subscribe(&ctx));
    CHECK_RC(hotspot_ts_assoc(&ctx, HOTSPOT_TS_CL_MAC));

    TEST_STEP("The client sends its Discover and the timer runs out");
    send_msg(&ctx, &flow, HOTSPOT_TS_DISCOVER);
    te_motivated_msleep(WAIT_MS, "let the timer of the snooper run out");

    TEST_STEP("A message of type %s with the client's chaddr", type);
    send_msg(&ctx, &flow, t);
    CHECK_RC(hotspot_ts_bus_events(&ctx, EVENT_MS, &ev1, &n1));
    TEST_ARTIFACT("after the %s: %u events: %s", type, n1,
                  te_string_value(&ev1));

    TEST_STEP("Known-bad control: a Discover of the client");
    send_msg(&ctx, &flow, HOTSPOT_TS_DISCOVER);
    CHECK_RC(hotspot_ts_bus_events(&ctx, EVENT_MS, &ev2, &n2));
    TEST_ARTIFACT("after the Discover: %u events: %s", n2,
                  te_string_value(&ev2));

    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 500, &seen);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (seen.n < 3)
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "handle every message");
    if (strstr(te_string_value(&ev1), self_ev) == NULL &&
        strstr(te_string_value(&ev2), self_ev) == NULL)
        TEST_FAIL("control: no event for the client's stalled DHCP: the "
                  "subscriber or the timer does not work");
    if (strstr(te_string_value(&ev1), self_ev) != NULL)
        TEST_VERDICT("a message the client cannot prove it sent let the "
                     "timer of a client state expire");
    TEST_SUCCESS;

cleanup:
    te_string_free(&ev1);
    te_string_free(&ev2);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
