/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Relay: a whole DHCP exchange through the snooper
 *
 * The typical use and the positive control of the suite. The client sends
 * a Discover and a Request to port 67 of the gateway; the snooper must
 * pass each with its own option 82: the circuit ID of the SSID and the
 * MAC address of the client as the remote ID (RFC 3046). The server
 * answers with an Offer and an Ack to port 68 that echo option 82; the
 * snooper must pass each with option 82 removed and the rest intact.
 *
 * Known-bad control: the same Discover to a port the hook does not take
 * arrives with no option 82, and the check must say so.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "relay/exchange"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

#define YIADDR "10.20.20.20"

/* A client message through the hook: whole, with the option 82 of the
 * snooper. */
static void
client_step(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow, uint8_t type,
            const char *name)
{
    te_dbuf         msg = TE_DBUF_INIT(0);
    te_dbuf         got = TE_DBUF_INIT(0);
    te_string       why = TE_STRING_INIT;
    hotspot_ts_dhcp res;
    te_errno        rc;

    hotspot_ts_dhcp_base(&msg, type, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_end(&msg);
    rc = hotspot_ts_client_send(ctx, flow, &msg, &got);
    if (TE_RC_GET_ERROR(rc) == TE_ETIMEDOUT)
        TEST_VERDICT("the %s did not pass the snooper", name);
    CHECK_RC(rc);
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    hotspot_ts_dhcp_log(name, &res);
    if (!hotspot_ts_dhcp_relayed_ok(&res, type, HOTSPOT_TS_CL_MAC, &why))
        TEST_VERDICT("relayed %s: %s", name, te_string_value(&why));
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
}

/* A server reply with option 82 through the hook: whole, without it. */
static void
server_step(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow, uint8_t type,
            const char *name)
{
    te_dbuf         msg = TE_DBUF_INIT(0);
    te_dbuf         got = TE_DBUF_INIT(0);
    te_string       why = TE_STRING_INIT;
    hotspot_ts_dhcp res;
    te_errno        rc;

    hotspot_ts_dhcp_base(&msg, type, HOTSPOT_TS_CL_MAC, YIADDR);
    hotspot_ts_dhcp_agent(&msg, HOTSPOT_TS_CIRCUIT, HOTSPOT_TS_CL_MAC);
    hotspot_ts_dhcp_end(&msg);
    rc = hotspot_ts_server_send(ctx, flow, &msg, &got);
    if (TE_RC_GET_ERROR(rc) == TE_ETIMEDOUT)
        TEST_VERDICT("the %s did not pass the snooper", name);
    CHECK_RC(rc);
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    hotspot_ts_dhcp_log(name, &res);
    if (!hotspot_ts_dhcp_reply_ok(&res, type, &why))
        TEST_VERDICT("relayed %s: %s", name, te_string_value(&why));
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    hotspot_ts_dhcp    res;
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_string          why = TE_STRING_INIT;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));

    TEST_STEP("Known-bad control: a Discover to a port with no hook");
    hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_DISCOVER, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_end(&msg);
    CHECK_RC(hotspot_ts_control_send(&ctx, &flow, &msg, &got));
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    if (hotspot_ts_dhcp_relayed_ok(&res, HOTSPOT_TS_DISCOVER,
                                   HOTSPOT_TS_CL_MAC, &why))
        TEST_FAIL("the check found the option 82 of the snooper in a "
                  "message the snooper never saw");
    RING("control: %s", te_string_value(&why));

    TEST_STEP("Discover, Offer, Request, Ack");
    client_step(&ctx, &flow, HOTSPOT_TS_DISCOVER, "Discover");
    server_step(&ctx, &flow, HOTSPOT_TS_OFFER, "Offer");
    client_step(&ctx, &flow, HOTSPOT_TS_REQUEST, "Request");
    server_step(&ctx, &flow, HOTSPOT_TS_ACK, "Ack");

    TEST_STEP("Check that the snooper handled each message");
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 500, &seen);
    if (seen.n < 4)
        TEST_VERDICT("trace.target-not-reached: the snooper handled %s of "
                     "the 4 messages", seen.n == 0 ? "none" : "some");
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_REMOVE, 100, &seen);
    if (seen.n < 2)
        TEST_VERDICT("trace.target-not-reached: the snooper did not walk "
                     "the options of both replies");

    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    TEST_SUCCESS;

cleanup:
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
