/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Relay: the IP header of a packet the snooper changed
 *
 * When the snooper adds or removes option 82 it writes the new total
 * length into the IP header. Unless the build defines __686__, it writes
 * it in host byte order. A host that gets the packet over the wire reads
 * the field in network order (RFC 791) and drops a packet whose total
 * length is not its length. The gateway here delivers the packet to
 * itself (decision D-1), where nothing checks the field again, so a raw
 * socket of the gateway reads the header as the snooper left it.
 *
 * Known-bad controls: a header with a swapped length must fail the
 * check; the same message to a port with no hook must pass it.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "relay/ip_length"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

#define RAW_MS  3000

/* The packet of a raw socket: IP header, UDP header, payload. */
static bool
ip_len_ok(const uint8_t *p, size_t len, unsigned int *tot)
{
    *tot = (p[2] << 8) | p[3];
    return *tot == len;
}

static uint16_t
udp_dport(const uint8_t *p, size_t len)
{
    size_t ihl = (p[0] & 0x0f) * 4;

    if (len < ihl + 8)
        return 0;
    return (p[ihl + 2] << 8) | p[ihl + 3];
}

/* The first packet to @p port that the raw socket sees. */
static void
raw_take(hotspot_ts_ctx *ctx, int raw, uint16_t port, te_dbuf *pkt)
{
    int i;

    for (i = 0; i < 16; i++)
    {
        te_errno send_rc = hotspot_ts_recv(ctx, HOTSPOT_TS_SIDE_GW, raw, RAW_MS,
                                      pkt);

        if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
            TEST_VERDICT("no packet to port %u on the raw socket", port);
        CHECK_RC(send_rc);
        if (pkt->len >= 28 && udp_dport(pkt->ptr, pkt->len) == port)
            return;
    }
    TEST_FAIL("no packet to port %u among those of the raw socket", port);
}

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    const char        *dir;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_dbuf            pkt = TE_DBUF_INIT(0);
    uint8_t            bad[20];
    unsigned int       tot = 0;
    bool               reply;
    int                raw;
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(dir);
    reply = strcmp(dir, "reply") == 0;
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Known-bad control: a header with the length swapped");
    memset(bad, 0, sizeof(bad));
    bad[0] = 0x45;
    bad[2] = 20;    /* 20 in host order on a little-endian host */
    if (ip_len_ok(bad, sizeof(bad), &tot))
        TEST_FAIL("the check took a swapped length for a good one");

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));
    raw = hotspot_ts_raw_udp(&ctx);

    TEST_STEP("Control: a Discover to a port with no hook");
    hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_DISCOVER, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_end(&msg);
    CHECK_RC(hotspot_ts_control_send(&ctx, &flow, &msg, &got));
    raw_take(&ctx, raw, HOTSPOT_TS_PORT_UNHOOKED, &pkt);
    if (!ip_len_ok(pkt.ptr, pkt.len, &tot))
        TEST_FAIL("control: total length %u of a packet of %zu bytes that "
                  "nothing changed", tot, pkt.len);

    if (reply)
    {
        TEST_STEP("An Offer with option 82 from the server");
        hotspot_ts_dhcp_base(&msg, HOTSPOT_TS_OFFER, HOTSPOT_TS_CL_MAC,
                             "10.20.20.20");
        hotspot_ts_dhcp_agent(&msg, HOTSPOT_TS_CIRCUIT, HOTSPOT_TS_CL_MAC);
        hotspot_ts_dhcp_end(&msg);
        send_rc = hotspot_ts_server_send(&ctx, &flow, &msg, &got);
    }
    else
    {
        TEST_STEP("A Discover from the client");
        send_rc = hotspot_ts_client_send(&ctx, &flow, &msg, &got);
    }
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("the message did not pass the snooper");
    CHECK_RC(send_rc);
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 500, &seen);
    if (seen.n == 0)
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "handle the message");
    raw_take(&ctx, raw, reply ? 68 : 67, &pkt);
    RING("the raw socket got %zu bytes, %zu of them UDP payload; header "
         "bytes 2-3: %02x %02x", pkt.len, got.len, pkt.ptr[2], pkt.ptr[3]);
    if (got.len == msg.len)
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "change the message");
    hotspot_ts_outcome_get(&ctx, 0, &out);
    hotspot_ts_outcome_verdict(&out);
    if (!ip_len_ok(pkt.ptr, pkt.len, &tot))
    {
        TEST_ARTIFACT("IP total length %u (0x%04x) in a packet of %zu "
                      "bytes", tot, tot, pkt.len);
        TEST_VERDICT("the IP total length of the changed packet is not its "
                     "length");
    }
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&pkt);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
