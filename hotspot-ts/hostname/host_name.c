/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Hostname: the Host Name option of a Discover at every length
 *
 * snoop_addRelayAgentOptions() copies the Host Name option (12) of a
 * client into a stack buffer of 64 bytes for the client list
 * (findings-intake F-1). A client of the hotspot SSID sends this option
 * before it has an address. Whatever its length (0 to 255, RFC 2132
 * section 3.14), the snooper must keep running with no memory error,
 * pass the Discover whole with its option 82, and keep the hostname, cut
 * to what its buffer holds.
 *
 * Known-bad control: the same Discover to a port with no hook arrives
 * with no option 82, and the check must say so.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "hostname/host_name"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "hotspot_ts.h"

/* The buffer of the snooper holds 63 bytes and the terminator. */
#define HOST_KEPT   63

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    unsigned int       len;
    hotspot_ts_ctx     ctx;
    hotspot_ts_flow    flow;
    hotspot_ts_outcome out;
    hotspot_ts_seen    seen;
    hotspot_ts_seen    safec;
    hotspot_ts_seen    pkts;
    hotspot_ts_dhcp    res;
    te_dbuf            msg = TE_DBUF_INIT(0);
    te_dbuf            got = TE_DBUF_INIT(0);
    te_string          why = TE_STRING_INIT;
    char               host[256];
    char               want[HOST_KEPT + 1];
    uint8_t            type = HOTSPOT_TS_DISCOVER;
    unsigned int       i;
    te_errno           send_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(len);
    if (len > 255)
        TEST_FAIL("an option holds 255 bytes at most");
    CHECK_RC(hotspot_ts_ctx_init(&ctx, build, san));

    /* letters that say where they are: a cut shows */
    for (i = 0; i < len; i++)
        host[i] = 'a' + i % 26;
    te_snprintf(want, sizeof(want), "%.*s", (int)MIN(len, HOST_KEPT), host);
    hotspot_ts_dhcp_start(&msg, type, HOTSPOT_TS_CL_MAC, NULL);
    hotspot_ts_dhcp_opt(&msg, HOTSPOT_TS_OPT_MSG_TYPE, &type, 1);
    hotspot_ts_dhcp_opt(&msg, HOTSPOT_TS_OPT_HOST_NAME, host, len);
    hotspot_ts_dhcp_end(&msg);

    TEST_STEP("Start the lab with %s", hotspot_ts_build_name(&ctx));
    CHECK_RC(hotspot_ts_start(&ctx, NULL));
    CHECK_RC(hotspot_ts_flow_open(&ctx, &flow));

    TEST_STEP("Known-bad control: the Discover to a port with no hook");
    CHECK_RC(hotspot_ts_control_send(&ctx, &flow, &msg, &got));
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    if (hotspot_ts_dhcp_relayed_ok(&res, type, HOTSPOT_TS_CL_MAC, &why))
        TEST_FAIL("the check found the option 82 of the snooper in a "
                  "message the snooper never saw");
    if (hotspot_ts_dhcp_find(&res, HOTSPOT_TS_OPT_HOST_NAME) == NULL)
        TEST_FAIL("the parser does not find the hostname option");
    te_string_reset(&why);

    TEST_STEP("Send a Discover with a hostname of %u bytes", len);
    send_rc = hotspot_ts_client_send(&ctx, &flow, &msg, &got);
    if (send_rc != 0 && TE_RC_GET_ERROR(send_rc) != TE_ETIMEDOUT)
        TEST_FAIL("cannot send the Discover: %r", send_rc);

    TEST_STEP("Check the snooper, the hostname it kept and the relayed "
              "Discover");
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_HOST_STR, 500, &seen);
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_SAFEC, 100, &safec);
    hotspot_ts_seen_read(&ctx.snooper, HOTSPOT_TS_L_PACKET, 100, &pkts);
    hotspot_ts_outcome_get(&ctx, 0, &out);
    RING("host_str lines: %u, last '%s'; safec errors: %u '%s'", seen.n,
         seen.last, safec.n, safec.first);
    if (pkts.n == 0)
        TEST_VERDICT("trace.target-not-reached: the snooper did not "
                     "handle the Discover");
    hotspot_ts_outcome_verdict(&out);
    if (TE_RC_GET_ERROR(send_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("the Discover did not pass the snooper");
    hotspot_ts_dhcp_parse(got.ptr, got.len, &res);
    hotspot_ts_dhcp_log("relayed Discover", &res);
    if (!hotspot_ts_dhcp_relayed_ok(&res, type, HOTSPOT_TS_CL_MAC, &why))
    {
        if (safec.n > 0)
            TEST_ARTIFACT("the snooper: %s", safec.first);
        TEST_VERDICT("relayed Discover: %s", te_string_value(&why));
    }
    /* an empty hostname gives an empty line, which is no line */
    if (len == 0)
        TEST_SUCCESS;
    if (seen.n == 0)
        TEST_VERDICT("trace.target-not-reached: the snooper did not copy "
                     "the hostname");
    if (strcmp(seen.last, want) != 0)
    {
        TEST_ARTIFACT("kept '%s', sent %u bytes", seen.last, len);
        TEST_VERDICT("the snooper kept another hostname than the one sent, "
                     "cut to %d bytes", HOST_KEPT);
    }
    TEST_SUCCESS;

cleanup:
    te_string_free(&why);
    te_dbuf_free(&got);
    te_dbuf_free(&msg);
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
