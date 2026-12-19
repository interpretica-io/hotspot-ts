/** @file
 * @brief hotspot-ts suite prologue
 *
 * Check the agent topology: the IUT role (the gateway container with the
 * snooper and the subscriber), the ATT role (the client container) and
 * the SRV role (the server container) resolve to running agents, all as
 * root. Check that Docker answers on each. Remove containers an aborted
 * run left. Log the topology.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_TEST_NAME "prologue"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "hotspot_ts.h"

int
main(int argc, char **argv)
{
    hotspot_ts_ctx     ctx;
    tapi_container_opt opt = tapi_container_default_opt;
    tarpc_uid_t        iut_uid;
    tarpc_uid_t        att_uid;
    tarpc_uid_t        srv_uid;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_STEP("Resolve the agents by role");
    CHECK_RC(hotspot_ts_ctx_init(&ctx, "vuln", "plain"));

    TEST_STEP("Check who each agent runs as");
    iut_uid = rpc_geteuid(ctx.iut);
    att_uid = rpc_geteuid(ctx.att);
    srv_uid = rpc_geteuid(ctx.srv);
    TEST_ARTIFACT("topology: IUT -> %s (euid %u: container %s %s with "
                  "rtrouted, the snooper and the NFQUEUE rule; rbus "
                  "subscriber); ATT -> %s (euid %u: container %s %s %s, the "
                  "client of the SSID); SRV -> %s (euid %u: container %s "
                  "%s, the DHCP server side); all local; network %s; build "
                  "set %s; image %s",
                  ctx.iut_ta, (unsigned)iut_uid, HOTSPOT_TS_GW,
                  HOTSPOT_TS_GW_IP, ctx.att_ta, (unsigned)att_uid,
                  HOTSPOT_TS_CL, HOTSPOT_TS_CL_IP, HOTSPOT_TS_CL_MAC,
                  ctx.srv_ta, (unsigned)srv_uid, HOTSPOT_TS_SRV,
                  HOTSPOT_TS_SRV_IP, ctx.net, ctx.root, ctx.image);
    if (iut_uid != 0 || att_uid != 0 || srv_uid != 0)
        TEST_FAIL("every agent must run as root: it drives Docker and "
                  "enters the namespaces of a container");

    TEST_STEP("Check that Docker answers on every agent");
    if (!tapi_container_available(ctx.iut_factory, &opt, 30000))
        TEST_FAIL("Docker does not answer on %s", ctx.iut_ta);
    if (!tapi_container_available(ctx.att_factory, &opt, 30000))
        TEST_FAIL("Docker does not answer on %s", ctx.att_ta);
    if (!tapi_container_available(ctx.srv_factory, &opt, 30000))
        TEST_FAIL("Docker does not answer on %s", ctx.srv_ta);

    TEST_STEP("Remove containers an aborted run left");
    CHECK_RC(hotspot_ts_leftovers_remove(&ctx));
    TEST_SUCCESS;

cleanup:
    hotspot_ts_ctx_fini(&ctx);
    TEST_END;
}
