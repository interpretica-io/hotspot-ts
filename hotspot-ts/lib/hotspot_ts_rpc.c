/** @file
 * @brief hotspot-ts: client side of the suite's agent RPC
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "HOTSPOT TS RPC"

#include "te_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "te_errno.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_rpc_internal.h"
#include "tarpc.h"
#include "hotspot_ts.h"

/* Namespace and /proc calls take milliseconds; the margin is for the RPC
 * itself. */
#define RPC_BASE_MS     10000
/* The subscriber waits up to 10 s for rbusEvent_Subscribe() and 5 s more
 * for its first line. */
#define RPC_SUB_MS      25000

te_errno
rpc_hotspot_netns_enter(rcf_rpc_server *rpcs, int pid)
{
    tarpc_hotspot_netns_enter_in  in;
    tarpc_hotspot_netns_enter_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.pid = pid;

    rpcs->timeout = RPC_BASE_MS;
    rcf_rpc_call(rpcs, "hotspot_netns_enter", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(hotspot_netns_enter, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, hotspot_netns_enter, "%d", "%r", pid, out.retval);
    RETVAL_TE_ERRNO(hotspot_netns_enter, out.retval);
}

te_errno
rpc_hotspot_bus_sub_start(rcf_rpc_server *rpcs, int pid, const char *event,
                          const char *component, int *handle, int *sub_rc)
{
    tarpc_hotspot_bus_sub_start_in  in;
    tarpc_hotspot_bus_sub_start_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.pid = pid;
    in.event = (char *)event;
    in.component = (char *)component;

    rpcs->timeout = RPC_SUB_MS;
    rcf_rpc_call(rpcs, "hotspot_bus_sub_start", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(hotspot_bus_sub_start, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, hotspot_bus_sub_start, "%d, %s, %s",
                 "%r handle=%d sub_rc=%d", pid, event, component, out.retval,
                 out.handle, out.sub_rc);
    if (out.retval == 0)
    {
        *handle = out.handle;
        *sub_rc = out.sub_rc;
    }
    RETVAL_TE_ERRNO(hotspot_bus_sub_start, out.retval);
}

te_errno
rpc_hotspot_bus_sub_read(rcf_rpc_server *rpcs, int handle, int timeout_ms,
                         te_string *values, unsigned int *n)
{
    tarpc_hotspot_bus_sub_read_in  in;
    tarpc_hotspot_bus_sub_read_out out;
    unsigned int                   i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.handle = handle;
    in.timeout_ms = timeout_ms;

    rpcs->timeout = timeout_ms + RPC_BASE_MS;
    rcf_rpc_call(rpcs, "hotspot_bus_sub_read", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(hotspot_bus_sub_read, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, hotspot_bus_sub_read, "%d, %d", "%r events=%u",
                 handle, timeout_ms, out.retval, out.events.events_len);
    *n = 0;
    for (i = 0; out.retval == 0 && i < out.events.events_len; i++)
    {
        const tarpc_hotspot_bus_event *e = &out.events.events_val[i];

        RING("rbus event %s: '%s'", e->ev_name != NULL ? e->ev_name : "",
             e->ev_value != NULL ? e->ev_value : "");
        te_string_append(values, "%s;",
                         e->ev_value != NULL ? e->ev_value : "");
        (*n)++;
    }
    RETVAL_TE_ERRNO(hotspot_bus_sub_read, out.retval);
}

te_errno
rpc_hotspot_bus_sub_stop(rcf_rpc_server *rpcs, int handle)
{
    tarpc_hotspot_bus_sub_stop_in  in;
    tarpc_hotspot_bus_sub_stop_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.handle = handle;

    rpcs->timeout = RPC_BASE_MS;
    rcf_rpc_call(rpcs, "hotspot_bus_sub_stop", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(hotspot_bus_sub_stop, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, hotspot_bus_sub_stop, "%d", "%r", handle, out.retval);
    RETVAL_TE_ERRNO(hotspot_bus_sub_stop, out.retval);
}

te_errno
rpc_hotspot_proc_mem(rcf_rpc_server *rpcs, int ns_pid, const char *comm,
                     int *pid, unsigned int *rss_kb, unsigned int *hwm_kb)
{
    tarpc_hotspot_proc_mem_in  in;
    tarpc_hotspot_proc_mem_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.ns_pid = ns_pid;
    in.comm = (char *)comm;

    rpcs->timeout = RPC_BASE_MS;
    rcf_rpc_call(rpcs, "hotspot_proc_mem", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(hotspot_proc_mem, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, hotspot_proc_mem, "%d, %s",
                 "%r pid=%d rss=%u KiB hwm=%u KiB", ns_pid, comm, out.retval,
                 out.pid, out.rss_kb, out.hwm_kb);
    if (out.retval == 0)
    {
        *pid = out.pid;
        *rss_kb = out.rss_kb;
        *hwm_kb = out.hwm_kb;
    }
    RETVAL_TE_ERRNO(hotspot_proc_mem, out.retval);
}

te_errno
rpc_hotspot_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                        hotspot_ts_proc_owner **procs, size_t *n)
{
    tarpc_hotspot_proc_owners_in  in;
    tarpc_hotspot_proc_owners_out out;
    hotspot_ts_proc_owner        *res = NULL;
    size_t                        i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));

    rcf_rpc_call(rpcs, "hotspot_proc_owners", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(hotspot_proc_owners, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, hotspot_proc_owners, "", "%r no_proc=%d n=%u",
                 out.retval, out.no_proc, out.procs.procs_len);

    *no_proc = out.no_proc;
    *n = 0;
    if (out.procs.procs_len > 0)
    {
        res = calloc(out.procs.procs_len, sizeof(*res));
        if (res == NULL)
            return TE_RC(TE_TAPI, TE_ENOMEM);
        for (i = 0; i < out.procs.procs_len; i++)
        {
            const tarpc_hotspot_proc_entry *e = &out.procs.procs_val[i];

            res[i].pid = e->pid;
            res[i].ruid = e->ruid;
            res[i].euid = e->euid;
            res[i].suid = e->suid;
            res[i].fsuid = e->fsuid;
            te_strlcpy(res[i].name, e->name != NULL ? e->name : "",
                       sizeof(res[i].name));
        }
        *n = out.procs.procs_len;
    }
    *procs = res;
    RETVAL_TE_ERRNO(hotspot_proc_owners, out.retval);
}
