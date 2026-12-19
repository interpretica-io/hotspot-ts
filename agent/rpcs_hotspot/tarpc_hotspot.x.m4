/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief RPC of the hotspot-ts agent library
 *
 * Add this file to the rpcxdr definitions of the engine platform and of the
 * agent platform (see conf/builder.conf).
 */

/* hotspot_netns_enter(): move the RPC server into the network namespace
 * of process pid (setns), so that the socket RPCs that follow act there
 * (decision D-3). */
struct tarpc_hotspot_netns_enter_in {
    struct tarpc_in_arg common;

    tarpc_int       pid;
};

struct tarpc_hotspot_netns_enter_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
};

/* hotspot_bus_sub_start(): start a subscriber of an rbus event in the
 * mount namespace of process pid, with the rbus library of that
 * namespace (decision D-6). It returns a handle and the return code of
 * rbusEvent_Subscribe(). */
struct tarpc_hotspot_bus_sub_start_in {
    struct tarpc_in_arg common;

    tarpc_int       pid;
    string          event<>;
    string          component<>;
};

struct tarpc_hotspot_bus_sub_start_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_int       handle;
    tarpc_int       sub_rc;
};

/* hotspot_bus_sub_read(): the events the subscriber got since the last
 * read, waiting up to timeout_ms for the first one. */
struct tarpc_hotspot_bus_event {
    string          ev_name<>;
    string          ev_value<>;
};

struct tarpc_hotspot_bus_sub_read_in {
    struct tarpc_in_arg common;

    tarpc_int       handle;
    tarpc_int       timeout_ms;
};

struct tarpc_hotspot_bus_sub_read_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    struct tarpc_hotspot_bus_event events<>;
};

/* hotspot_bus_sub_stop(): stop the subscriber. */
struct tarpc_hotspot_bus_sub_stop_in {
    struct tarpc_in_arg common;

    tarpc_int       handle;
};

struct tarpc_hotspot_bus_sub_stop_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
};

/* hotspot_proc_owners(): the UIDs of every process, from /proc. */
struct tarpc_hotspot_proc_entry {
    tarpc_int       pid;
    tarpc_uint      ruid;
    tarpc_uint      euid;
    tarpc_uint      suid;
    tarpc_uint      fsuid;
    string          name<>;
};

struct tarpc_hotspot_proc_owners_in {
    struct tarpc_in_arg common;
};

struct tarpc_hotspot_proc_owners_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_bool      no_proc;    /* the agent has no /proc */
    struct tarpc_hotspot_proc_entry procs<>;
};

/* hotspot_proc_mem(): find the process whose name starts with comm in
 * the PID namespace of process ns_pid and return its resident set size
 * and its peak, from /proc/<pid>/status. */
struct tarpc_hotspot_proc_mem_in {
    struct tarpc_in_arg common;

    tarpc_int       ns_pid;
    string          comm<>;
};

struct tarpc_hotspot_proc_mem_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_int       pid;
    tarpc_uint      rss_kb;
    tarpc_uint      hwm_kb;
};

program hotspot
{
    version ver0
    {
        RPC_DEF(hotspot_netns_enter)
        RPC_DEF(hotspot_bus_sub_start)
        RPC_DEF(hotspot_bus_sub_read)
        RPC_DEF(hotspot_bus_sub_stop)
        RPC_DEF(hotspot_proc_owners)
        RPC_DEF(hotspot_proc_mem)
    } = 1;
} = 57;
