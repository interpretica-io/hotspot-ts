/** @file
 * @brief hotspot-ts: helpers shared by the tests
 *
 * Four parts:
 *
 * - the context: the Test Agents by role, the build under test, and the
 *   three containers on the lab network: the gateway with rtrouted, the
 *   snooper and the NFQUEUE hook, the client of the hotspot SSID and the
 *   DHCP server side (tsf-container, decisions D-2 and D-4);
 * - the lines of the snooper the tests read and its outcome: running or
 *   not, the exit status, the sanitizer reports (decision D-8);
 * - the sockets of each role, made by an RPC server of the role's agent
 *   in the network namespace of its container (decision D-3), and the
 *   rbus subscriber that stands in for OneWifi (decision D-6);
 * - the DHCP messages the tests send and the parser of what arrives,
 *   on the engine (pure logic, no I/O), see hotspot_ts_dhcp.c.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef __HOTSPOT_TS_H__
#define __HOTSPOT_TS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "te_errno.h"
#include "te_string.h"
#include "te_dbuf.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_container.h"
#include "tapi_container_job.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Containers of the gateway, the client and the server. */
#define HOTSPOT_TS_GW           "hotspot-ts-gw"
#define HOTSPOT_TS_CL           "hotspot-ts-cl"
#define HOTSPOT_TS_SRV          "hotspot-ts-srv"

/** Addresses on the lab network (decision D-2). */
#define HOTSPOT_TS_GW_IP        "172.18.67.2"
#define HOTSPOT_TS_SRV_IP       "172.18.67.3"
#define HOTSPOT_TS_CL_IP        "172.18.67.10"
/** The MAC address of the client container: the chaddr of its own
 *  messages. */
#define HOTSPOT_TS_CL_MAC       "02:00:00:aa:00:01"
/** Another client of the SSID, associated but not the sender. */
#define HOTSPOT_TS_VICTIM_MAC   "02:00:00:bb:00:02"
/** An address no client of the SSID has. */
#define HOTSPOT_TS_STRANGER_MAC "02:00:00:cc:00:03"

/** The NFQUEUE of the hook: the queue of hotspot_open_2g (snooper_main.c) */
#define HOTSPOT_TS_QUEUE        1
/** VAP index of hotspot_open_2g: the suffix of the event value. */
#define HOTSPOT_TS_VAP_INDEX    5
/** Circuit ID the snooper puts into option 82 (SNOOP_CIRCUIT). */
#define HOTSPOT_TS_CIRCUIT      "02:00:00:00:67:01;hotspot-ts;o"
/** The control FIFO of the lab driver in the gateway container. */
#define HOTSPOT_TS_CTL          "/run/snoop-ctl"
/** A port the hook does not take: the known-bad control path. */
#define HOTSPOT_TS_PORT_UNHOOKED 1067

/** The rbus event of the snooper and the component name of the suite. */
#define HOTSPOT_TS_EVENT \
    "Device.X_COMCAST-COM_GRE.Hotspot.RejectAssociatedClient"
#define HOTSPOT_TS_BUS_COMPONENT "hotspot-ts"

/** Lines of the snooper the tests read (decision D-8). */
typedef enum hotspot_ts_line {
    HOTSPOT_TS_L_RBUS = 0,      /**< the driver opened rbus: up or failed */
    HOTSPOT_TS_L_INITED,        /**< the queue is bound: packets come */
    HOTSPOT_TS_L_SUBSCRIBE,     /**< a subscriber of the event came */
    HOTSPOT_TS_L_ASSOC,         /**< the driver passed an association */
    HOTSPOT_TS_L_STATES,        /**< the number of client states */
    HOTSPOT_TS_L_HOST_STR,      /**< the hostname of a client, as kept */
    HOTSPOT_TS_L_SAFEC,         /**< a safec call failed */
    HOTSPOT_TS_L_REMOVE,        /**< the walk that removes option 82 of a
                                     server reply began */
    HOTSPOT_TS_L_DISCOVER,      /**< a Discover reached the state */
    HOTSPOT_TS_L_REJECT,        /**< DHCP_FAILED_AND_CLIENT_DISASSOCIATED */
    HOTSPOT_TS_L_PACKET,        /**< the handler took a packet */
    HOTSPOT_TS_L_SHORT,         /**< a packet too short for the handler
                                     passed unchanged (the fix) */
    HOTSPOT_TS_L_SAN,           /**< the lines of a sanitizer report */
    HOTSPOT_TS_L_NUM
} hotspot_ts_line;

/** A program in a container. */
typedef struct hotspot_ts_proc {
    tapi_container_job   job;
    tapi_job_channel_t  *line[HOTSPOT_TS_L_NUM];
    char                 name[64];
} hotspot_ts_proc;

/** What the lines of one kind said since they were last read. */
typedef struct hotspot_ts_seen {
    unsigned int n;             /**< lines */
    char         first[300];    /**< the first one */
    char         last[300];     /**< the last one */
} hotspot_ts_seen;

/** One sanitizer report: its kind, the access and the function at its
 *  top. */
typedef struct hotspot_ts_san {
    char        kind[64];       /**< e.g. "stack-buffer-overflow" */
    char        access[16];     /**< "READ", "WRITE" or "" */
    char        top[128];
    char        top_from[64];   /**< the caller of top */
    int         state;          /**< parser state, internal */
} hotspot_ts_san;

#define HOTSPOT_TS_MAX_SAN 8

/** How the snooper ended up after a test. */
typedef struct hotspot_ts_outcome {
    bool            running;
    int             exit_code;  /**< exit status of docker exec when not
                                     running (128 + signal for a signal),
                                     or -1 */
    unsigned int    n_san;      /**< sanitizer reports */
    hotspot_ts_san  san[HOTSPOT_TS_MAX_SAN];
} hotspot_ts_outcome;

/** Options of the gateway. */
typedef struct hotspot_ts_gw_opt {
    unsigned int log_level;     /**< SNOOP_LOG_LEVEL: 3 (noise, the
                                     default of the snooper) or 1 */
} hotspot_ts_gw_opt;

/** Test context. */
typedef struct hotspot_ts_ctx {
    char                iut_ta[64];     /**< gateway, snooper, OneWifi */
    char                att_ta[64];     /**< client of the SSID */
    char                srv_ta[64];     /**< DHCP server side */
    rcf_rpc_server     *iut;            /**< host of the IUT agent */
    rcf_rpc_server     *att;
    rcf_rpc_server     *srv;
    rcf_rpc_server     *gw_net;         /**< in the gateway network */
    rcf_rpc_server     *cl_net;         /**< in the client network */
    rcf_rpc_server     *srv_net;        /**< in the server network */
    rcf_rpc_server     *bus;            /**< the rbus subscriber */
    tapi_job_factory_t *iut_factory;
    tapi_job_factory_t *att_factory;
    tapi_job_factory_t *srv_factory;
    char                build[8];       /**< "vuln" or "fixed" */
    char                san[8];         /**< "asan" or "plain" */
    char                root[256];      /**< HOTSPOT_TS_BUILD */
    char                image[128];     /**< HOTSPOT_TS_IMAGE */
    char                net[64];        /**< HOTSPOT_TS_NET */
    tapi_container     *gw;
    tapi_container     *cl;
    tapi_container     *srvc;
    hotspot_ts_proc     broker;         /**< rtrouted */
    hotspot_ts_proc     snooper;
    int                 gw_pid;
    int                 cl_pid;
    int                 srv_pid;
    int                 sub;            /**< subscriber handle, or 0 */
} hotspot_ts_ctx;

/**
 * Resolve the agents by role (TE_HOTSPOT_TA_IUT, _ATT, _SRV), create the
 * RPC servers and the job factories, and select the build.
 *
 * @param ctx       Context to fill.
 * @param build     "vuln" (upstream) or "fixed".
 * @param san       "asan" or "plain".
 */
extern te_errno hotspot_ts_ctx_init(hotspot_ts_ctx *ctx, const char *build,
                                    const char *san);

/** Stop the programs, remove the containers, destroy the RPC servers. */
extern void hotspot_ts_ctx_fini(hotspot_ts_ctx *ctx);

/** Path of a file of the build set. */
extern void hotspot_ts_path(const hotspot_ts_ctx *ctx, const char *rel,
                            char *buf, size_t size);

/** Name of the build under test, e.g. "snooper.vuln.asan". */
extern const char *hotspot_ts_build_name(const hotspot_ts_ctx *ctx);

/** Remove the containers a killed test left. */
extern te_errno hotspot_ts_leftovers_remove(hotspot_ts_ctx *ctx);

/**
 * Start the lab: the three containers, the hook, rtrouted and the snooper
 * in the gateway until its queue is bound, the RPC servers of the roles
 * in the networks of their containers. The snooper of a test that ended
 * while it started is an error.
 */
extern te_errno hotspot_ts_start(hotspot_ts_ctx *ctx,
                                 const hotspot_ts_gw_opt *opt);

/** Start the subscriber of the event (OneWifi's part, decision D-6). */
extern te_errno hotspot_ts_bus_subscribe(hotspot_ts_ctx *ctx);

/**
 * The values of the events that came since the last call, each followed
 * by ';', waiting up to @p timeout_ms for the first.
 */
extern te_errno hotspot_ts_bus_events(hotspot_ts_ctx *ctx, int timeout_ms,
                                      te_string *values, unsigned int *n);

/**
 * Tell the driver that a client associated to the SSID, as OneWifi does
 * (the RSSI list of the snooper), and wait until it took the line.
 */
extern te_errno hotspot_ts_assoc(hotspot_ts_ctx *ctx, const char *mac);

/** The number of client states the snooper keeps (decision D-12). */
extern te_errno hotspot_ts_states(hotspot_ts_ctx *ctx, unsigned int *n);

/** The resident set of the snooper and its peak, in KiB. */
extern te_errno hotspot_ts_snooper_mem(hotspot_ts_ctx *ctx,
                                       unsigned int *rss_kb,
                                       unsigned int *hwm_kb);

/** Read the lines of one kind; see hotspot_ts_seen. */
extern void hotspot_ts_seen_read(hotspot_ts_proc *proc, hotspot_ts_line line,
                                 int timeout_ms, hotspot_ts_seen *seen);

/** Wait for a line of one kind and give it; false when the time ran out
 *  or the program ended first. */
extern bool hotspot_ts_wait_line(hotspot_ts_proc *proc, hotspot_ts_line line,
                                 int timeout_ms, char *buf, size_t size);

/** Whether a program is still running. */
extern bool hotspot_ts_proc_alive(hotspot_ts_proc *proc);

/**
 * Wait up to @p timeout_ms for the snooper to end, then say how it ended:
 * running or not, the exit status, the sanitizer reports.
 */
extern void hotspot_ts_outcome_get(hotspot_ts_ctx *ctx, int timeout_ms,
                                   hotspot_ts_outcome *out);

/** Log the outcome as an artifact. */
extern void hotspot_ts_outcome_log(const hotspot_ts_outcome *out);

/**
 * End the test with the verdict of a snooper that did not survive: a
 * sanitizer report ("ASan <kind> <access> in <function>") or its end
 * ("the snooper ended with status N"). Nothing when it is running clean.
 */
extern void hotspot_ts_outcome_verdict(const hotspot_ts_outcome *out);

/* ---- sockets: hotspot_ts_io.c ---- */

/** Where a socket lives. */
typedef enum hotspot_ts_side {
    HOTSPOT_TS_SIDE_GW = 0,
    HOTSPOT_TS_SIDE_CL,
    HOTSPOT_TS_SIDE_SRV,
} hotspot_ts_side;

/** A UDP socket of a role bound to a port, or -1. */
extern int hotspot_ts_udp(hotspot_ts_ctx *ctx, hotspot_ts_side side,
                          uint16_t port);

/** A raw socket of the gateway that sees every UDP packet it gets. */
extern int hotspot_ts_raw_udp(hotspot_ts_ctx *ctx);

/**
 * The user_dropped counter of an NFQUEUE of the gateway: packets the kernel
 * dropped because the socket of the snooper was full. @p bound is false
 * when no program holds the queue.
 */
extern te_errno hotspot_ts_queue_drops(hotspot_ts_ctx *ctx,
                                       unsigned int queue, bool *bound,
                                       unsigned long *user_dropped);

/**
 * Send UDP datagrams of @p size bytes from the client to an address and
 * port as fast as the client can, for @p seconds (rpc_simple_sender).
 */
extern te_errno hotspot_ts_burst(hotspot_ts_ctx *ctx, const char *ip,
                                 uint16_t port, unsigned int size,
                                 unsigned int seconds, uint64_t *sent);

/** Send bytes from a socket of a role to an address and port. */
extern te_errno hotspot_ts_send(hotspot_ts_ctx *ctx, hotspot_ts_side side,
                                int s, const char *ip, uint16_t port,
                                const void *buf, size_t len);

/**
 * Take one datagram from a socket of a role, waiting up to
 * @p timeout_ms. TE_ETIMEDOUT when none came.
 */
extern te_errno hotspot_ts_recv(hotspot_ts_ctx *ctx, hotspot_ts_side side,
                                int s, int timeout_ms, te_dbuf *buf);

/** Take what is queued on a socket of a role, without waiting. */
extern void hotspot_ts_drain(hotspot_ts_ctx *ctx, hotspot_ts_side side,
                             int s);

/** The sockets of one exchange. */
typedef struct hotspot_ts_flow {
    int cl;         /**< client, port 68 */
    int srv;        /**< server, port 67 */
    int gw67;       /**< gateway: what the hook let through to port 67 */
    int gw68;       /**< gateway: what the hook let through to port 68 */
    int gw_ctl;     /**< gateway: HOTSPOT_TS_PORT_UNHOOKED, no hook */
} hotspot_ts_flow;

/** Open the sockets of an exchange. */
extern te_errno hotspot_ts_flow_open(hotspot_ts_ctx *ctx,
                                     hotspot_ts_flow *flow);

/**
 * Send a message from the client to port 67 of the gateway and take what
 * the hook let through (TE_ETIMEDOUT when nothing came).
 */
extern te_errno hotspot_ts_client_send(hotspot_ts_ctx *ctx,
                                       hotspot_ts_flow *flow,
                                       const te_dbuf *msg, te_dbuf *got);

/** The same from the server to port 68 of the gateway. */
extern te_errno hotspot_ts_server_send(hotspot_ts_ctx *ctx,
                                       hotspot_ts_flow *flow,
                                       const te_dbuf *msg, te_dbuf *got);

/**
 * The known-bad control path: the same message from the client to
 * HOTSPOT_TS_PORT_UNHOOKED, which the hook does not take. What comes is
 * what the client sent.
 */
extern te_errno hotspot_ts_control_send(hotspot_ts_ctx *ctx,
                                        hotspot_ts_flow *flow,
                                        const te_dbuf *msg, te_dbuf *got);

/* ---- DHCP: hotspot_ts_dhcp.c ---- */

/** DHCP message types (option 53). */
#define HOTSPOT_TS_DISCOVER     1
#define HOTSPOT_TS_OFFER        2
#define HOTSPOT_TS_REQUEST      3
#define HOTSPOT_TS_ACK          5

/** Option codes the suite uses. */
#define HOTSPOT_TS_OPT_PAD          0
#define HOTSPOT_TS_OPT_HOST_NAME    12
#define HOTSPOT_TS_OPT_MSG_TYPE     53
#define HOTSPOT_TS_OPT_AGENT        82
#define HOTSPOT_TS_OPT_MARKER       224     /**< a site-specific option */
#define HOTSPOT_TS_OPT_END          255

/** Fixed part of a BOOTP message: up to the magic cookie, 236 bytes. */
#define HOTSPOT_TS_BOOTP_LEN    236

/**
 * Start a DHCP message: the BOOTP header (op from the type: 1 for client
 * messages, 2 for server replies), chaddr @p mac, yiaddr @p yiaddr (or
 * NULL) and the magic cookie. Options follow with
 * hotspot_ts_dhcp_opt().
 */
extern void hotspot_ts_dhcp_start(te_dbuf *msg, uint8_t type,
                                  const char *mac, const char *yiaddr);

/** Append one option: code, length and value. */
extern void hotspot_ts_dhcp_opt(te_dbuf *msg, uint8_t code,
                                const void *val, size_t len);

/** Append raw bytes (for options that are malformed on purpose). */
extern void hotspot_ts_dhcp_raw(te_dbuf *msg, const void *bytes, size_t len);

/** Append @p n copies of @p byte. */
extern void hotspot_ts_dhcp_fill(te_dbuf *msg, uint8_t byte, size_t n);

/**
 * The start of a Discover, Request, Offer or Ack of the suite: the
 * header, the type first (where the snooper reads it, decision D-9) and,
 * for client messages, the hostname "hotspot-ts". The caller adds what
 * else it needs and hotspot_ts_dhcp_end().
 */
extern void hotspot_ts_dhcp_base(te_dbuf *msg, uint8_t type,
                                 const char *mac, const char *yiaddr);

/** Append the END option. */
extern void hotspot_ts_dhcp_end(te_dbuf *msg);

/** Option 82 as a server echoes it: circuit ID and remote ID. */
extern void hotspot_ts_dhcp_agent(te_dbuf *msg, const char *circuit,
                                  const char *remote);

/** One option of a parsed message. */
typedef struct hotspot_ts_opt {
    uint8_t         code;
    uint8_t         len;
    const uint8_t  *val;
} hotspot_ts_opt;

#define HOTSPOT_TS_MAX_OPTS 64

/** A parsed DHCP message. */
typedef struct hotspot_ts_dhcp {
    size_t          len;            /**< bytes of the message */
    bool            cookie;         /**< the magic cookie is there */
    uint8_t         op;
    uint8_t         chaddr[6];
    unsigned int    n_opts;
    hotspot_ts_opt  opts[HOTSPOT_TS_MAX_OPTS];
    bool            end;            /**< an END option closed the list */
    size_t          after_end;      /**< bytes after END that are not 0 */
    bool            malformed;      /**< an option runs past the message */
    unsigned int    pads;           /**< PAD options */
} hotspot_ts_dhcp;

/**
 * Parse a DHCP message. The walk stays inside @p len; an option that
 * would run past it sets @a malformed.
 */
extern void hotspot_ts_dhcp_parse(const uint8_t *buf, size_t len,
                                  hotspot_ts_dhcp *res);

/** The first option of a code, or NULL. */
extern const hotspot_ts_opt *hotspot_ts_dhcp_find(const hotspot_ts_dhcp *msg,
                                                  uint8_t code);

/** How many options of a code. */
extern unsigned int hotspot_ts_dhcp_count(const hotspot_ts_dhcp *msg,
                                          uint8_t code);

/** The sub-options of option 82: circuit ID (1) and remote ID (2). */
typedef struct hotspot_ts_agent {
    bool    ok;                 /**< the sub-options fill the option */
    char    circuit[256];
    char    remote[256];
} hotspot_ts_agent;

extern void hotspot_ts_dhcp_agent_parse(const hotspot_ts_opt *opt,
                                        hotspot_ts_agent *res);

/**
 * Whether option 82 of a relayed client message is the one of the
 * snooper: one option 82 only, circuit HOTSPOT_TS_CIRCUIT, remote ID the
 * chaddr. @p why gets the reason when not.
 */
extern bool hotspot_ts_dhcp_agent_is_snooper(const hotspot_ts_dhcp *msg,
                                             const char *chaddr,
                                             te_string *why);

/**
 * Whether a relayed client message is whole and carries the option 82 of
 * the snooper: a DHCP payload with the cookie, option 53 of @p type,
 * options that stay inside the message, an END, and
 * hotspot_ts_dhcp_agent_is_snooper(). @p why gets the reason when not.
 */
extern bool hotspot_ts_dhcp_relayed_ok(const hotspot_ts_dhcp *msg,
                                       uint8_t type, const char *chaddr,
                                       te_string *why);

/**
 * Whether a relayed server reply is whole and has no option 82 left:
 * the cookie, option 53 of @p type, options inside the message, an END.
 */
extern bool hotspot_ts_dhcp_reply_ok(const hotspot_ts_dhcp *msg,
                                     uint8_t type, te_string *why);

/** Log a message as an artifact: its length and its options. */
extern void hotspot_ts_dhcp_log(const char *what, const hotspot_ts_dhcp *msg);

/** Parse "aa:bb:cc:dd:ee:ff" into six bytes. */
extern te_errno hotspot_ts_mac_parse(const char *str, uint8_t mac[6]);

/* ---- RPCs of agent/rpcs_hotspot: hotspot_ts_rpc.c ---- */

extern te_errno rpc_hotspot_netns_enter(rcf_rpc_server *rpcs, int pid);
extern te_errno rpc_hotspot_bus_sub_start(rcf_rpc_server *rpcs, int pid,
                                          const char *event,
                                          const char *component,
                                          int *handle, int *sub_rc);
/** The events of the subscriber: the value of each, then ';'. */
extern te_errno rpc_hotspot_bus_sub_read(rcf_rpc_server *rpcs, int handle,
                                         int timeout_ms, te_string *values,
                                         unsigned int *n);
extern te_errno rpc_hotspot_bus_sub_stop(rcf_rpc_server *rpcs, int handle);
extern te_errno rpc_hotspot_proc_mem(rcf_rpc_server *rpcs, int ns_pid,
                                     const char *comm, int *pid,
                                     unsigned int *rss_kb,
                                     unsigned int *hwm_kb);

/** A process on the agent and its UIDs. */
typedef struct hotspot_ts_proc_owner {
    int          pid;
    unsigned int ruid;
    unsigned int euid;
    unsigned int suid;
    unsigned int fsuid;
    char         name[64];
} hotspot_ts_proc_owner;

extern te_errno rpc_hotspot_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                                        hotspot_ts_proc_owner **procs,
                                        size_t *n);

/* ---- host-baseline and charts ---- */

/** One number as a Bublik chart (MI measurement, line graph). */
extern void hotspot_ts_chart(const char *tool, const char *name,
                             const char *title, double value);

/** Fold the findings of src by directory into dst (stable verdicts). */
extern void hotspot_ts_issues_by_dir(const tapi_kernel_issues *src,
                                     tapi_kernel_issues *dst);

#ifdef __cplusplus
}
#endif
#endif /* !__HOTSPOT_TS_H__ */
