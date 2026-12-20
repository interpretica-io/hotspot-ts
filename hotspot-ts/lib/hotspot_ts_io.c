/** @file
 * @brief hotspot-ts: the sockets of the roles
 *
 * Each role has an RPC server in the network namespace of its container
 * (decision D-3); these are plain TE socket RPCs on it. The kernel of the
 * client fragments what does not fit the MTU, as a client of the SSID
 * would.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "HOTSPOT TS IO"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "te_defs.h"
#include "logger_api.h"
#include "tapi_rpc_unistd.h"
#include "tapi_rpc_socket.h"
#include "tapi_rpc_misc.h"
#include "hotspot_ts.h"

/* The largest datagram the suite takes: a whole IPv4 packet. */
#define RECV_MAX    65536

static rcf_rpc_server *
side_rpcs(hotspot_ts_ctx *ctx, hotspot_ts_side side)
{
    switch (side)
    {
        case HOTSPOT_TS_SIDE_GW:
            return ctx->gw_net;
        case HOTSPOT_TS_SIDE_CL:
            return ctx->cl_net;
        case HOTSPOT_TS_SIDE_SRV:
            return ctx->srv_net;
    }
    return NULL;
}

int
hotspot_ts_udp(hotspot_ts_ctx *ctx, hotspot_ts_side side, uint16_t port)
{
    rcf_rpc_server    *rpcs = side_rpcs(ctx, side);
    struct sockaddr_in sin;
    int                s;

    if (rpcs == NULL)
        return -1;
    s = rpc_socket(rpcs, RPC_PF_INET, RPC_SOCK_DGRAM, RPC_PROTO_DEF);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    rpc_bind(rpcs, s, SA(&sin));
    return s;
}

int
hotspot_ts_raw_udp(hotspot_ts_ctx *ctx)
{
    return rpc_socket(ctx->gw_net, RPC_PF_INET, RPC_SOCK_RAW,
                      RPC_IPPROTO_UDP);
}

te_errno
hotspot_ts_send(hotspot_ts_ctx *ctx, hotspot_ts_side side, int s,
                const char *ip, uint16_t port, const void *buf, size_t len)
{
    rcf_rpc_server    *rpcs = side_rpcs(ctx, side);
    struct sockaddr_in sin;
    ssize_t            n;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1)
        return TE_RC(TE_TAPI, TE_EINVAL);
    RPC_AWAIT_ERROR(rpcs);
    n = rpc_sendto(rpcs, s, buf, len, 0, SA(&sin));
    if (n != (ssize_t)len)
    {
        ERROR("sendto() of %zu bytes to %s:%u returned %zd", len, ip, port,
              n);
        return n < 0 ? RPC_ERRNO(rpcs) : TE_RC(TE_TAPI, TE_EIO);
    }
    return 0;
}

te_errno
hotspot_ts_recv(hotspot_ts_ctx *ctx, hotspot_ts_side side, int s,
                int timeout_ms, te_dbuf *buf)
{
    rcf_rpc_server   *rpcs = side_rpcs(ctx, side);
    struct rpc_pollfd pfd = { .fd = s, .events = RPC_POLLIN, .revents = 0 };
    uint8_t          *data;
    ssize_t           n;
    int               rc;

    te_dbuf_reset(buf);
    rpcs->timeout = timeout_ms + 10000;
    rc = rpc_poll(rpcs, &pfd, 1, timeout_ms);
    if (rc == 0)
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    data = malloc(RECV_MAX);
    if (data == NULL)
        return TE_RC(TE_TAPI, TE_ENOMEM);
    n = rpc_recv(rpcs, s, data, RECV_MAX, 0);
    if (n >= 0)
        te_dbuf_append(buf, data, n);
    free(data);
    return n < 0 ? TE_RC(TE_TAPI, TE_EIO) : 0;
}

void
hotspot_ts_drain(hotspot_ts_ctx *ctx, hotspot_ts_side side, int s)
{
    te_dbuf buf = TE_DBUF_INIT(0);

    while (hotspot_ts_recv(ctx, side, s, 0, &buf) == 0)
        ;
    te_dbuf_free(&buf);
}

/* How long a message may take through the hook and the snooper. */
#define RELAY_MS    3000

te_errno
hotspot_ts_flow_open(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow)
{
    flow->cl = hotspot_ts_udp(ctx, HOTSPOT_TS_SIDE_CL, 68);
    flow->srv = hotspot_ts_udp(ctx, HOTSPOT_TS_SIDE_SRV, 67);
    flow->gw67 = hotspot_ts_udp(ctx, HOTSPOT_TS_SIDE_GW, 67);
    flow->gw68 = hotspot_ts_udp(ctx, HOTSPOT_TS_SIDE_GW, 68);
    flow->gw_ctl = hotspot_ts_udp(ctx, HOTSPOT_TS_SIDE_GW,
                                  HOTSPOT_TS_PORT_UNHOOKED);
    if (flow->cl < 0 || flow->srv < 0 || flow->gw67 < 0 || flow->gw68 < 0 ||
        flow->gw_ctl < 0)
        return TE_RC(TE_TAPI, TE_EFAIL);
    return 0;
}

static te_errno
flow_send(hotspot_ts_ctx *ctx, hotspot_ts_side from, int s, uint16_t port,
          int rx, const te_dbuf *msg, te_dbuf *got)
{
    te_errno rc;

    hotspot_ts_drain(ctx, HOTSPOT_TS_SIDE_GW, rx);
    rc = hotspot_ts_send(ctx, from, s, HOTSPOT_TS_GW_IP, port, msg->ptr,
                         msg->len);
    if (rc == 0)
        rc = hotspot_ts_recv(ctx, HOTSPOT_TS_SIDE_GW, rx, RELAY_MS, got);
    return rc;
}

te_errno
hotspot_ts_client_send(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow,
                       const te_dbuf *msg, te_dbuf *got)
{
    return flow_send(ctx, HOTSPOT_TS_SIDE_CL, flow->cl, 67, flow->gw67, msg,
                     got);
}

te_errno
hotspot_ts_server_send(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow,
                       const te_dbuf *msg, te_dbuf *got)
{
    return flow_send(ctx, HOTSPOT_TS_SIDE_SRV, flow->srv, 68, flow->gw68,
                     msg, got);
}

te_errno
hotspot_ts_control_send(hotspot_ts_ctx *ctx, hotspot_ts_flow *flow,
                        const te_dbuf *msg, te_dbuf *got)
{
    return flow_send(ctx, HOTSPOT_TS_SIDE_CL, flow->cl,
                     HOTSPOT_TS_PORT_UNHOOKED, flow->gw_ctl, msg, got);
}

/*
 * /proc/net/netfilter/nfnetlink_queue of the gateway, read with TE file
 * RPCs in its network namespace (decision D-18). One line per bound
 * queue: queue_num portid queue_total copy_mode copy_range queue_dropped
 * user_dropped id_sequence 1. A line that does not read so is an error.
 */
te_errno
hotspot_ts_queue_drops(hotspot_ts_ctx *ctx, unsigned int queue,
                       bool *bound, unsigned long *user_dropped)
{
    char           buf[4096];
    char          *line;
    char          *save = NULL;
    size_t         len = 0;
    ssize_t        n;
    int            fd;

    *bound = false;
    *user_dropped = 0;
    RPC_AWAIT_ERROR(ctx->gw_net);
    fd = rpc_open(ctx->gw_net, "/proc/net/netfilter/nfnetlink_queue",
                  RPC_O_RDONLY, 0);
    if (fd < 0)
        return RPC_ERRNO(ctx->gw_net);
    do {
        n = rpc_read(ctx->gw_net, fd, buf + len, sizeof(buf) - 1 - len);
        if (n > 0)
            len += n;
    } while (n > 0 && len < sizeof(buf) - 1);
    rpc_close(ctx->gw_net, fd);
    buf[len] = '\0';

    for (line = strtok_r(buf, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save))
    {
        unsigned long f[9];

        if (sscanf(line, "%lu %lu %lu %lu %lu %lu %lu %lu %lu", &f[0], &f[1],
                   &f[2], &f[3], &f[4], &f[5], &f[6], &f[7], &f[8]) != 9)
        {
            ERROR("nfnetlink_queue line not understood: '%s'", line);
            return TE_RC(TE_TAPI, TE_EPROTO);
        }
        if (f[0] == queue)
        {
            *bound = true;
            *user_dropped = f[6];
        }
    }
    return 0;
}

te_errno
hotspot_ts_burst(hotspot_ts_ctx *ctx, const char *ip, uint16_t port,
                 unsigned int size, unsigned int seconds, uint64_t *sent)
{
    struct sockaddr_in sin;
    int                s;
    int                rc;

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &sin.sin_addr) != 1)
        return TE_RC(TE_TAPI, TE_EINVAL);
    s = rpc_socket(ctx->cl_net, RPC_PF_INET, RPC_SOCK_DGRAM, RPC_PROTO_DEF);
    rpc_connect(ctx->cl_net, s, SA(&sin));
    RPC_AWAIT_ERROR(ctx->cl_net);
    rc = rpc_simple_sender(ctx->cl_net, s, size, size, 1, 0, 0, 1, seconds,
                           sent, 1);
    rpc_close(ctx->cl_net, s);
    return rc < 0 ? RPC_ERRNO(ctx->cl_net) : 0;
}
