/** @file
 * @brief hotspot-ts: context, lab, snooper and outcome
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "HOTSPOT TS"

#include "te_config.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "te_defs.h"
#include "te_str.h"
#include "te_sleep.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "tapi_job_factory_rpc.h"
#include "te_mi_log.h"
#include "hotspot_ts.h"

/* Nothing is pulled: the image is built in the lab (harness/build-lab.sh). */
#define RUN_TIMEOUT_MS      60000
#define CMD_TIMEOUT_MS      30000
/* The snooper binds its queue in well under a second, an ASan build too;
 * rbus_open() of the driver gives up after some seconds without a
 * broker. */
#define INITED_MS           30000
#define BROKER_MS           10000
#define LINE_MS             5000
#define POLL_MS             200

/*
 * Sanitizer settings of the snooper: no leak report at exit (the
 * container is removed under it). A report ends the snooper, as an ASan
 * build does by default.
 */
static const char *san_env =
    "ASAN_OPTIONS=detect_leaks=0:handle_segv=1:print_cmdline=1";

/*
 * The lines of the snooper and of its lab driver the tests read
 * (decision D-8). Each pattern with a group extracts its first group.
 */
static const char *snooper_re[HOTSPOT_TS_L_NUM] = {
    [HOTSPOT_TS_L_RBUS] = "snooper-lab: rbus (up|failed)",
    [HOTSPOT_TS_L_INITED] = "(dhcp_snooper thread inited)",
    [HOTSPOT_TS_L_SUBSCRIBE] = "snooper-lab: subscribe (.*)",
    [HOTSPOT_TS_L_ASSOC] = "snooper-lab: assoc ([0-9a-fA-F:]+) ssid",
    [HOTSPOT_TS_L_STATES] = "snooper-lab: states ([0-9]+)",
    [HOTSPOT_TS_L_HOST_STR] = "> host_str: (.*)",
    [HOTSPOT_TS_L_SAFEC] = "(safec error -?[0-9]+)",
    [HOTSPOT_TS_L_REMOVE] = "DHCP packet length before option-82 removal "
                            "is:([0-9]+)",
    [HOTSPOT_TS_L_DISCOVER] = "> +(DHCP Discover)",
    [HOTSPOT_TS_L_REJECT] = "DHCP_FAILED_AND_CLIENT_DISASSOCIATED: "
                            "([0-9a-fA-F:]+)",
    [HOTSPOT_TS_L_PACKET] = "> queue_id: ([0-9]+)",
    [HOTSPOT_TS_L_SHORT] = "Packet of ([0-9]+) bytes is too short",
    [HOTSPOT_TS_L_SAN] = "(ERROR: AddressSanitizer: [A-Za-z-]+|"
                         "(READ|WRITE) of size [0-9]+|"
                         "#[0-9]+ 0x[0-9a-f]+ in [A-Za-z_][A-Za-z_0-9]*|"
                         "(allocated|freed) by|is located in|"
                         "SUMMARY: AddressSanitizer)",
};

static te_errno
role_agent(const char *role, char *ta, size_t size)
{
    char        var[64];
    char        list[1024] = "";
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    TE_SPRINTF(var, "TE_HOTSPOT_TA_%s", role);
    name = getenv(var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: %s is not set (conf/env.*)", role, var);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_strlcpy(ta, name, size);
            return 0;
        }
    }
    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

static const char *
env_or(const char *var, const char *dflt)
{
    const char *v = getenv(var);

    return v != NULL && *v != '\0' ? v : dflt;
}

static bool
one_of(const char *v, const char *a, const char *b)
{
    return strcmp(v, a) == 0 || strcmp(v, b) == 0;
}

te_errno
hotspot_ts_ctx_init(hotspot_ts_ctx *ctx, const char *build, const char *san)
{
    te_errno rc;

    memset(ctx, 0, sizeof(*ctx));
    if (!one_of(build, "vuln", "fixed") || !one_of(san, "asan", "plain"))
    {
        ERROR("unknown build: '%s' '%s'", build, san);
        return TE_RC(TE_TAPI, TE_EINVAL);
    }
    te_strlcpy(ctx->build, build, sizeof(ctx->build));
    te_strlcpy(ctx->san, san, sizeof(ctx->san));
    te_strlcpy(ctx->root, env_or("HOTSPOT_TS_BUILD",
                                 "/var/tmp/hotspot-ts-build"),
               sizeof(ctx->root));
    te_strlcpy(ctx->image, env_or("HOTSPOT_TS_IMAGE", "aob-hotspot:24.04"),
               sizeof(ctx->image));
    te_strlcpy(ctx->net, env_or("HOTSPOT_TS_NET", "hslab"), sizeof(ctx->net));

    rc = role_agent("IUT", ctx->iut_ta, sizeof(ctx->iut_ta));
    if (rc == 0)
        rc = role_agent("ATT", ctx->att_ta, sizeof(ctx->att_ta));
    if (rc == 0)
        rc = role_agent("SRV", ctx->srv_ta, sizeof(ctx->srv_ta));
    if (rc != 0)
        return rc;

    rc = rcf_rpc_server_get(ctx->iut_ta, "pco_iut", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->iut);
    if (rc == 0)
        rc = rcf_rpc_server_get(ctx->att_ta, "pco_att", NULL,
                                RCF_RPC_SERVER_GET_REUSE, &ctx->att);
    if (rc == 0)
        rc = rcf_rpc_server_get(ctx->srv_ta, "pco_srv", NULL,
                                RCF_RPC_SERVER_GET_REUSE, &ctx->srv);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->iut, &ctx->iut_factory);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->att, &ctx->att_factory);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->srv, &ctx->srv_factory);
    if (rc != 0)
    {
        ERROR("cannot set up the agents: %r", rc);
        return rc;
    }
    RING("hotspot-ts: %s, build set %s, image %s, network %s; IUT %s "
         "(gateway, snooper, subscriber), ATT %s (client), SRV %s (server)",
         hotspot_ts_build_name(ctx), ctx->root, ctx->image, ctx->net,
         ctx->iut_ta, ctx->att_ta, ctx->srv_ta);
    return 0;
}

const char *
hotspot_ts_build_name(const hotspot_ts_ctx *ctx)
{
    static char name[64];

    te_snprintf(name, sizeof(name), "snooper.%s%s", ctx->build,
                strcmp(ctx->san, "plain") == 0 ? "" : ".asan");
    return name;
}

void
hotspot_ts_path(const hotspot_ts_ctx *ctx, const char *rel, char *buf,
                size_t size)
{
    te_snprintf(buf, size, "%s/%s", ctx->root, rel);
}

static void
proc_stop(hotspot_ts_proc *proc)
{
    if (proc->job.job == NULL)
        return;
    (void)tapi_container_job_destroy(&proc->job, 1000);
    memset(proc, 0, sizeof(*proc));
}

static void
rpcs_drop(rcf_rpc_server **rpcs)
{
    if (*rpcs == NULL)
        return;
    (void)rcf_rpc_server_destroy(*rpcs);
    *rpcs = NULL;
}

static void
container_drop(tapi_container **c)
{
    if (*c == NULL)
        return;
    (void)tapi_container_remove(*c, CMD_TIMEOUT_MS);
    *c = NULL;
}

void
hotspot_ts_ctx_fini(hotspot_ts_ctx *ctx)
{
    if (ctx->sub > 0 && ctx->bus != NULL)
        (void)rpc_hotspot_bus_sub_stop(ctx->bus, ctx->sub);
    ctx->sub = 0;
    /* the servers that entered a network namespace of a container are
     * not used again (decision D-3) */
    rpcs_drop(&ctx->bus);
    rpcs_drop(&ctx->gw_net);
    rpcs_drop(&ctx->cl_net);
    rpcs_drop(&ctx->srv_net);
    proc_stop(&ctx->snooper);
    proc_stop(&ctx->broker);
    container_drop(&ctx->cl);
    container_drop(&ctx->srvc);
    container_drop(&ctx->gw);
    if (ctx->srv_factory != NULL)
    {
        tapi_job_factory_destroy(ctx->srv_factory);
        ctx->srv_factory = NULL;
    }
    if (ctx->att_factory != NULL)
    {
        tapi_job_factory_destroy(ctx->att_factory);
        ctx->att_factory = NULL;
    }
    if (ctx->iut_factory != NULL)
    {
        tapi_job_factory_destroy(ctx->iut_factory);
        ctx->iut_factory = NULL;
    }
}

/*
 * Run the docker CLI with an argv array and return its exit status. Only
 * for what tsf-container does not wrap: a container left by an aborted
 * run (decision D-5). Nothing it prints is parsed.
 */
static te_errno
docker_cli(tapi_job_factory_t *factory, const char **argv, int *exit_code)
{
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *out = NULL;
    tapi_job_channel_t *err = NULL;
    tapi_job_status_t   st;
    te_errno            rc;

    rc = tapi_job_simple_create(factory, &(tapi_job_simple_desc_t){
            .program = "docker",
            .argv = argv,
            .job_loc = &job,
            .stdout_loc = &out,
            .stderr_loc = &err,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true,
                 .filter_name = "docker", .readable = false,
                 .log_level = TE_LL_RING, .re = ".+", .extract = 0}),
        });
    if (rc == 0)
        rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, CMD_TIMEOUT_MS, &st);
    if (rc == 0)
        *exit_code = st.type == TAPI_JOB_STATUS_EXITED ? st.value : -1;
    if (job != NULL)
        tapi_job_destroy(job, 1000);
    return rc;
}

static te_errno
remove_stale(tapi_job_factory_t *factory, const char *name)
{
    const char *rm_old[] = { "docker", "rm", "-f", name, NULL };
    int         code = -1;

    return docker_cli(factory, rm_old, &code);
}

te_errno
hotspot_ts_leftovers_remove(hotspot_ts_ctx *ctx)
{
    te_errno rc;

    rc = remove_stale(ctx->iut_factory, HOTSPOT_TS_GW);
    if (rc == 0)
        rc = remove_stale(ctx->att_factory, HOTSPOT_TS_CL);
    if (rc == 0)
        rc = remove_stale(ctx->srv_factory, HOTSPOT_TS_SRV);
    return rc;
}

/* PID of the first process of a container, for its namespaces. */
static te_errno
container_pid(tapi_container *c, int *pid)
{
    te_string v = TE_STRING_INIT;
    char     *end = NULL;
    long      p;
    te_errno  rc;

    rc = tapi_container_inspect(c, "{{.State.Pid}}", CMD_TIMEOUT_MS, &v);
    if (rc != 0)
        return rc;
    p = strtol(te_string_value(&v), &end, 10);
    if (end == te_string_value(&v) || p <= 0)
    {
        ERROR("container PID is '%s'", te_string_value(&v));
        te_string_free(&v);
        return TE_RC(TE_TAPI, TE_EPROTO);
    }
    te_string_free(&v);
    *pid = (int)p;
    return 0;
}

static te_errno
proc_start(tapi_container *c, hotspot_ts_proc *proc, const char *name,
           const char **argv, size_t argc, const char **re)
{
    unsigned int i;
    te_errno     rc;

    te_strlcpy(proc->name, name, sizeof(proc->name));
    proc->job = (tapi_container_job)TAPI_CONTAINER_JOB_INIT;
    rc = tapi_container_job_exec(c, argv, argc, &proc->job);
    for (i = 0; rc == 0 && re != NULL && i < HOTSPOT_TS_L_NUM; i++)
    {
        if (re[i] == NULL)
            continue;
        rc = tapi_container_job_filter(&proc->job, true, re[i],
                                       strstr(re[i], "(") != NULL ? 1 : 0,
                                       &proc->line[i]);
    }
    if (rc == 0)
        rc = tapi_container_job_start(&proc->job);
    if (rc != 0)
        ERROR("cannot start %s: %r", name, rc);
    return rc;
}

/* A container of the lab: "sleep infinity" on the lab network. */
static te_errno
lab_container(hotspot_ts_ctx *ctx, tapi_job_factory_t *factory,
              const char *name, const char *ip, const char *mac, bool gw,
              unsigned int log_level, tapi_container **c)
{
    tapi_container_opt opt = tapi_container_default_opt;
    const char        *cmd[] = { "sleep", "infinity" };
    char               mount[300];
    char               level[32];
    const char        *mounts[] = { mount };
    const char        *caps[] = { "NET_ADMIN" };
    const char        *env[] = {
        san_env,
        "SNOOP_QUEUES=1",
        "SNOOP_CIRCUIT=" HOTSPOT_TS_CIRCUIT,
        "SNOOP_CTL=" HOTSPOT_TS_CTL,
        level,
    };
    const char        *extra[4];
    size_t             n_extra = 0;
    te_errno           rc;

    rc = remove_stale(factory, name);
    if (rc != 0)
        return rc;
    te_snprintf(mount, sizeof(mount), "%s/bin:/hsts-bin:ro", ctx->root);
    te_snprintf(level, sizeof(level), "SNOOP_LOG_LEVEL=%u", log_level);
    extra[n_extra++] = "--ip";
    extra[n_extra++] = ip;
    if (mac != NULL)
    {
        extra[n_extra++] = "--mac-address";
        extra[n_extra++] = mac;
    }
    opt.image = ctx->image;
    opt.name = name;
    opt.network = ctx->net;
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.extra_args = extra;
    opt.n_extra_args = n_extra;
    if (gw)
    {
        /* the hook is an iptables rule: NET_ADMIN, as the gateway has */
        opt.env = env;
        opt.n_env = TE_ARRAY_LEN(env);
        opt.mounts = mounts;
        opt.n_mounts = TE_ARRAY_LEN(mounts);
        opt.caps_add = caps;
        opt.n_caps_add = TE_ARRAY_LEN(caps);
    }
    rc = tapi_container_run(factory, &opt, RUN_TIMEOUT_MS, c);
    if (rc != 0)
        ERROR("cannot run container %s from %s: %r", name, ctx->image, rc);
    return rc;
}

/*
 * The hook of the gateway (decision D-1): the rule of service_gre.sh in
 * the INPUT chain. It is the deployment's own command: only its exit
 * status is used.
 */
static te_errno
gw_hook(hotspot_ts_ctx *ctx)
{
    const char *argv[] = { "iptables", "-A", "INPUT", "-p", "udp",
                           "--dport", "67:68", "-j", "NFQUEUE",
                           "--queue-bypass", "--queue-num", "1" };
    te_string   out = TE_STRING_INIT;
    int         code = -1;
    te_errno    rc;

    rc = tapi_container_exec(ctx->gw, argv, TE_ARRAY_LEN(argv),
                             CMD_TIMEOUT_MS, &out, &code);
    if (rc == 0 && code != 0)
    {
        ERROR("iptables exited with %d: %s", code, te_string_value(&out));
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    te_string_free(&out);
    return rc;
}

/* An RPC server of a role in the network namespace of its container. */
static te_errno
net_server(const char *ta, const char *name, int pid, rcf_rpc_server **rpcs)
{
    te_errno rc;

    /* a new process each time: one that entered a namespace stays there */
    rc = rcf_rpc_server_get(ta, name, NULL, 0, rpcs);
    if (rc == 0)
        rc = rpc_hotspot_netns_enter(*rpcs, pid);
    if (rc != 0)
        ERROR("cannot make %s on %s in the network of PID %d: %r", name, ta,
              pid, rc);
    return rc;
}

/* Wait for the socket of rtrouted in the gateway. */
static te_errno
broker_wait(hotspot_ts_ctx *ctx)
{
    char path[128];
    int  waited;

    te_snprintf(path, sizeof(path), "/proc/%d/root/tmp/rtrouted",
                ctx->gw_pid);
    for (waited = 0; waited < BROKER_MS; waited += POLL_MS)
    {
        RPC_AWAIT_ERROR(ctx->iut);
        if (rpc_access(ctx->iut, path, RPC_F_OK) == 0)
            return 0;
        if (!hotspot_ts_proc_alive(&ctx->broker))
            break;
        te_msleep(POLL_MS);
    }
    ERROR("rtrouted did not make %s", path);
    return TE_RC(TE_TAPI, TE_ETIMEDOUT);
}

te_errno
hotspot_ts_start(hotspot_ts_ctx *ctx, const hotspot_ts_gw_opt *opt)
{
    const char  *broker[] = { "rtrouted", "-f" };
    char         prog[128];
    const char  *argv[] = { prog };
    char         line[128] = "";
    unsigned int level = opt != NULL ? opt->log_level : 3;
    te_errno     rc;

    rc = lab_container(ctx, ctx->iut_factory, HOTSPOT_TS_GW,
                       HOTSPOT_TS_GW_IP, NULL, true, level, &ctx->gw);
    if (rc == 0)
        rc = lab_container(ctx, ctx->att_factory, HOTSPOT_TS_CL,
                           HOTSPOT_TS_CL_IP, HOTSPOT_TS_CL_MAC, false, level,
                           &ctx->cl);
    if (rc == 0)
        rc = lab_container(ctx, ctx->srv_factory, HOTSPOT_TS_SRV,
                           HOTSPOT_TS_SRV_IP, NULL, false, level, &ctx->srvc);
    if (rc == 0)
        rc = container_pid(ctx->gw, &ctx->gw_pid);
    if (rc == 0)
        rc = container_pid(ctx->cl, &ctx->cl_pid);
    if (rc == 0)
        rc = container_pid(ctx->srvc, &ctx->srv_pid);
    if (rc == 0)
        rc = gw_hook(ctx);
    if (rc == 0)
        rc = proc_start(ctx->gw, &ctx->broker, "rtrouted", broker,
                        TE_ARRAY_LEN(broker), NULL);
    if (rc == 0)
        rc = broker_wait(ctx);
    if (rc != 0)
        return rc;

    te_snprintf(prog, sizeof(prog), "/hsts-bin/%s", hotspot_ts_build_name(ctx));
    rc = proc_start(ctx->gw, &ctx->snooper, "snooper", argv,
                    TE_ARRAY_LEN(argv), snooper_re);
    if (rc != 0)
        return rc;
    if (!hotspot_ts_wait_line(&ctx->snooper, HOTSPOT_TS_L_RBUS, INITED_MS,
                              line, sizeof(line)) ||
        strcmp(line, "up") != 0)
    {
        ERROR("the lab driver did not open rbus: '%s'", line);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    if (!hotspot_ts_wait_line(&ctx->snooper, HOTSPOT_TS_L_INITED, INITED_MS,
                              NULL, 0))
    {
        ERROR("the snooper did not bind its queue");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }

    rc = net_server(ctx->iut_ta, "pco_gw", ctx->gw_pid, &ctx->gw_net);
    if (rc == 0)
        rc = net_server(ctx->att_ta, "pco_cl", ctx->cl_pid, &ctx->cl_net);
    if (rc == 0)
        rc = net_server(ctx->srv_ta, "pco_srvnet", ctx->srv_pid,
                        &ctx->srv_net);
    if (rc != 0)
        return rc;
    RING("lab up: %s in %s (%s), hook INPUT udp 67:68 -> NFQUEUE %d; "
         "client %s (%s %s); server %s (%s)", prog, HOTSPOT_TS_GW,
         HOTSPOT_TS_GW_IP, HOTSPOT_TS_QUEUE, HOTSPOT_TS_CL, HOTSPOT_TS_CL_IP,
         HOTSPOT_TS_CL_MAC, HOTSPOT_TS_SRV, HOTSPOT_TS_SRV_IP);
    return 0;
}

te_errno
hotspot_ts_bus_subscribe(hotspot_ts_ctx *ctx)
{
    char     line[256] = "";
    int      sub_rc = -1;
    te_errno rc;

    rc = rcf_rpc_server_get(ctx->iut_ta, "pco_bus", NULL, 0, &ctx->bus);
    if (rc == 0)
        rc = rpc_hotspot_bus_sub_start(ctx->bus, ctx->gw_pid,
                                       HOTSPOT_TS_EVENT,
                                       HOTSPOT_TS_BUS_COMPONENT, &ctx->sub,
                                       &sub_rc);
    if (rc != 0)
        return rc;
    if (sub_rc != 0)
    {
        ERROR("rbusEvent_Subscribe() returned %d", sub_rc);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    /* the provider saw the subscription: the event will reach us */
    if (!hotspot_ts_wait_line(&ctx->snooper, HOTSPOT_TS_L_SUBSCRIBE, LINE_MS,
                              line, sizeof(line)) ||
        strcmp(line, HOTSPOT_TS_EVENT) != 0)
    {
        ERROR("the snooper did not see the subscription: '%s'", line);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    return 0;
}

te_errno
hotspot_ts_bus_events(hotspot_ts_ctx *ctx, int timeout_ms, te_string *values,
                      unsigned int *n)
{
    if (ctx->bus == NULL || ctx->sub <= 0)
        return TE_RC(TE_TAPI, TE_ENOENT);
    return rpc_hotspot_bus_sub_read(ctx->bus, ctx->sub, timeout_ms, values,
                                    n);
}

/* One line to the control FIFO of the lab driver. */
static te_errno
ctl_write(hotspot_ts_ctx *ctx, const char *line)
{
    char path[128];
    int  fd;
    int  len = strlen(line);

    te_snprintf(path, sizeof(path), "/proc/%d/root%s", ctx->gw_pid,
                HOTSPOT_TS_CTL);
    RPC_AWAIT_ERROR(ctx->iut);
    fd = rpc_open(ctx->iut, path, RPC_O_WRONLY, 0);
    if (fd < 0)
    {
        ERROR("cannot open %s", path);
        return RPC_ERRNO(ctx->iut);
    }
    RPC_AWAIT_ERROR(ctx->iut);
    if (rpc_write(ctx->iut, fd, line, len) != len)
    {
        ERROR("cannot write to %s", path);
        rpc_close(ctx->iut, fd);
        return TE_RC(TE_TAPI, TE_EIO);
    }
    rpc_close(ctx->iut, fd);
    return 0;
}

te_errno
hotspot_ts_assoc(hotspot_ts_ctx *ctx, const char *mac)
{
    char     line[128];
    char     got[64] = "";
    te_errno rc;

    te_snprintf(line, sizeof(line), "assoc %d -40 %s\n",
                HOTSPOT_TS_VAP_INDEX, mac);
    rc = ctl_write(ctx, line);
    if (rc != 0)
        return rc;
    if (!hotspot_ts_wait_line(&ctx->snooper, HOTSPOT_TS_L_ASSOC, LINE_MS,
                              got, sizeof(got)) ||
        strcasecmp(got, mac) != 0)
    {
        ERROR("the driver did not take the association of %s: '%s'", mac,
              got);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    return 0;
}

te_errno
hotspot_ts_states(hotspot_ts_ctx *ctx, unsigned int *n)
{
    char          got[32] = "";
    char         *end = NULL;
    unsigned long v;
    te_errno      rc;

    rc = ctl_write(ctx, "states\n");
    if (rc != 0)
        return rc;
    if (!hotspot_ts_wait_line(&ctx->snooper, HOTSPOT_TS_L_STATES, LINE_MS,
                              got, sizeof(got)))
    {
        ERROR("the driver did not count the client states");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    v = strtoul(got, &end, 10);
    if (end == got || *end != '\0')
    {
        ERROR("count of client states of an unknown format: '%s'", got);
        return TE_RC(TE_TAPI, TE_EPROTO);
    }
    *n = v;
    return 0;
}

te_errno
hotspot_ts_snooper_mem(hotspot_ts_ctx *ctx, unsigned int *rss_kb,
                       unsigned int *hwm_kb)
{
    int pid = -1;

    return rpc_hotspot_proc_mem(ctx->iut, ctx->gw_pid,
                                hotspot_ts_build_name(ctx), &pid, rss_kb,
                                hwm_kb);
}

bool
hotspot_ts_proc_alive(hotspot_ts_proc *proc)
{
    return proc->job.job != NULL && tapi_job_is_running(proc->job.job);
}

void
hotspot_ts_seen_read(hotspot_ts_proc *proc, hotspot_ts_line line,
                     int timeout_ms, hotspot_ts_seen *seen)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(seen, 0, sizeof(*seen));
    if (proc->job.job == NULL || proc->line[line] == NULL)
        return;
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]),
                            timeout_ms, &buf) == 0)
    {
        if (buf.data.len > 0 && !buf.eos)
        {
            if (seen->n == 0)
                te_strlcpy(seen->first, buf.data.ptr, sizeof(seen->first));
            te_strlcpy(seen->last, buf.data.ptr, sizeof(seen->last));
            seen->n++;
        }
        te_string_reset(&buf.data);
        timeout_ms = 100;
    }
    te_string_free(&buf.data);
}

bool
hotspot_ts_wait_line(hotspot_ts_proc *proc, hotspot_ts_line line,
                     int timeout_ms, char *out, size_t size)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    int               waited;
    bool              got = false;

    if (proc->job.job == NULL || proc->line[line] == NULL)
        return false;
    for (waited = 0; waited < timeout_ms && !got; waited += POLL_MS)
    {
        if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]), POLL_MS,
                             &buf) == 0 && buf.data.len > 0 && !buf.eos)
        {
            got = true;
            if (out != NULL)
                te_strlcpy(out, buf.data.ptr, size);
        }
        else if (!tapi_job_is_running(proc->job.job))
        {
            break;
        }
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    return got;
}

/* Frames of libc and of the sanitizer runtime. */
static bool
frame_skipped(const char *func)
{
    static const char *skip[] = { "mem", "str", "__", "malloc", "free",
                                  "calloc", NULL };
    unsigned int i;

    for (i = 0; skip[i] != NULL; i++)
    {
        if (strncmp(func, skip[i], strlen(skip[i])) == 0)
            return true;
    }
    return false;
}

enum san_state {
    SAN_TOP = 0,        /* the first frame of the access */
    SAN_TOP_FROM,       /* its caller */
    SAN_DONE,
};

/*
 * The one parser of the reports of ASan (decision D-8): "ERROR:
 * AddressSanitizer: <kind>" opens one, "READ|WRITE of size" gives the
 * access, the first stack runs to the first line that is not a frame, and
 * its first frame that is not libc or the runtime is the top.
 */
static void
san_parse_line(hotspot_ts_outcome *out, const char *line, bool *in_stack)
{
    static const char  hdr[] = "ERROR: AddressSanitizer: ";
    hotspot_ts_san    *cur;
    const char        *in;
    char               func[128];

    if (strncmp(line, hdr, strlen(hdr)) == 0)
    {
        *in_stack = out->n_san < HOTSPOT_TS_MAX_SAN;
        if (*in_stack)
        {
            cur = &out->san[out->n_san++];
            memset(cur, 0, sizeof(*cur));
            te_strlcpy(cur->kind, line + strlen(hdr), sizeof(cur->kind));
        }
        return;
    }
    if (out->n_san == 0 || !*in_stack)
        return;
    cur = &out->san[out->n_san - 1];
    if (strncmp(line, "READ ", 5) == 0 || strncmp(line, "WRITE ", 6) == 0)
    {
        te_strlcpy(cur->access, line, sizeof(cur->access));
        cur->access[strcspn(cur->access, " ")] = '\0';
        return;
    }
    if (line[0] != '#')
    {
        *in_stack = false;
        return;
    }
    in = strstr(line, " in ");
    if (in == NULL)
        return;
    te_strlcpy(func, in + strlen(" in "), sizeof(func));
    func[strcspn(func, " ")] = '\0';
    if (func[0] == '\0' || frame_skipped(func))
        return;
    switch (cur->state)
    {
        case SAN_TOP:
            te_strlcpy(cur->top, func, sizeof(cur->top));
            cur->state = SAN_TOP_FROM;
            break;
        case SAN_TOP_FROM:
            te_strlcpy(cur->top_from, func, sizeof(cur->top_from));
            cur->state = SAN_DONE;
            break;
        default:
            break;
    }
}

void
hotspot_ts_outcome_get(hotspot_ts_ctx *ctx, int timeout_ms,
                       hotspot_ts_outcome *out)
{
    tapi_job_status_t st;
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    bool              in_stack = false;

    memset(out, 0, sizeof(*out));
    out->exit_code = -1;
    if (ctx->snooper.job.job == NULL)
        return;

    if (timeout_ms > 0)
        (void)tapi_job_wait(ctx->snooper.job.job, timeout_ms, &st);
    out->running = tapi_job_is_running(ctx->snooper.job.job);
    if (!out->running && tapi_job_wait(ctx->snooper.job.job, 0, &st) == 0 &&
        st.type == TAPI_JOB_STATUS_EXITED)
        out->exit_code = st.value;

    while (ctx->snooper.line[HOTSPOT_TS_L_SAN] != NULL &&
           tapi_job_receive(TAPI_JOB_CHANNEL_SET(
                                ctx->snooper.line[HOTSPOT_TS_L_SAN]),
                            500, &buf) == 0)
    {
        if (buf.data.len > 0 && !buf.eos)
            san_parse_line(out, buf.data.ptr, &in_stack);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
}

void
hotspot_ts_outcome_log(const hotspot_ts_outcome *out)
{
    te_string    s = TE_STRING_INIT;
    unsigned int i;

    te_string_append(&s, "snooper %s", out->running ? "running" : "ended");
    if (!out->running)
        te_string_append(&s, ", exit status %d", out->exit_code);
    for (i = 0; i < out->n_san; i++)
    {
        te_string_append(&s, "\nASan %s %s in %s", out->san[i].kind,
                         out->san[i].access,
                         out->san[i].top[0] != '\0' ? out->san[i].top : "?");
        if (out->san[i].top_from[0] != '\0')
            te_string_append(&s, " from %s", out->san[i].top_from);
    }
    TEST_ARTIFACT("%s", te_string_value(&s));
    te_string_free(&s);
}

void
hotspot_ts_outcome_verdict(const hotspot_ts_outcome *out)
{
    const hotspot_ts_san *san;

    hotspot_ts_outcome_log(out);
    if (out->n_san > 0)
    {
        san = &out->san[0];
        TEST_VERDICT("ASan %s %s in %s", san->kind,
                     san->access[0] != '\0' ? san->access : "access",
                     san->top[0] != '\0' ? san->top : "?");
    }
    if (!out->running)
        TEST_VERDICT("the snooper ended with status %d", out->exit_code);
}

void
hotspot_ts_chart(const char *tool, const char *name, const char *title,
                 double value)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;
    te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_RPS, name,
                          TE_MI_MEAS_AGGR_SINGLE, value,
                          TE_MI_MEAS_MULTIPLIER_PLAIN);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, TE_MI_MEAS_RPS, name);
    te_mi_logger_destroy(logger);
}

void
hotspot_ts_issues_by_dir(const tapi_kernel_issues *src,
                         tapi_kernel_issues *dst)
{
    size_t i;

    tapi_kernel_issues_log(src);
    for (i = 0; i < tapi_kernel_issues_count(src); i++)
    {
        const tapi_kernel_issue *is = te_vec_get(&src->items, i);
        const char              *slash = strrchr(is->subject, '/');
        char                     dir[256];

        if (slash == NULL || slash == is->subject)
            te_strlcpy(dir, is->subject, sizeof(dir));
        else
            te_snprintf(dir, sizeof(dir), "%.*s",
                        (int)(slash - is->subject), is->subject);
        tapi_kernel_issues_add(dst, is->check, dir, "%s", is->subject);
    }
}
