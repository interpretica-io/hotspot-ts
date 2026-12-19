/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief hotspot-ts agent RPC library
 *
 * The RPCs of tarpc_hotspot.x.m4. They run in the RPC server of a Test
 * Agent, as root:
 *
 * - hotspot_netns_enter moves the RPC server into the network namespace
 *   of a container, so that rpc_socket(), rpc_bind(), rpc_sendto() and
 *   rpc_recv() of TE act there: the client, the server and the gateway
 *   each have their own stack, as on a real hotspot (decision D-3);
 * - hotspot_bus_sub_start, _read and _stop subscribe to an rbus event in
 *   the mount namespace of the gateway container, with the rbus library
 *   of that container, and hand back the events: the suite stands in for
 *   OneWifi, which subscribes to the event of the snooper (decision D-6);
 * - hotspot_proc_owners reads the UIDs of every process from /proc, for
 *   the host-baseline group;
 * - hotspot_proc_mem reads the memory of the snooper from /proc
 *   (decision D-12).
 */
#define TE_LGR_USER "RPC HOTSPOT"

#include "te_config.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include "te_defs.h"
#include "te_errno.h"
#include "rpc_server.h"
#include "agentlib.h"

/* ---- network namespace ---- */

static te_errno
hotspot_netns_enter(int pid)
{
    char path[64];
    int  fd;
    int  rc;

    if (pid <= 0)
        return TE_RC(TE_RPC, TE_EINVAL);
    snprintf(path, sizeof(path), "/proc/%d/ns/net", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return TE_OS_RC(TE_RPC, errno);
    /* only this thread moves: the RPC server runs its calls on it */
    rc = setns(fd, CLONE_NEWNET);
    close(fd);
    return rc == 0 ? 0 : TE_OS_RC(TE_RPC, errno);
}

TARPC_FUNC_STATIC(hotspot_netns_enter, {},
{
    MAKE_CALL(out->retval = func(in->pid));
    out->common.errno_changed = false;
})

/* ---- rbus subscriber ---- */

/*
 * The part of the public rbus API (rbus.h of rdkcentral/rbus v2.7.0,
 * Apache-2.0) the subscriber needs. The library is not linked: the
 * subscriber loads the one of the gateway container (decision D-6).
 */
typedef void *bus_handle_t;
typedef void *bus_object_t;
typedef void *bus_value_t;
typedef struct bus_event {
    const char  *name;
    int          type;
    bus_object_t data;
} bus_event_t;
typedef void (*bus_handler_t)(bus_handle_t, const bus_event_t *, void *);

typedef int (*bus_open_f)(bus_handle_t *, const char *);
typedef int (*bus_subscribe_f)(bus_handle_t, const char *, bus_handler_t,
                               void *, int);
typedef bus_value_t (*bus_obj_value_f)(bus_object_t, const char *);
typedef char *(*bus_value_str_f)(bus_value_t, char *, size_t);

#define BUS_LIB             "librbus.so.0"
#define BUS_LIB_PATH        "/usr/local/lib/librbus.so.0"
#define BUS_SUB_TIMEOUT_S   10
#define BUS_MAX_SUBS        8
#define BUS_LINE_MAX        512

static struct {
    pid_t   pid;
    int     fd;
    char    buf[8192];
    size_t  len;
} bus_subs[BUS_MAX_SUBS];

static int              bus_wfd = -1;
static bus_value_str_f  bus_value_str;
static bus_obj_value_f  bus_obj_value;

/* One line per event to the parent: "E <name>\t<value>\n". */
static void
bus_handler(bus_handle_t h, const bus_event_t *e, void *sub)
{
    char        line[BUS_LINE_MAX];
    bus_value_t v;
    char       *s = NULL;
    int         n;

    (void)h;
    (void)sub;
    v = bus_obj_value(e->data, NULL);
    if (v != NULL)
        s = bus_value_str(v, NULL, 0);
    n = snprintf(line, sizeof(line), "E %s\t%s\n",
                 e->name != NULL ? e->name : "",
                 s != NULL ? s : "");
    free(s);
    if (n >= (int)sizeof(line))
    {
        n = sizeof(line) - 1;
        line[n - 1] = '\n';
    }
    if (write(bus_wfd, line, n) != n)
        _exit(3);
}

/*
 * The subscriber: a child that enters the network and mount namespaces
 * of the gateway, loads rbus from there, subscribes and stays. Its first line
 * to the parent is "S <rc>" with the return code of the subscription.
 */
static void
bus_child(int pid, const char *event, const char *component, int wfd)
{
    bus_open_f      bus_open;
    bus_subscribe_f bus_subscribe;
    bus_handle_t    h = NULL;
    char            path[64];
    void           *lib;
    int             fd;
    int             rc;

    static const struct { const char *ns; int type; } nss[] = {
        /* the broker may listen on TCP: its network namespace too */
        { "net", CLONE_NEWNET },
        /* setns() of a mount namespace sets the root and the working
         * directory to those of the namespace */
        { "mnt", CLONE_NEWNS },
    };
    unsigned int    i;

    bus_wfd = wfd;
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (i = 0; i < sizeof(nss) / sizeof(nss[0]); i++)
    {
        snprintf(path, sizeof(path), "/proc/%d/ns/%s", pid, nss[i].ns);
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0 || setns(fd, nss[i].type) != 0)
        {
            dprintf(wfd, "X setns %s %d\n", nss[i].ns, errno);
            _exit(2);
        }
        close(fd);
    }
    lib = dlopen(BUS_LIB, RTLD_NOW | RTLD_GLOBAL);
    if (lib == NULL)
        lib = dlopen(BUS_LIB_PATH, RTLD_NOW | RTLD_GLOBAL);
    if (lib == NULL)
    {
        dprintf(wfd, "X dlopen %s\n", dlerror());
        _exit(2);
    }
    bus_open = (bus_open_f)dlsym(lib, "rbus_open");
    bus_subscribe = (bus_subscribe_f)dlsym(lib, "rbusEvent_Subscribe");
    bus_obj_value = (bus_obj_value_f)dlsym(lib, "rbusObject_GetValue");
    bus_value_str = (bus_value_str_f)dlsym(lib, "rbusValue_ToString");
    if (bus_open == NULL || bus_subscribe == NULL || bus_obj_value == NULL ||
        bus_value_str == NULL)
    {
        dprintf(wfd, "X dlsym\n");
        _exit(2);
    }
    rc = bus_open(&h, component);
    if (rc == 0)
        rc = bus_subscribe(h, event, bus_handler, NULL, BUS_SUB_TIMEOUT_S);
    dprintf(wfd, "S %d\n", rc);
    for (;;)
        pause();
}

static int
bus_slot(int handle)
{
    int i;

    for (i = 0; i < BUS_MAX_SUBS; i++)
    {
        if (bus_subs[i].pid > 0 && bus_subs[i].pid == handle)
            return i;
    }
    return -1;
}

/*
 * Read what the subscriber wrote into the buffer of a slot: wait up to
 * timeout_ms for a whole line when there is none yet, then take what
 * else is there without waiting.
 */
static te_errno
bus_fill(int slot, int timeout_ms)
{
    struct pollfd pfd = { .fd = bus_subs[slot].fd, .events = POLLIN };
    ssize_t       n;
    int           prc;

    for (;;)
    {
        bool have = memchr(bus_subs[slot].buf, '\n',
                           bus_subs[slot].len) != NULL;

        prc = poll(&pfd, 1, have ? 0 : timeout_ms);
        if (prc < 0)
            return TE_OS_RC(TE_RPC, errno);
        if (prc == 0)
            return 0;
        if (bus_subs[slot].len >= sizeof(bus_subs[slot].buf) - 1)
            return TE_RC(TE_RPC, TE_ENOBUFS);
        n = read(bus_subs[slot].fd, bus_subs[slot].buf + bus_subs[slot].len,
                 sizeof(bus_subs[slot].buf) - 1 - bus_subs[slot].len);
        if (n < 0)
            return TE_OS_RC(TE_RPC, errno);
        if (n == 0)
            return TE_RC(TE_RPC, TE_ECHILD);
        bus_subs[slot].len += n;
    }
}

/* Take one line out of the buffer of a slot, or return false. */
static bool
bus_line(int slot, char *line, size_t size)
{
    char   *nl = memchr(bus_subs[slot].buf, '\n', bus_subs[slot].len);
    size_t  n;

    if (nl == NULL)
        return false;
    n = nl - bus_subs[slot].buf;
    snprintf(line, size, "%.*s", (int)n, bus_subs[slot].buf);
    memmove(bus_subs[slot].buf, nl + 1, bus_subs[slot].len - n - 1);
    bus_subs[slot].len -= n + 1;
    return true;
}

static void
bus_kill(int slot)
{
    kill(bus_subs[slot].pid, SIGKILL);
    waitpid(bus_subs[slot].pid, NULL, 0);
    close(bus_subs[slot].fd);
    memset(&bus_subs[slot], 0, sizeof(bus_subs[slot]));
}

static te_errno
hotspot_bus_sub_start(int pid, const char *event, const char *component,
                      tarpc_hotspot_bus_sub_start_out *out)
{
    char     line[BUS_LINE_MAX];
    int      fds[2];
    int      slot;
    pid_t    child;
    te_errno rc;

    if (pid <= 0 || event[0] == '\0' || component[0] == '\0')
        return TE_RC(TE_RPC, TE_EINVAL);
    for (slot = 0; slot < BUS_MAX_SUBS && bus_subs[slot].pid > 0; slot++)
        ;
    if (slot == BUS_MAX_SUBS)
        return TE_RC(TE_RPC, TE_ENOSPC);
    if (pipe2(fds, O_CLOEXEC) != 0)
        return TE_OS_RC(TE_RPC, errno);
    child = fork();
    if (child < 0)
    {
        close(fds[0]);
        close(fds[1]);
        return TE_OS_RC(TE_RPC, errno);
    }
    if (child == 0)
    {
        close(fds[0]);
        bus_child(pid, event, component, fds[1]);
        _exit(1);
    }
    close(fds[1]);
    bus_subs[slot].pid = child;
    bus_subs[slot].fd = fds[0];
    bus_subs[slot].len = 0;

    rc = bus_fill(slot, (BUS_SUB_TIMEOUT_S + 5) * 1000);
    if (rc == 0 && !bus_line(slot, line, sizeof(line)))
        rc = TE_RC(TE_RPC, TE_ETIMEDOUT);
    if (rc == 0 && sscanf(line, "S %d", &out->sub_rc) != 1)
    {
        ERROR("rbus subscriber: %s", line);
        rc = TE_RC(TE_RPC, TE_EFAIL);
    }
    if (rc != 0)
    {
        bus_kill(slot);
        return rc;
    }
    out->handle = child;
    return 0;
}

TARPC_FUNC_STATIC(hotspot_bus_sub_start, {},
{
    MAKE_CALL(out->retval = func(in->pid, in->event, in->component, out));
    out->common.errno_changed = false;
})

static te_errno
hotspot_bus_sub_read(int handle, int timeout_ms,
                     tarpc_hotspot_bus_sub_read_out *out)
{
    tarpc_hotspot_bus_event *ev = NULL;
    size_t                   n = 0;
    char                     line[BUS_LINE_MAX];
    int                      slot = bus_slot(handle);
    te_errno                 rc;

    if (slot < 0)
        return TE_RC(TE_RPC, TE_ENOENT);
    rc = bus_fill(slot, timeout_ms);
    while (rc == 0 && bus_line(slot, line, sizeof(line)))
    {
        tarpc_hotspot_bus_event *nev;
        char                    *tab;

        if (strncmp(line, "E ", 2) != 0 ||
            (tab = strchr(line + 2, '\t')) == NULL)
        {
            ERROR("rbus subscriber: unknown line '%s'", line);
            rc = TE_RC(TE_RPC, TE_EPROTO);
            break;
        }
        nev = realloc(ev, (n + 1) * sizeof(*ev));
        if (nev == NULL)
        {
            rc = TE_RC(TE_RPC, TE_ENOMEM);
            break;
        }
        ev = nev;
        *tab = '\0';
        ev[n].ev_name = strdup(line + 2);
        ev[n].ev_value = strdup(tab + 1);
        n++;
    }
    out->events.events_val = ev;
    out->events.events_len = n;
    return rc;
}

TARPC_FUNC_STATIC(hotspot_bus_sub_read, {},
{
    MAKE_CALL(out->retval = func(in->handle, in->timeout_ms, out));
    out->common.errno_changed = false;
})

static te_errno
hotspot_bus_sub_stop(int handle)
{
    int slot = bus_slot(handle);

    if (slot < 0)
        return TE_RC(TE_RPC, TE_ENOENT);
    bus_kill(slot);
    return 0;
}

TARPC_FUNC_STATIC(hotspot_bus_sub_stop, {},
{
    MAKE_CALL(out->retval = func(in->handle));
    out->common.errno_changed = false;
})

/* ---- /proc ---- */

static bool
is_pid_dir(const char *name)
{
    const char *c;

    for (c = name; *c != '\0' && isdigit((unsigned char)*c); c++)
        ;
    return *c == '\0' && name[0] != '\0';
}

/* Read the Name:, Uid:, VmRSS: and VmHWM: lines of /proc/<pid>/status. */
static bool
read_status(const char *pid_dir, tarpc_hotspot_proc_entry *e,
            unsigned int *rss, unsigned int *hwm)
{
    char  path[288];
    char  line[256];
    FILE *f;
    bool  have_uid = false;

    snprintf(path, sizeof(path), "/proc/%s/status", pid_dir);
    f = fopen(path, "r");
    if (f == NULL)
        return false;
    while (fgets(line, sizeof(line), f) != NULL)
    {
        if (strncmp(line, "Name:", 5) == 0 && e != NULL)
        {
            char *s = line + 5;
            char *end;

            while (*s == ' ' || *s == '\t')
                s++;
            end = s + strcspn(s, "\n");
            *end = '\0';
            free(e->name);
            e->name = strdup(s);
        }
        else if (strncmp(line, "Uid:", 4) == 0 && e != NULL)
        {
            unsigned int r, eu, s, fs;

            if (sscanf(line + 4, "%u %u %u %u", &r, &eu, &s, &fs) == 4)
            {
                e->ruid = r;
                e->euid = eu;
                e->suid = s;
                e->fsuid = fs;
                have_uid = true;
            }
        }
        else if (strncmp(line, "VmRSS:", 6) == 0 && rss != NULL)
        {
            have_uid = sscanf(line + 6, "%u", rss) == 1;
        }
        else if (strncmp(line, "VmHWM:", 6) == 0 && hwm != NULL)
        {
            (void)sscanf(line + 6, "%u", hwm);
        }
    }
    fclose(f);
    return e != NULL ? have_uid && e->name != NULL : have_uid;
}

static te_errno
hotspot_proc_owners(tarpc_hotspot_proc_owners_out *out)
{
    tarpc_hotspot_proc_entry *procs = NULL;
    size_t                    n = 0;
    size_t                    cap = 0;
    struct dirent            *de;
    DIR                      *d;

    d = opendir("/proc");
    if (d == NULL)
    {
        out->no_proc = true;
        return 0;
    }
    while ((de = readdir(d)) != NULL)
    {
        tarpc_hotspot_proc_entry e;

        if (!is_pid_dir(de->d_name))
            continue;
        memset(&e, 0, sizeof(e));
        e.pid = atoi(de->d_name);
        /* a process that exits during the walk is not an error */
        if (!read_status(de->d_name, &e, NULL, NULL))
        {
            free(e.name);
            continue;
        }
        if (n == cap)
        {
            size_t                    ncap = cap == 0 ? 256 : cap * 2;
            tarpc_hotspot_proc_entry *np = realloc(procs, ncap * sizeof(*np));

            if (np == NULL)
            {
                free(e.name);
                closedir(d);
                out->procs.procs_val = procs;
                out->procs.procs_len = n;
                return TE_RC(TE_RPC, TE_ENOMEM);
            }
            procs = np;
            cap = ncap;
        }
        procs[n++] = e;
    }
    closedir(d);
    out->procs.procs_val = procs;
    out->procs.procs_len = n;
    return 0;
}

TARPC_FUNC_STATIC(hotspot_proc_owners, {},
{
    UNUSED(in);
    MAKE_CALL(out->retval = func(out));
    out->common.errno_changed = false;
})

/* The PID namespace of a process, as the kernel names it. */
static bool
pid_ns(const char *pid_dir, char *buf, size_t size)
{
    char    path[288];
    ssize_t n;

    snprintf(path, sizeof(path), "/proc/%s/ns/pid", pid_dir);
    n = readlink(path, buf, size - 1);
    if (n <= 0)
        return false;
    buf[n] = '\0';
    return true;
}

static te_errno
hotspot_proc_mem(int ns_pid, const char *comm,
                 tarpc_hotspot_proc_mem_out *out)
{
    char           ns[64];
    char           want[64];
    char           path[288];
    char           name[64];
    struct dirent *de;
    DIR           *d;
    unsigned int   found = 0;

    if (ns_pid <= 0 || comm[0] == '\0')
        return TE_RC(TE_RPC, TE_EINVAL);
    snprintf(name, sizeof(name), "%d", ns_pid);
    if (!pid_ns(name, want, sizeof(want)))
        return TE_OS_RC(TE_RPC, errno);
    d = opendir("/proc");
    if (d == NULL)
        return TE_OS_RC(TE_RPC, errno);
    while ((de = readdir(d)) != NULL)
    {
        FILE        *f;
        unsigned int rss = 0;
        unsigned int hwm = 0;

        if (!is_pid_dir(de->d_name))
            continue;
        snprintf(path, sizeof(path), "/proc/%s/comm", de->d_name);
        f = fopen(path, "r");
        if (f == NULL)
            continue;
        if (fgets(name, sizeof(name), f) == NULL)
            name[0] = '\0';
        fclose(f);
        name[strcspn(name, "\n")] = '\0';
        /* the kernel keeps 15 bytes of the name */
        if (strncmp(name, comm, strlen(name)) != 0 || name[0] == '\0')
            continue;
        if (!pid_ns(de->d_name, ns, sizeof(ns)) || strcmp(ns, want) != 0)
            continue;
        if (!read_status(de->d_name, NULL, &rss, &hwm))
            continue;
        if (found++ == 0)
        {
            out->pid = atoi(de->d_name);
            out->rss_kb = rss;
            out->hwm_kb = hwm;
        }
    }
    closedir(d);
    if (found == 0)
        return TE_RC(TE_RPC, TE_ENOENT);
    if (found > 1)
        return TE_RC(TE_RPC, TE_EEXIST);
    return 0;
}

TARPC_FUNC_STATIC(hotspot_proc_mem, {},
{
    MAKE_CALL(out->retval = func(in->ns_pid, in->comm, out));
    out->common.errno_changed = false;
})
