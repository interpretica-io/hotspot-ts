/** @file
 * @brief hotspot-ts: the DHCP messages of the tests and their parser
 *
 * Pure logic on the engine: the tests build each message here and send
 * it from the socket of a role; what arrives is parsed here, in one
 * place (decision D-9). The parser never reads past the message it got:
 * an option that would run past it is marked malformed.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "HOTSPOT TS DHCP"

#include "te_config.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <arpa/inet.h>

#include "te_defs.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_test.h"
#include "hotspot_ts.h"

/* Offsets in a BOOTP message (RFC 2131, figure 1). */
#define OFF_YIADDR      16
#define OFF_CHADDR      28
#define COOKIE_OFF      HOTSPOT_TS_BOOTP_LEN
#define OPTS_OFF        (HOTSPOT_TS_BOOTP_LEN + 4)

static const uint8_t cookie[4] = { 0x63, 0x82, 0x53, 0x63 };

te_errno
hotspot_ts_mac_parse(const char *str, uint8_t mac[6])
{
    unsigned int b[6];
    char         tail;
    int          i;

    if (sscanf(str, "%x:%x:%x:%x:%x:%x%c", &b[0], &b[1], &b[2], &b[3],
               &b[4], &b[5], &tail) != 6)
        return TE_RC(TE_TAPI, TE_EINVAL);
    for (i = 0; i < 6; i++)
    {
        if (b[i] > 0xff)
            return TE_RC(TE_TAPI, TE_EINVAL);
        mac[i] = b[i];
    }
    return 0;
}

void
hotspot_ts_dhcp_start(te_dbuf *msg, uint8_t type, const char *mac,
                      const char *yiaddr)
{
    uint8_t hdr[HOTSPOT_TS_BOOTP_LEN];
    bool    server = type == HOTSPOT_TS_OFFER || type == HOTSPOT_TS_ACK;

    memset(hdr, 0, sizeof(hdr));
    hdr[0] = server ? 2 : 1;        /* op: BOOTREPLY or BOOTREQUEST */
    hdr[1] = 1;                     /* htype: Ethernet */
    hdr[2] = 6;                     /* hlen */
    hdr[4] = 0x68;                  /* xid */
    hdr[5] = 0x73;
    hdr[6] = 0x74;
    hdr[7] = 0x73;
    if (yiaddr != NULL)
        (void)inet_pton(AF_INET, yiaddr, &hdr[OFF_YIADDR]);
    if (mac != NULL)
        (void)hotspot_ts_mac_parse(mac, &hdr[OFF_CHADDR]);
    te_dbuf_reset(msg);
    te_dbuf_append(msg, hdr, sizeof(hdr));
    te_dbuf_append(msg, cookie, sizeof(cookie));
}

void
hotspot_ts_dhcp_opt(te_dbuf *msg, uint8_t code, const void *val, size_t len)
{
    uint8_t h[2] = { code, (uint8_t)len };

    te_dbuf_append(msg, h, sizeof(h));
    if (len > 0)
        te_dbuf_append(msg, val, len);
}

void
hotspot_ts_dhcp_raw(te_dbuf *msg, const void *bytes, size_t len)
{
    te_dbuf_append(msg, bytes, len);
}

void
hotspot_ts_dhcp_fill(te_dbuf *msg, uint8_t byte, size_t n)
{
    uint8_t chunk[256];

    memset(chunk, byte, sizeof(chunk));
    while (n > 0)
    {
        size_t k = MIN(n, sizeof(chunk));

        te_dbuf_append(msg, chunk, k);
        n -= k;
    }
}

void
hotspot_ts_dhcp_base(te_dbuf *msg, uint8_t type, const char *mac,
                     const char *yiaddr)
{
    static const char host[] = "hotspot-ts";

    hotspot_ts_dhcp_start(msg, type, mac, yiaddr);
    hotspot_ts_dhcp_opt(msg, HOTSPOT_TS_OPT_MSG_TYPE, &type, 1);
    if (type != HOTSPOT_TS_OFFER && type != HOTSPOT_TS_ACK)
        hotspot_ts_dhcp_opt(msg, HOTSPOT_TS_OPT_HOST_NAME, host,
                            strlen(host));
}

void
hotspot_ts_dhcp_end(te_dbuf *msg)
{
    uint8_t end = HOTSPOT_TS_OPT_END;

    te_dbuf_append(msg, &end, 1);
}

void
hotspot_ts_dhcp_agent(te_dbuf *msg, const char *circuit, const char *remote)
{
    uint8_t val[255];
    size_t  cl = strlen(circuit);
    size_t  rl = strlen(remote);
    size_t  n = 0;

    if (cl + rl + 4 > sizeof(val))
        return;
    val[n++] = 1;
    val[n++] = cl;
    memcpy(val + n, circuit, cl);
    n += cl;
    val[n++] = 2;
    val[n++] = rl;
    memcpy(val + n, remote, rl);
    n += rl;
    hotspot_ts_dhcp_opt(msg, HOTSPOT_TS_OPT_AGENT, val, n);
}

void
hotspot_ts_dhcp_parse(const uint8_t *buf, size_t len, hotspot_ts_dhcp *res)
{
    size_t i;

    memset(res, 0, sizeof(*res));
    res->len = len;
    if (len < OPTS_OFF)
        return;
    res->op = buf[0];
    memcpy(res->chaddr, buf + OFF_CHADDR, 6);
    res->cookie = memcmp(buf + COOKIE_OFF, cookie, sizeof(cookie)) == 0;
    if (!res->cookie)
        return;
    for (i = OPTS_OFF; i < len; )
    {
        uint8_t code = buf[i];

        if (code == HOTSPOT_TS_OPT_PAD)
        {
            res->pads++;
            i++;
            continue;
        }
        if (code == HOTSPOT_TS_OPT_END)
        {
            res->end = true;
            for (i++; i < len; i++)
            {
                if (buf[i] != 0)
                    res->after_end++;
            }
            break;
        }
        if (i + 1 >= len || i + 2 + buf[i + 1] > len)
        {
            res->malformed = true;
            break;
        }
        if (res->n_opts < HOTSPOT_TS_MAX_OPTS)
        {
            res->opts[res->n_opts].code = code;
            res->opts[res->n_opts].len = buf[i + 1];
            res->opts[res->n_opts].val = buf + i + 2;
            res->n_opts++;
        }
        i += 2 + buf[i + 1];
    }
}

const hotspot_ts_opt *
hotspot_ts_dhcp_find(const hotspot_ts_dhcp *msg, uint8_t code)
{
    unsigned int i;

    for (i = 0; i < msg->n_opts; i++)
    {
        if (msg->opts[i].code == code)
            return &msg->opts[i];
    }
    return NULL;
}

unsigned int
hotspot_ts_dhcp_count(const hotspot_ts_dhcp *msg, uint8_t code)
{
    unsigned int i;
    unsigned int n = 0;

    for (i = 0; i < msg->n_opts; i++)
        n += msg->opts[i].code == code;
    return n;
}

void
hotspot_ts_dhcp_agent_parse(const hotspot_ts_opt *opt, hotspot_ts_agent *res)
{
    size_t i;

    memset(res, 0, sizeof(*res));
    if (opt == NULL)
        return;
    for (i = 0; i + 2 <= opt->len; )
    {
        uint8_t sub = opt->val[i];
        uint8_t l = opt->val[i + 1];

        if (i + 2 + l > opt->len)
            return;
        if (sub == 1)
            te_snprintf(res->circuit, sizeof(res->circuit), "%.*s", l,
                        (const char *)opt->val + i + 2);
        else if (sub == 2)
            te_snprintf(res->remote, sizeof(res->remote), "%.*s", l,
                        (const char *)opt->val + i + 2);
        i += 2 + l;
    }
    res->ok = i == opt->len;
}

bool
hotspot_ts_dhcp_agent_is_snooper(const hotspot_ts_dhcp *msg,
                                 const char *chaddr, te_string *why)
{
    hotspot_ts_agent ag;
    unsigned int     n = hotspot_ts_dhcp_count(msg, HOTSPOT_TS_OPT_AGENT);

    if (n != 1)
    {
        te_string_append(why, "%u options 82", n);
        return false;
    }
    hotspot_ts_dhcp_agent_parse(hotspot_ts_dhcp_find(msg,
                                                     HOTSPOT_TS_OPT_AGENT),
                                &ag);
    if (!ag.ok)
    {
        te_string_append(why, "malformed option 82");
        return false;
    }
    if (strcmp(ag.circuit, HOTSPOT_TS_CIRCUIT) != 0)
    {
        te_string_append(why, "option 82 is not the snooper's");
        RING("circuit ID of option 82: '%s'", ag.circuit);
        return false;
    }
    if (strcasecmp(ag.remote, chaddr) != 0)
    {
        te_string_append(why, "remote ID is not the chaddr");
        RING("remote ID of option 82: '%s', chaddr %s", ag.remote, chaddr);
        return false;
    }
    return true;
}

void
hotspot_ts_dhcp_log(const char *what, const hotspot_ts_dhcp *msg)
{
    te_string    s = TE_STRING_INIT;
    unsigned int i;

    te_string_append(&s, "%s: %zu bytes, op %u, chaddr "
                     "%02x:%02x:%02x:%02x:%02x:%02x, cookie %s, options:",
                     what, msg->len, msg->op, msg->chaddr[0], msg->chaddr[1],
                     msg->chaddr[2], msg->chaddr[3], msg->chaddr[4],
                     msg->chaddr[5], msg->cookie ? "yes" : "no");
    for (i = 0; i < msg->n_opts; i++)
        te_string_append(&s, " %u(%u)", msg->opts[i].code, msg->opts[i].len);
    if (msg->pads > 0)
        te_string_append(&s, ", %u PAD", msg->pads);
    te_string_append(&s, "%s%s", msg->end ? ", END" : ", no END",
                     msg->malformed ? ", malformed" : "");
    if (msg->after_end > 0)
        te_string_append(&s, ", %zu bytes after END not 0", msg->after_end);
    TEST_ARTIFACT("%s", te_string_value(&s));
    te_string_free(&s);
}

/* What every relayed message must be, whoever sent it. */
static bool
whole(const hotspot_ts_dhcp *msg, uint8_t type, te_string *why)
{
    const hotspot_ts_opt *t;

    if (msg->len == 0)
    {
        te_string_append(why, "no DHCP payload");
        return false;
    }
    if (!msg->cookie)
    {
        te_string_append(why, "no DHCP cookie");
        return false;
    }
    if (msg->malformed)
    {
        te_string_append(why, "an option runs past the message");
        return false;
    }
    t = hotspot_ts_dhcp_find(msg, HOTSPOT_TS_OPT_MSG_TYPE);
    if (t == NULL || t->len != 1 || t->val[0] != type)
    {
        te_string_append(why, "no option 53 of the type sent");
        return false;
    }
    if (!msg->end)
    {
        te_string_append(why, "no END option");
        return false;
    }
    return true;
}

bool
hotspot_ts_dhcp_relayed_ok(const hotspot_ts_dhcp *msg, uint8_t type,
                           const char *chaddr, te_string *why)
{
    return whole(msg, type, why) &&
           hotspot_ts_dhcp_agent_is_snooper(msg, chaddr, why);
}

bool
hotspot_ts_dhcp_reply_ok(const hotspot_ts_dhcp *msg, uint8_t type,
                         te_string *why)
{
    unsigned int n;

    if (!whole(msg, type, why))
        return false;
    n = hotspot_ts_dhcp_count(msg, HOTSPOT_TS_OPT_AGENT);
    if (n != 0)
    {
        te_string_append(why, "option 82 left in the reply");
        return false;
    }
    return true;
}
