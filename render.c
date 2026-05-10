#include "render.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <arpa/inet.h>

/* ---- growable string buffer ---------------------------------------- */
typedef struct { char *buf; size_t len; size_t cap; } strbuf_t;

static int sb_init(strbuf_t *sb)
{
    sb->cap = 8192;
    sb->len = 0;
    sb->buf = malloc(sb->cap);
    if (!sb->buf) return -1;
    sb->buf[0] = '\0';
    return 0;
}

static int sb_append(strbuf_t *sb, const char *s)
{
    size_t slen = strlen(s);
    if (sb->len + slen + 1 > sb->cap) {
        size_t ncap = sb->cap + slen + 4096;
        char  *nbuf = realloc(sb->buf, ncap);
        if (!nbuf) return -1;
        sb->buf = nbuf;
        sb->cap = ncap;
    }
    memcpy(sb->buf + sb->len, s, slen + 1);
    sb->len += slen;
    return 0;
}

static int __attribute__((format(printf, 2, 3)))
sb_appendf(strbuf_t *sb, const char *fmt, ...)
{
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    return sb_append(sb, tmp);
}

/* ---- helpers ------------------------------------------------------- */
static bool is_private_ip(uint32_t ip_net)
{
    uint32_t h = ntohl(ip_net);
    return ((h & 0xFF000000u) == 0x7F000000u) ||  /* 127/8     */
           ((h & 0xFF000000u) == 0x0A000000u) ||  /* 10/8      */
           ((h & 0xFFF00000u) == 0xAC100000u) ||  /* 172.16/12 */
           ((h & 0xFFFF0000u) == 0xC0A80000u);    /* 192.168/16*/
}

/* ---- main renderer ------------------------------------------------- */
char *render_html(uint32_t client_ip,
                  const trace_result_t *trace,
                  const host_list_t    *hosts)
{
    char cip[INET_ADDRSTRLEN];
    struct in_addr tmp = { .s_addr = client_ip };
    inet_ntop(AF_INET, &tmp, cip, sizeof(cip));

    strbuf_t sb;
    if (sb_init(&sb) < 0) return NULL;

    /* ---- HTML head + CSS ------------------------------------------ */
    sb_append(&sb,
        "<!DOCTYPE html>\n<html lang='en'>\n<head>\n"
        "<meta charset='utf-8'>\n"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>\n"
        "<title>traceweb</title>\n"
        "<style>\n"
        ":root{--g0:#0d0d0d;--g1:#111811;--g2:#1a2e1a;--g3:#00ff41;"
        "      --g4:#00cc33;--g5:#41ff41;--dim:#445544;--warn:#ff8800;"
        "      --hi:#ffdd00;}\n"
        "* {box-sizing:border-box;margin:0;padding:0;}\n"
        "body{background:var(--g0);color:#c8ffc8;font-family:'Courier New',"
        "     Courier,monospace;padding:2rem 2.5rem;line-height:1.5;}\n"
        "h1{color:var(--g3);font-size:1.3rem;letter-spacing:.12em;"
        "   margin-bottom:.3rem;}\n"
        ".subtitle{color:var(--dim);font-size:.85rem;margin-bottom:2rem;}\n"
        "h2{color:var(--g4);font-size:1rem;margin:2rem 0 .6rem;"
        "   border-bottom:1px solid var(--g2);padding-bottom:.25rem;}\n"
        ".meta{margin-bottom:1.2rem;font-size:.9rem;}\n"
        ".meta span{margin-right:2rem;}\n"
        ".ip  {color:var(--g5);}\n"
        ".val {color:var(--hi);}\n"
        ".ok  {color:var(--g3);}\n"
        ".warn{color:var(--warn);}\n"
        ".dim {color:var(--dim);}\n"
        "table{border-collapse:collapse;width:100%;max-width:860px;"
        "      margin-bottom:1rem;}\n"
        "th{background:var(--g2);color:var(--g3);padding:5px 14px;"
        "   text-align:left;font-weight:normal;letter-spacing:.06em;}\n"
        "td{padding:4px 14px;border-bottom:1px solid #162216;}\n"
        "tr:hover td{background:var(--g1);}\n"
        ".hop-num{color:var(--dim);width:3em;}\n"
        ".rtt{color:var(--hi);text-align:right;width:8em;}\n"
        ".star{color:#333;font-style:italic;}\n"
        ".notice{font-size:.8rem;color:var(--dim);margin-top:3rem;"
        "        border-top:1px solid #1a2e1a;padding-top:.8rem;}\n"
        ".bar{display:inline-block;height:6px;background:var(--g3);"
        "     margin-left:6px;vertical-align:middle;opacity:.7;}\n"
        "</style>\n</head>\n<body>\n"
    );

    /* ---- header ---------------------------------------------------- */
    sb_append(&sb,
        "<h1>&#x2588; traceweb &mdash; network cartography</h1>\n"
        "<p class='subtitle'>server-side TTL probe &rarr; path reconstruction</p>\n"
    );

    /* ---- meta info ------------------------------------------------- */
    const char *nat_note = is_private_ip(client_ip)
        ? "<span class='warn'>(private/LAN address &mdash; traceroute maps your local path)</span>"
        : "<span class='ok'>(public address)</span>";

    sb_appendf(&sb,
        "<div class='meta'>\n"
        "  <span>Client IP: <span class='ip'>%s</span> %s</span>\n"
        "  <span>Hops found: <span class='val'>%d</span></span>\n"
        "  <span>Destination reached: <span class='%s'>%s</span></span>\n"
        "</div>\n",
        cip, nat_note,
        trace->num_hops,
        trace->reached ? "ok" : "warn",
        trace->reached ? "YES" : "NO (ICMP filtered)"
    );

    /* ---- route table ----------------------------------------------- */
    sb_append(&sb,
        "<h2>&#x250F; Route map (server &rarr; you)</h2>\n"
        "<table>\n"
        "<tr><th>#</th><th>Router IP</th><th>Hostname</th><th style='text-align:right'>RTT</th></tr>\n"
    );

    double max_rtt = 0.1;
    for (int i = 0; i < trace->num_hops; i++)
        if (trace->hops[i].responded && trace->hops[i].rtt_ms > max_rtt)
            max_rtt = trace->hops[i].rtt_ms;

    for (int i = 0; i < trace->num_hops; i++) {
        const hop_t *h = &trace->hops[i];
        if (!h->responded) {
            sb_appendf(&sb,
                "<tr><td class='hop-num'>%d</td>"
                "<td colspan='3' class='star'>* * *  (no response)</td></tr>\n",
                h->hop);
            continue;
        }

        int bar_w = (int)(h->rtt_ms / max_rtt * 80);
        if (bar_w < 1) bar_w = 1;

        sb_appendf(&sb,
            "<tr>"
            "<td class='hop-num'>%d</td>"
            "<td class='ip'>%s</td>"
            "<td class='dim'>%s</td>"
            "<td class='rtt'>%.2f ms<span class='bar' style='width:%dpx'></span></td>"
            "</tr>\n",
            h->hop,
            h->ip_str,
            h->hostname[0] ? h->hostname : "&mdash;",
            h->rtt_ms,
            bar_w
        );
    }
    sb_append(&sb, "</table>\n");

    /* ---- host discovery -------------------------------------------- */
    sb_appendf(&sb,
        "<h2>&#x250F; Adjacent host discovery &mdash; /29 subnet %u.%u.%u.%u/29</h2>\n",
        (hosts->subnet >> 24) & 0xff,
        (hosts->subnet >> 16) & 0xff,
        (hosts->subnet >>  8) & 0xff,
         hosts->subnet        & 0xff
    );

    if (hosts->count == 0) {
        sb_append(&sb,
            "<p class='dim'>No ICMP echo replies received from /29 subnet peers.<br>"
            "Hosts may be behind NAT, firewalled, or the /29 is a transit link.</p>\n");
    } else {
        sb_appendf(&sb,
            "<p style='margin-bottom:.5rem'>"
            "Found <span class='val'>%d</span> live host(s):</p>\n"
            "<table>\n"
            "<tr><th>IP</th><th>Hostname</th><th style='text-align:right'>RTT</th></tr>\n",
            hosts->count);
        for (int i = 0; i < hosts->count; i++) {
            const host_t *h = &hosts->hosts[i];
            sb_appendf(&sb,
                "<tr>"
                "<td class='ip'>%s</td>"
                "<td class='dim'>%s</td>"
                "<td class='rtt'>%.2f ms</td>"
                "</tr>\n",
                h->ip_str,
                h->hostname[0] ? h->hostname : "&mdash;",
                h->rtt_ms);
        }
        sb_append(&sb, "</table>\n");
    }

    /* ---- footer ---------------------------------------------------- */
    sb_append(&sb,
        "<p class='notice'>"
        "traceweb &mdash; demonstrating server-side network cartography via TTL probes.<br>"
        "Every web server can do this to its visitors. Requires root / CAP_NET_RAW."
        "</p>\n"
        "</body>\n</html>\n"
    );

    return sb.buf;
}
