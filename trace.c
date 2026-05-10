#include "trace.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <netdb.h>

static atomic_uint g_probe_id = 1;

static uint16_t icmp_cksum(void *buf, int len)
{
    uint16_t *p = buf;
    uint32_t  sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len)         sum += *(uint8_t *)p;
    sum  = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return ~(uint16_t)sum;
}

static long now_us(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long)tv.tv_sec * 1000000L + (long)tv.tv_usec;
}

static void resolve_ip(uint32_t ip_net, char *out, size_t outlen)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = ip_net };
    out[0] = '\0';
    getnameinfo((struct sockaddr *)&sa, sizeof(sa), out, outlen,
                NULL, 0, NI_NAMEREQD);
}

/* Build and send an ICMP echo to dest_ip with the given TTL, id, seq. */
static int send_icmp_echo(int sock, uint32_t dest_ip, int ttl,
                           uint16_t id, uint16_t seq)
{
    setsockopt(sock, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));

    struct {
        struct icmphdr hdr;
        uint8_t        data[32];
    } pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.type             = ICMP_ECHO;
    pkt.hdr.un.echo.id       = htons(id);
    pkt.hdr.un.echo.sequence = htons(seq);
    memset(pkt.data, 0x41, sizeof(pkt.data));
    pkt.hdr.checksum = icmp_cksum(&pkt, sizeof(pkt));

    struct sockaddr_in dst = { .sin_family = AF_INET, .sin_addr.s_addr = dest_ip };
    return (int)sendto(sock, &pkt, sizeof(pkt), 0,
                       (struct sockaddr *)&dst, sizeof(dst));
}

/*
 * Wait up to deadline_us for an ICMP packet matching (id, seq).
 * Returns:
 *   ICMP_ECHOREPLY  – target replied directly
 *   ICMP_TIME_EXCEEDED – a router returned TTE with matching inner probe
 *   -1              – timeout or no match
 * Sets *from_ip (network byte order) and *rtt_ms on success.
 */
static int recv_icmp_match(int sock, uint16_t id, uint16_t seq,
                           long t_send, long deadline_us,
                           uint32_t *from_ip, double *rtt_ms)
{
    uint8_t buf[512];
    struct sockaddr_in from;
    socklen_t fromlen;

    while (1) {
        long now = now_us();
        if (now >= deadline_us) return -1;

        long rem = deadline_us - now;
        struct timeval tv = { .tv_sec  = rem / 1000000,
                              .tv_usec = rem % 1000000 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        fromlen = sizeof(from);
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             (struct sockaddr *)&from, &fromlen);
        if (n < 0) return -1;

        long t_recv = now_us();

        /* Raw ICMP receives full IP packet; skip outer IP header. */
        struct iphdr *outer_ip  = (struct iphdr *)buf;
        int           outer_ihl = outer_ip->ihl * 4;
        if (n < (ssize_t)(outer_ihl + (int)sizeof(struct icmphdr)))
            continue;

        struct icmphdr *icmp = (struct icmphdr *)(buf + outer_ihl);

        if (icmp->type == ICMP_ECHOREPLY) {
            if (ntohs(icmp->un.echo.id) != id ||
                ntohs(icmp->un.echo.sequence) != seq)
                continue;
            *from_ip = from.sin_addr.s_addr;
            *rtt_ms  = (t_recv - t_send) / 1000.0;
            return ICMP_ECHOREPLY;
        }

        if (icmp->type == ICMP_TIME_EXCEEDED) {
            /*
             * Payload: [inner IP header][first 8B of inner ICMP]
             * Those 8 bytes contain: type, code, checksum, id, seq.
             */
            size_t inner_off = (size_t)outer_ihl + sizeof(struct icmphdr);
            if ((size_t)n < inner_off + sizeof(struct iphdr) + 8)
                continue;

            struct iphdr *inner_ip  = (struct iphdr *)(buf + inner_off);
            int           inner_ihl = inner_ip->ihl * 4;
            if ((size_t)n < inner_off + (size_t)inner_ihl + 8)
                continue;

            struct icmphdr *inner_icmp =
                (struct icmphdr *)(buf + inner_off + inner_ihl);
            if (ntohs(inner_icmp->un.echo.id) != id ||
                ntohs(inner_icmp->un.echo.sequence) != seq)
                continue;

            *from_ip = from.sin_addr.s_addr;
            *rtt_ms  = (t_recv - t_send) / 1000.0;
            return ICMP_TIME_EXCEEDED;
        }
    }
}

int trace_route(uint32_t target_ip, trace_result_t *result)
{
    memset(result, 0, sizeof(*result));

    uint16_t my_id = (uint16_t)(atomic_fetch_add(&g_probe_id, 1) & 0xffff);
    if (my_id == 0) my_id = 1;

    int send_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    int recv_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (send_sock < 0 || recv_sock < 0) {
        perror("trace_route: socket");
        if (send_sock >= 0) close(send_sock);
        if (recv_sock >= 0) close(recv_sock);
        return -1;
    }

    for (int ttl = 1; ttl <= MAX_HOPS; ttl++) {
        hop_t *hop = &result->hops[ttl - 1];
        hop->hop  = ttl;

        long t_send   = now_us();
        long deadline = t_send + (long)PROBE_TIMEOUT_MS * 1000;

        if (send_icmp_echo(send_sock, target_ip, ttl, my_id, (uint16_t)ttl) < 0) {
            perror("trace_route: sendto");
            break;
        }

        uint32_t from_ip;
        double   rtt;
        int rc = recv_icmp_match(recv_sock, my_id, (uint16_t)ttl,
                                 t_send, deadline, &from_ip, &rtt);

        result->num_hops = ttl;

        if (rc == ICMP_ECHOREPLY || rc == ICMP_TIME_EXCEEDED) {
            hop->ip        = from_ip;
            hop->rtt_ms    = rtt;
            hop->responded = true;
            inet_ntop(AF_INET, &from_ip, hop->ip_str, sizeof(hop->ip_str));

            if (rc == ICMP_ECHOREPLY) {
                result->reached = true;
                break;
            }
        }
    }

    /* Reverse-DNS each hop (best effort; may block briefly per hop). */
    for (int i = 0; i < result->num_hops; i++) {
        if (result->hops[i].responded)
            resolve_ip(result->hops[i].ip,
                       result->hops[i].hostname,
                       sizeof(result->hops[i].hostname));
    }

    close(send_sock);
    close(recv_sock);
    return 0;
}

/* ------------------------------------------------------------------ */

int discover_hosts(uint32_t target_ip, host_list_t *hosts)
{
    memset(hosts, 0, sizeof(*hosts));

    uint16_t my_id = (uint16_t)(atomic_fetch_add(&g_probe_id, 1) & 0xffff);
    if (my_id == 0) my_id = 1;

    uint32_t host_h  = ntohl(target_ip);
    uint32_t subnet  = host_h & 0xFFFFFFF8u; /* /29 */
    hosts->subnet    = subnet;

    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) { perror("discover_hosts: socket"); return -1; }

    /* Per-probe send times for accurate RTT. */
    typedef struct { uint32_t ip_net; long t_send; uint16_t seq; } probe_t;
    probe_t probes[8];
    int np = 0;

    int big_ttl = 128;
    setsockopt(sock, IPPROTO_IP, IP_TTL, &big_ttl, sizeof(big_ttl));

    for (uint32_t ip = subnet; ip < subnet + 8; ip++) {
        if (ip == host_h) continue;

        struct {
            struct icmphdr hdr;
            uint8_t        data[32];
        } pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.hdr.type             = ICMP_ECHO;
        pkt.hdr.un.echo.id       = htons(my_id);
        pkt.hdr.un.echo.sequence = htons((uint16_t)np);
        memset(pkt.data, 0x42, sizeof(pkt.data));
        pkt.hdr.checksum         = icmp_cksum(&pkt, sizeof(pkt));

        struct sockaddr_in dst = {
            .sin_family      = AF_INET,
            .sin_addr.s_addr = htonl(ip)
        };
        probes[np].ip_net = htonl(ip);
        probes[np].seq    = (uint16_t)np;
        sendto(sock, &pkt, sizeof(pkt), 0,
               (struct sockaddr *)&dst, sizeof(dst));
        probes[np].t_send = now_us();
        np++;
    }

    long deadline = now_us() + (long)DISCOVERY_TIMEOUT_MS * 1000;

    while (hosts->count < np) {
        long rem = deadline - now_us();
        if (rem <= 0) break;

        struct timeval tv = { .tv_sec  = rem / 1000000,
                              .tv_usec = rem % 1000000 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        uint8_t buf[512];
        struct sockaddr_in from;
        socklen_t fromlen = sizeof(from);
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             (struct sockaddr *)&from, &fromlen);
        if (n < 0) break;

        long t_recv = now_us();

        struct iphdr   *iph  = (struct iphdr *)buf;
        int             ihl  = iph->ihl * 4;
        if (n < (ssize_t)(ihl + (int)sizeof(struct icmphdr))) continue;

        struct icmphdr *icmp = (struct icmphdr *)(buf + ihl);
        if (icmp->type != ICMP_ECHOREPLY)           continue;
        if (ntohs(icmp->un.echo.id) != my_id)       continue;

        uint16_t seq      = ntohs(icmp->un.echo.sequence);
        if (seq >= (uint16_t)np) continue;

        uint32_t from_ip  = from.sin_addr.s_addr;
        uint32_t from_h   = ntohl(from_ip);

        /* Must be in our /29 */
        if ((from_h & 0xFFFFFFF8u) != subnet) continue;

        /* Deduplicate */
        bool dup = false;
        for (int i = 0; i < hosts->count; i++)
            if (hosts->hosts[i].ip == from_ip) { dup = true; break; }
        if (dup) continue;

        host_t *h = &hosts->hosts[hosts->count++];
        h->ip     = from_ip;
        h->rtt_ms = (t_recv - probes[seq].t_send) / 1000.0;
        inet_ntop(AF_INET, &from.sin_addr, h->ip_str, sizeof(h->ip_str));
        resolve_ip(from_ip, h->hostname, sizeof(h->hostname));
    }

    close(sock);
    return 0;
}
