#ifndef TRACE_H
#define TRACE_H

#include <stdint.h>
#include <stdbool.h>
#include <netdb.h>
#include <netinet/in.h>

#define MAX_HOPS             20
#define PROBE_TIMEOUT_MS     600
#define DISCOVERY_TIMEOUT_MS 2000
#define MAX_HOSTS            32

typedef struct {
    int   hop;
    uint32_t ip;
    char  ip_str[INET_ADDRSTRLEN];
    char  hostname[NI_MAXHOST];
    double rtt_ms;
    bool  responded;
} hop_t;

typedef struct {
    hop_t hops[MAX_HOPS];
    int   num_hops;
    bool  reached;
} trace_result_t;

typedef struct {
    uint32_t ip;
    char     ip_str[INET_ADDRSTRLEN];
    char     hostname[NI_MAXHOST];
    double   rtt_ms;
} host_t;

typedef struct {
    host_t hosts[MAX_HOSTS];
    int    count;
    uint32_t subnet;   /* host byte order, /29 base */
} host_list_t;

int trace_route(uint32_t target_ip, trace_result_t *result);
int discover_hosts(uint32_t target_ip, host_list_t *hosts);

#endif /* TRACE_H */
