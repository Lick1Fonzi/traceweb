#include "http.h"
#include "trace.h"
#include "render.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

typedef struct {
    int      fd;
    uint32_t client_ip;
} conn_t;

/*
 * Extract the first IPv4 address from X-Forwarded-For.
 * localhost.run injects this with the real client IP when tunnelling.
 * Returns 0 if not present or not a valid IPv4.
 */
static uint32_t parse_xff(const char *req)
{
    const char *h = strcasestr(req, "\nX-Forwarded-For:");
    if (!h) h = strcasestr(req, "\nX-Real-IP:");
    if (!h) return 0;
    h = strchr(h, ':') + 1;
    while (*h == ' ') h++;
    char ip[INET_ADDRSTRLEN];
    int i = 0;
    while (*h && *h != ',' && *h != '\r' && *h != '\n' && i < (int)sizeof(ip) - 1)
        ip[i++] = *h++;
    ip[i] = '\0';
    struct in_addr a;
    return inet_pton(AF_INET, ip, &a) == 1 ? a.s_addr : 0;
}

/* Parse the first Request-Line; return 1 if it is GET /. */
static int is_get_root(const char *req)
{
    return strncmp(req, "GET / ", 6) == 0 ||
           strncmp(req, "GET / \r", 7) == 0 ||
           strncmp(req, "GET /\r", 6) == 0 ||
           strncmp(req, "GET /\n", 6) == 0;
}

static void send_404(int fd)
{
    const char resp[] =
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n"
        "\r\n";
    write(fd, resp, sizeof(resp) - 1);
}

static void send_busy(int fd)
{
    const char body[] = "<html><body>scanning...</body></html>";
    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: text/html\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n",
        sizeof(body) - 1);
    write(fd, hdr, hlen);
    write(fd, body, sizeof(body) - 1);
}

/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t        client_ip;
    trace_result_t *trace;
} disc_arg_t;

static void *run_discovery(void *arg)
{
    disc_arg_t  *a     = arg;
    host_list_t *hosts = malloc(sizeof(host_list_t));
    if (hosts) discover_hosts(a->client_ip, hosts);
    return hosts;
}

/* ------------------------------------------------------------------ */

static void *handle_conn(void *arg)
{
    conn_t  *c         = arg;
    int      fd        = c->fd;
    uint32_t client_ip = c->client_ip;
    free(c);

    char req[4096] = {0};
    int  total     = 0;

    /* Read until we see the end of headers. */
    while (total < (int)sizeof(req) - 1) {
        ssize_t n = read(fd, req + total, sizeof(req) - 1 - total);
        if (n <= 0) goto done;
        total += (int)n;
        if (strstr(req, "\r\n\r\n") || strstr(req, "\n\n")) break;
    }

    if (!is_get_root(req)) { send_404(fd); goto done; }

    /* Prefer X-Forwarded-For so tunnels (localhost.run, etc.) reveal the real caller. */
    uint32_t xff = parse_xff(req);
    if (xff) client_ip = xff;

    char cip[INET_ADDRSTRLEN];
    struct in_addr tmp = { .s_addr = client_ip };
    inet_ntop(AF_INET, &tmp, cip, sizeof(cip));
    printf("[+] %s  -- starting traceroute + /29 discovery\n", cip);

    /* Run traceroute and host discovery in parallel. */
    trace_result_t trace;
    disc_arg_t     darg = { .client_ip = client_ip, .trace = &trace };

    pthread_t disc_tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_JOINABLE);
    if (pthread_create(&disc_tid, &attr, run_discovery, &darg) != 0) {
        send_busy(fd);
        pthread_attr_destroy(&attr);
        goto done;
    }
    pthread_attr_destroy(&attr);

    trace_route(client_ip, &trace);

    host_list_t *hosts = NULL;
    pthread_join(disc_tid, (void **)&hosts);

    host_list_t empty;
    memset(&empty, 0, sizeof(empty));
    if (!hosts) hosts = &empty;

    printf("    hops=%d reached=%s  discovered=%d hosts\n",
           trace.num_hops,
           trace.reached ? "yes" : "no",
           hosts->count);

    char *body = render_html(client_ip, &trace, hosts);
    if (hosts != &empty) free(hosts);

    if (!body) goto done;

    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n",
        strlen(body));

    write(fd, hdr, hlen);
    write(fd, body, strlen(body));
    free(body);

done:
    close(fd);
    return NULL;
}

/* ------------------------------------------------------------------ */

void http_serve(int port)
{
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("http_serve: socket"); return; }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family      = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port        = htons((uint16_t)port),
    };
    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("http_serve: bind"); return;
    }
    if (listen(server_fd, 32) < 0) {
        perror("http_serve: listen"); return;
    }

    printf("[traceweb] listening on 0.0.0.0:%d\n", port);

    while (1) {
        struct sockaddr_in client_addr;
        socklen_t clen = sizeof(client_addr);
        int fd = accept(server_fd, (struct sockaddr *)&client_addr, &clen);
        if (fd < 0) { perror("accept"); continue; }

        conn_t *conn = malloc(sizeof(conn_t));
        if (!conn) { close(fd); continue; }
        conn->fd        = fd;
        conn->client_ip = client_addr.sin_addr.s_addr;

        pthread_t tid;
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &a, handle_conn, conn) != 0) {
            free(conn); close(fd);
        }
        pthread_attr_destroy(&a);
    }
}
