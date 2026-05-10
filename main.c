#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include "http.h"

int main(int argc, char *argv[])
{
    int port = 8080;
    if (argc == 2) {
        port = atoi(argv[1]);
        if (port <= 0 || port > 65535) {
            fprintf(stderr, "usage: %s [port]\n", argv[0]);
            return 1;
        }
    }

    signal(SIGPIPE, SIG_IGN);

    printf("traceweb -- server-side network cartography via TTL probes\n");
    printf("requires root (CAP_NET_RAW)\n\n");

    http_serve(port);
    return 0;
}
