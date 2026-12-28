#define _POSIX_C_SOURCE 200809L
#include <netdb.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "linux_kvm.h"

int run_linux_client(const char *host_or_empty, const char *port) {
    char target_host[256] = {0};
    char target_port[16] = {0};
    snprintf(target_port, sizeof(target_port), "%s", (port && port[0]) ? port : KVM_DEFAULT_PORT);

    if (host_or_empty && host_or_empty[0]) {
        snprintf(target_host, sizeof(target_host), "%s", host_or_empty);
    } else {
        printf("Discovering %s via mDNS...\n", KVM_MDNS_TYPE);
        if (!kvm_mdns_discover_host(target_host, sizeof(target_host),
                                    target_port, sizeof(target_port), 5)) {
            fprintf(stderr, "No mDNS host found.\n");
            return 1;
        }
        printf("Discovered %s:%s\n", target_host, target_port);
    }

    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(target_host, target_port, &hints, &res) != 0) {
        return 1;
    }

    int sock = -1;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock < 0) continue;
        if (connect(sock, p->ai_addr, p->ai_addrlen) == 0) break;
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);

    if (sock < 0) {
        fprintf(stderr, "Failed to connect to %s:%s\n", target_host, target_port);
        return 1;
    }

    int nodelay = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    int rc = kvm_run_session_loop(sock, false);
    close(sock);
    return rc;
}
