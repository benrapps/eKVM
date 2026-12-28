#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string.h>
#include "win_kvm.h"

int run_win_client(const char *host_or_empty, const char *port) {
    char target_host[256] = {0};
    char target_port[16] = {0};
    snprintf(target_port, sizeof(target_port), "%s", (port && port[0]) ? port : KVM_DEFAULT_PORT);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    if (host_or_empty && host_or_empty[0]) {
        snprintf(target_host, sizeof(target_host), "%s", host_or_empty);
    } else {
        printf("Discovering %s via mDNS...\n", KVM_MDNS_TYPE);
        if (!kvm_mdns_discover_host(target_host, sizeof(target_host),
                                    target_port, sizeof(target_port), 5000)) {
            fprintf(stderr, "No mDNS host found.\n");
            WSACleanup();
            return 1;
        }
        printf("Discovered %s:%s\n", target_host, target_port);
    }

    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(target_host, target_port, &hints, &res) != 0) {
        WSACleanup();
        return 1;
    }

    SOCKET sock = INVALID_SOCKET;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == INVALID_SOCKET) continue;
        if (connect(sock, p->ai_addr, (int)p->ai_addrlen) == 0) break;
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);

    if (sock == INVALID_SOCKET) {
        fprintf(stderr, "Failed to connect to %s:%s.\n", target_host, target_port);
        WSACleanup();
        return 1;
    }

    BOOL nodelay = TRUE;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

    int rc = kvm_run_session_loop(sock, false);

    closesocket(sock);
    WSACleanup();
    return rc;
}
