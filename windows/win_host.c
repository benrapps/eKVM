#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include "win_kvm.h"

int run_win_host(const char *port) {
    const char *listen_port = (port && port[0]) ? port : KVM_DEFAULT_PORT;
    uint16_t port_num = (uint16_t)strtoul(listen_port, NULL, 10);
    if (port_num == 0) port_num = 5000u;

    if (!ensure_windows_firewall_rules(port_num, true)) {
        fprintf(stderr, "Warning: firewall check/repair did not complete; inbound connections may fail.\n");
    }

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    if (getaddrinfo(NULL, listen_port, &hints, &res) != 0) {
        WSACleanup();
        return 1;
    }

    SOCKET listener = INVALID_SOCKET;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        listener = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (listener == INVALID_SOCKET) continue;

        BOOL reuse = TRUE;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
        if (bind(listener, p->ai_addr, (int)p->ai_addrlen) == 0 && listen(listener, 1) == 0) {
            break;
        }
        closesocket(listener);
        listener = INVALID_SOCKET;
    }
    freeaddrinfo(res);

    if (listener == INVALID_SOCKET) {
        fprintf(stderr, "Host failed to bind/listen on port %s.\n", listen_port);
        WSACleanup();
        return 1;
    }

    Win_mdns_handle *mdns = kvm_mdns_register_host("WinKVM-Host", port_num);
    if (mdns) {
        printf("Advertised %s on port %u via mDNS.\n", KVM_MDNS_TYPE, (unsigned)port_num);
    }

    printf("Waiting for peer on port %s...\n", listen_port);
    SOCKET client = accept(listener, NULL, NULL);
    closesocket(listener);

    if (client == INVALID_SOCKET) {
        kvm_mdns_unregister(mdns);
        WSACleanup();
        return 1;
    }

    BOOL nodelay = TRUE;
    setsockopt(client, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));

    int rc = kvm_run_session_loop(client, true);

    closesocket(client);
    kvm_mdns_unregister(mdns);
    WSACleanup();
    return rc;
}
