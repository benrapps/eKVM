#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "linux_kvm.h"

int run_linux_host(const char *port) {
    const char *listen_port = (port && port[0]) ? port : KVM_DEFAULT_PORT;
    uint16_t port_num = (uint16_t)strtoul(listen_port, NULL, 10);
    if (port_num == 0) port_num = 5000u;

    if (!ensure_linux_firewall_rules(port_num, true)) {
        fprintf(stderr, "Warning: firewall check/repair did not complete.\n");
    }

    int srv = socket(AF_INET6, SOCK_STREAM, 0);
    int v6only = 0;
    setsockopt(srv, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    int reuse = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in6 addr = {0};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr   = in6addr_any;
    addr.sin6_port   = htons(port_num);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv, 1) < 0) {
        perror("bind/listen");
        close(srv);
        return 1;
    }

    Linux_mdns_handle *mdns = kvm_mdns_publish_host("LinuxKVM-Host", port_num);
    printf("Hosting on port %u (mDNS %s)...\n", (unsigned)port_num, KVM_MDNS_TYPE);

    int client = accept(srv, NULL, NULL);
    close(srv);
    if (client < 0) {
        perror("accept");
        kvm_mdns_unpublish(mdns);
        return 1;
    }

    int nodelay = 1;
    setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    int rc = kvm_run_session_loop(client, true);

    close(client);
    kvm_mdns_unpublish(mdns);
    return rc;
}
