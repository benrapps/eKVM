#ifndef LINUX_KVM_H
#define LINUX_KVM_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "common.h"

typedef struct Linux_mdns_handle Linux_mdns_handle;

int run_linux_host(const char *port);
int run_linux_client(const char *host_or_empty, const char *port);

bool ensure_linux_firewall_rules(uint16_t tcp_port, bool enable_mdns_rule);

Linux_mdns_handle *kvm_mdns_publish_host(const char *instance_name, uint16_t port);
void               kvm_mdns_unpublish(Linux_mdns_handle *handle);
bool               kvm_mdns_discover_host(char *out_host, size_t host_cap,
                                          char *out_port, size_t port_cap,
                                          int timeout_sec);

bool kvm_send_all(int fd, const void *buf, size_t len);
bool kvm_recv_all(int fd, void *buf, size_t len);
bool kvm_send_frame(int fd, uint16_t msg_type, uint32_t seq,
                    const void *payload, uint32_t payload_len);
void kvm_set_capture_enabled(bool enabled);
int  kvm_run_session_loop(int sock_fd, bool initial_capture_enabled);

#endif /* LINUX_KVM_H */
