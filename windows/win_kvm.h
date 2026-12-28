#ifndef WIN_KVM_H
#define WIN_KVM_H

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>
#include "common.h"

typedef struct Win_mdns_handle Win_mdns_handle;

/* Role entry points */
int run_win_host(const char *port);
int run_win_client(const char *host_or_empty, const char *port);

/* Firewall check + self-heal (win_firewall.c) */
bool ensure_windows_firewall_rules(uint16_t tcp_port, bool enable_mdns_rule);

/* mDNS helpers (win_common.c) */
Win_mdns_handle *kvm_mdns_register_host(const char *instance_name, uint16_t port);
void             kvm_mdns_unregister(Win_mdns_handle *handle);
bool             kvm_mdns_discover_host(char *out_host, size_t host_cap,
                                        char *out_port, size_t port_cap,
                                        DWORD timeout_ms);

/* Socket & session engine (win_common.c) */
bool kvm_send_all(SOCKET s, const void *buf, size_t len);
bool kvm_recv_all(SOCKET s, void *buf, size_t len);
bool kvm_send_frame(SOCKET s, uint16_t msg_type, uint32_t seq,
                    const void *payload, uint32_t payload_len);
void kvm_set_capture_enabled(bool enabled);
void kvm_release_all_remote_keys(void);
int  kvm_run_session_loop(SOCKET sock, bool initial_capture_enabled);

#endif /* WIN_KVM_H */
