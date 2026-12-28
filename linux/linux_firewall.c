#define _POSIX_C_SOURCE 200809L
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
#include "linux_kvm.h"

static bool cmd_exists(const char *name) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "command -v %s >/dev/null 2>&1", name);
    return system(cmd) == 0;
}

static bool run_shell_ok(const char *cmd) {
    int rc = system(cmd);
    return rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0;
}

bool ensure_linux_firewall_rules(uint16_t tcp_port, bool enable_mdns_rule) {
    if (cmd_exists("ufw")) {
        char check_tcp[256];
        snprintf(check_tcp, sizeof(check_tcp),
                 "ufw status 2>/dev/null | grep -qE '^%u/tcp[[:space:]]+ALLOW'",
                 (unsigned)tcp_port);
        bool tcp_ok = run_shell_ok(check_tcp);
        bool mdns_ok = !enable_mdns_rule ||
                       run_shell_ok("ufw status 2>/dev/null | grep -qE '^5353/udp[[:space:]]+ALLOW'");

        if (tcp_ok && mdns_ok) return true;

        const char *elev = (geteuid() == 0) ? "" : (cmd_exists("pkexec") ? "pkexec " : "sudo ");
        char fix_cmd[512];
        if (enable_mdns_rule) {
            snprintf(fix_cmd, sizeof(fix_cmd),
                     "%sufw allow %u/tcp && %sufw allow 5353/udp",
                     elev, (unsigned)tcp_port, elev);
        } else {
            snprintf(fix_cmd, sizeof(fix_cmd),
                     "%sufw allow %u/tcp", elev, (unsigned)tcp_port);
        }
        return run_shell_ok(fix_cmd);
    }

    if (cmd_exists("firewall-cmd")) {
        char check_tcp[256];
        snprintf(check_tcp, sizeof(check_tcp),
                 "firewall-cmd --query-port=%u/tcp >/dev/null 2>&1",
                 (unsigned)tcp_port);
        bool tcp_ok = run_shell_ok(check_tcp);
        bool mdns_ok = !enable_mdns_rule ||
                       run_shell_ok("firewall-cmd --query-service=mdns >/dev/null 2>&1");

        if (tcp_ok && mdns_ok) return true;

        const char *elev = (geteuid() == 0) ? "" : (cmd_exists("pkexec") ? "pkexec " : "sudo ");
        char fix_cmd[512];
        if (enable_mdns_rule) {
            snprintf(fix_cmd, sizeof(fix_cmd),
                     "%sfirewall-cmd --permanent --add-port=%u/tcp --add-service=mdns && %sfirewall-cmd --reload",
                     elev, (unsigned)tcp_port, elev);
        } else {
            snprintf(fix_cmd, sizeof(fix_cmd),
                     "%sfirewall-cmd --permanent --add-port=%u/tcp && %sfirewall-cmd --reload",
                     elev, (unsigned)tcp_port, elev);
        }
        return run_shell_ok(fix_cmd);
    }

    /* No managed firewall frontend detected (or raw nftables/iptables). */
    return true;
}
