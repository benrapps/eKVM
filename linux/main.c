#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "linux_kvm.h"

static void trim_newline(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[--len] = '\0';
    }
}

static void prompt_line(const char *label, char *out, size_t cap) {
    printf("%s", label);
    fflush(stdout);
    if (!fgets(out, (int)cap, stdin)) {
        out[0] = '\0';
        return;
    }
    trim_newline(out);
}

int main(void) {
    char role[16] = {0};
    char host[256] = {0};
    char port[16] = {0};

    prompt_line("Run Linux as (h)ost or (c)lient? ", role, sizeof(role));
    char choice = (char)tolower((unsigned char)role[0]);

    if (choice == 'h') {
        prompt_line("Listen port (blank for 5000): ", port, sizeof(port));
        return run_linux_host(port[0] ? port : KVM_DEFAULT_PORT);
    }
    if (choice == 'c') {
        prompt_line("Host IP/mDNS name (blank for auto-discover): ", host, sizeof(host));
        prompt_line("Port (blank for 5000): ", port, sizeof(port));
        return run_linux_client(host, port[0] ? port : KVM_DEFAULT_PORT);
    }

    fprintf(stderr, "Invalid choice '%s'.\n", role);
    return 1;
}
