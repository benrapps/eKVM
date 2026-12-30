#include <stdio.h>
#include <windows.h>
#include <windns.h>
#include "win_common.h"

#pragma comment(lib, "Ws2_32.lib")

void clear_screen(void) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) return;

    DWORD dwMode = 0;
    if (!GetConsoleMode(hOut, &dwMode)) return;

    // Enable virtual terminal processing if not already active
    if (!(dwMode & ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
        SetConsoleMode(hOut, dwMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }

    // \x1b[2J clears the visible screen, \x1b[3J clears scrollback, \x1b[H moves cursor to top-left
    printf("\x1b[2J\x1b[3J\x1b[H");
    fflush(stdout);
}

int main(int argc, char **argv) {
    printf("Will this be the host device? (y/n): ");
    char host = getchar() == 'y' ? 1 : 0;
    getchar(); // Consume newline character

    if(host) {
        DNS_SERVICE_CANCEL *cancelHandle = start_mDNS();
        if(!cancelHandle) {
            printf("[!] mDNS start failed\n");
            return -1;
        }
        getchar();

        kill_mDNS_service(cancelHandle);
        return 0;
    } else {
        // create worker context so a worker thread keeps the discovery running until an event is signaled (when the user selects a host)
        WorkerContext discovery_thread_context = { 0 };
        discovery_thread_context.wake_event = CreateEventW(NULL, FALSE, FALSE, NULL);
        if(!discovery_thread_context.wake_event) {
            printf("[!] Failed to create wake event: %lu\n", GetLastError());
            return -1;
        }

        HANDLE discovery_thread = CreateThread(NULL, 0, discover_mDNS_instances, &discovery_thread_context, 0, NULL);
        if(discovery_thread == NULL) {
            printf("[!] Failed to create discovery thread: %lu\n", GetLastError());
            CloseHandle(discovery_thread_context.wake_event);
            return -1;
        }

        while(1) {
            // printf("[*] Discovered %d instance(s):\n", discovered_instances.num_instances);
            clear_screen();
            printf("\n");
            for(int i = 0; i < discovered_instances.num_instances; i++) {
                Instance *instance = &discovered_instances.instances[i];
                wprintf(L"(%d) Discovered: %ls | IP: %hs\n", i + 1, instance->hostname, inet_ntoa(instance->ip4Address));
            }
            printf("\nEnter the host to connect to or press `r` to refresh: ");
            char input = getchar();
            getchar(); // Consume newline character

            if(input == 'r') {
                continue;
            }

            input = input - '0';
            if(input < 1 || input > discovered_instances.num_instances) {
                printf("[!] Invalid selection.\n");
                continue;
            } else {
                Instance *instance = &discovered_instances.instances[input - 1];
                wprintf(L"[*] Connecting to %ls at %hs...\n", instance->hostname, inet_ntoa(instance->ip4Address));
                SetEvent(discovery_thread_context.wake_event); // Signal the discovery thread to stop
                WaitForSingleObject(discovery_thread, INFINITE);
                CloseHandle(discovery_thread);
                CloseHandle(discovery_thread_context.wake_event);
                break; //TODO: connect via TCP to the host
            }
        }
        return 0;
    }
}