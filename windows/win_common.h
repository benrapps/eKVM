#ifndef WIN_COMMON_H
#define WIN_COMMON_H

#include <stdint.h>
#include <windows.h>

typedef struct {
    HANDLE wake_event;
    volatile LONG running;
} WorkerContext;

#define PORT 5000
#define MAX_INSTANCE_SEARCH 10
#define MAX_NAME_LENGTH 256

typedef struct {
    wchar_t hostname[MAX_NAME_LENGTH];
    IN_ADDR ip4Address;
} Instance;

typedef struct {
    uint32_t num_instances;
    Instance instances[MAX_INSTANCE_SEARCH];
} InstanceList;

extern InstanceList discovered_instances;

/*
Function prototypes
*/
DNS_SERVICE_CANCEL *start_mDNS();
int kill_mDNS_service(DNS_SERVICE_CANCEL *cancelHandle);
int discover_mDNS_instances(LPVOID param);

#endif // WIN_COMMON_H