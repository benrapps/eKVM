#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <windows.h>
#include <windns.h>
#include <string.h>
#include "win_common.h"

#pragma comment(lib, "Dnsapi.lib")

InstanceList discovered_instances = {0, { 0 } };

VOID WINAPI OnServiceRegistered(DWORD Status, PVOID pQueryContext, PDNS_SERVICE_INSTANCE pInstance) {
    if (Status == ERROR_SUCCESS) {
        wprintf(L"Service registered successfully: %s\n", pInstance->pszInstanceName);
    } else {
        wprintf(L"Service registration failed with error: %lu\n", Status);
    }

    if(pInstance) {
        DnsServiceFreeInstance(pInstance);
    }
}

DNS_SERVICE_CANCEL *start_mDNS() {
    WCHAR compName[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(compName, &size);

    WCHAR hostName[256];
    swprintf(hostName, 256, L"%s.local", compName);

    WCHAR serviceInstanceName[512];
    swprintf(serviceInstanceName, 512, L"%s._kvm._tcp.local", compName);

    DNS_SERVICE_INSTANCE *pInstance = DnsServiceConstructInstance(
        serviceInstanceName,
        hostName,
        NULL,
        NULL,
        PORT,
        0,
        0,
        0,
        NULL,
        NULL
    );

    if(!pInstance) {
        printf("[!] Failed to construct service instance.\n");
        return NULL;
    }

    DNS_SERVICE_REGISTER_REQUEST req = { 0 };
    req.Version = DNS_QUERY_REQUEST_VERSION1;
    req.InterfaceIndex = 0;
    req.pServiceInstance = pInstance;
    req.pRegisterCompletionCallback = OnServiceRegistered;
    req.pQueryContext = NULL;
    req.hCredentials = NULL;
    req.unicastEnabled = FALSE;

    DNS_SERVICE_CANCEL *cancelHandle = (DNS_SERVICE_CANCEL *) malloc(sizeof(DNS_SERVICE_CANCEL));
    if(!cancelHandle) {
        printf("[!] Memory allocation for cancel handle failed.\n");
        DnsServiceFreeInstance(pInstance);
        return NULL;
    }
    DWORD status = DnsServiceRegister(&req, cancelHandle);

    if(status != DNS_REQUEST_PENDING) {
        printf("[!] DNS srevice registration failed immediately: %lu\n", status);
        DnsServiceFreeInstance(pInstance);
        return NULL;
    }

    printf("[*] mDNS service registered and broadcasting as %ls:%d\n", hostName, PORT);
    return cancelHandle;
}

int kill_mDNS_service(DNS_SERVICE_CANCEL *cancelHandle) {
    free(cancelHandle);
    printf("[*] mDNS service canceled.\n");
    return 0;
}

VOID WINAPI OnResolveComplete(DWORD Status, PVOID pQueryContext, PDNS_SERVICE_INSTANCE pInstance) {
    if( Status == ERROR_SUCCESS) {
        

        if(pInstance->ip4Address) {
            // wprintf(L"Resolved: %s | Host: %s | Port %u\n", pInstance->pszInstanceName, pInstance->pszHostName, pInstance->wPort);
            IN_ADDR addr;
            addr.S_un.S_addr = *pInstance->ip4Address;
            Instance *newInstance = &discovered_instances.instances[discovered_instances.num_instances++];
            wcscpy_s(newInstance->hostname, MAX_NAME_LENGTH - 1, pInstance->pszHostName);
            newInstance->hostname[MAX_NAME_LENGTH - 1] = '\0'; // Force null termination
            newInstance->ip4Address = addr;
        }
        DnsServiceFreeInstance(pInstance);
    }
}

VOID WINAPI OnBrowseComplete(DWORD Status, PVOID pQueryContext, PDNS_RECORD pDnsRecord) {
    if(Status == ERROR_CANCELLED) {
        return; // normal timeout (only searches for 1 second)
    }
    
    if(Status != ERROR_SUCCESS) {
        printf("[!] Browse failed with error: %lu\n", Status);
        return;
    }

    for(PDNS_RECORD pRec = pDnsRecord; pRec != NULL; pRec = pRec->pNext) {
        if(pRec->wType == DNS_TYPE_PTR) {
            // printf("[*] Found: %s\n", pRec->Data.PTR.pNameHost);

            DNS_SERVICE_RESOLVE_REQUEST resolveReq = { 0 };
            resolveReq.Version = DNS_QUERY_REQUEST_VERSION1;
            resolveReq.InterfaceIndex = 0;
            resolveReq.QueryName = pRec->Data.PTR.pNameHost;
            resolveReq.pResolveCompletionCallback = OnResolveComplete;

            DNS_SERVICE_CANCEL *resolveCancelHandle = { 0 };
            DnsServiceResolve(&resolveReq, &resolveCancelHandle);
        }
    }

    if(pDnsRecord) {
        DnsRecordListFree(pDnsRecord, DnsFreeRecordList);
    }
}

int discover_mDNS_instances(LPVOID param) {
    WorkerContext *context = (WorkerContext *) param;
    DNS_SERVICE_BROWSE_REQUEST browseReq = { 0 };
    browseReq.Version = DNS_QUERY_REQUEST_VERSION1;
    browseReq.InterfaceIndex = 0;
    browseReq.QueryName = L"_kvm._tcp";
    browseReq.pBrowseCallback = OnBrowseComplete;

    DNS_SERVICE_CANCEL cancelHandle = { 0 };

    DWORD status = DnsServiceBrowse(&browseReq, &cancelHandle);

    if(status != DNS_REQUEST_PENDING) {
        printf("[!] DNS service browse failed immediately: %lu\n", status);
        return -1;
    }

    // printf("[*] Searching for _kvm._tcp services on the LAN...\n");

    WaitForSingleObject(context->wake_event, INFINITE);

    DnsServiceBrowseCancel(&cancelHandle);
    return 0;
}