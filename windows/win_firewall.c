#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "win_kvm.h"

static bool run_cmd_ok(const wchar_t *cmd) {
    STARTUPINFOW si = { .cb = sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    wchar_t buf[1536];
    wcsncpy_s(buf, _countof(buf), cmd, _TRUNCATE);

    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return false;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}

static bool rule_matches_exe(const wchar_t *rule_name, const wchar_t *exe_path) {
    wchar_t cmd[2048];
    swprintf(cmd, _countof(cmd),
             L"cmd.exe /c netsh advfirewall firewall show rule name=\"%ls\" | findstr /I /C:\"%ls\" >nul 2>&1",
             rule_name, exe_path);
    return run_cmd_ok(cmd);
}

bool ensure_windows_firewall_rules(uint16_t tcp_port, bool enable_mdns_rule) {
    wchar_t exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, _countof(exe));
    if (n == 0 || n >= (DWORD)_countof(exe)) {
        return false;
    }

    wchar_t tcp_rule[64];
    swprintf(tcp_rule, _countof(tcp_rule), L"WinKVM-TCP-%u", (unsigned)tcp_port);

    bool tcp_ok = false;
    {
        wchar_t q[256];
        swprintf(q, _countof(q),
                 L"cmd.exe /c netsh advfirewall firewall show rule name=\"%ls\" >nul 2>&1",
                 tcp_rule);
        tcp_ok = run_cmd_ok(q) && rule_matches_exe(tcp_rule, exe);
    }

    bool mdns_ok = true;
    if (enable_mdns_rule) {
        mdns_ok = run_cmd_ok(
                      L"cmd.exe /c netsh advfirewall firewall show rule name=\"WinKVM-mDNS\" >nul 2>&1") &&
                  rule_matches_exe(L"WinKVM-mDNS", exe);
    }

    if (tcp_ok && mdns_ok) {
        return true;
    }

    wchar_t params[2600];
    if (enable_mdns_rule) {
        swprintf(params, _countof(params),
                 L"/c netsh advfirewall firewall delete rule name=\"%ls\" >nul 2>&1 & "
                 L"netsh advfirewall firewall add rule name=\"%ls\" dir=in action=allow protocol=TCP localport=%u program=\"%ls\" profile=private & "
                 L"netsh advfirewall firewall delete rule name=\"WinKVM-mDNS\" >nul 2>&1 & "
                 L"netsh advfirewall firewall add rule name=\"WinKVM-mDNS\" dir=in action=allow protocol=UDP localport=5353 program=\"%ls\" profile=private",
                 tcp_rule, tcp_rule, (unsigned)tcp_port, exe, exe);
    } else {
        swprintf(params, _countof(params),
                 L"/c netsh advfirewall firewall delete rule name=\"%ls\" >nul 2>&1 & "
                 L"netsh advfirewall firewall add rule name=\"%ls\" dir=in action=allow protocol=TCP localport=%u program=\"%ls\" profile=private",
                 tcp_rule, tcp_rule, (unsigned)tcp_port, exe);
    }

    SHELLEXECUTEINFOW sei = { .cbSize = sizeof(sei) };
    sei.lpVerb = L"runas";
    sei.lpFile = L"cmd.exe";
    sei.lpParameters = params;
    sei.nShow = SW_HIDE;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;

    if (!ShellExecuteExW(&sei)) {
        return false;
    }
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, INFINITE);
        DWORD code = 1;
        GetExitCodeProcess(sei.hProcess, &code);
        CloseHandle(sei.hProcess);
        return code == 0;
    }
    return true;
}
