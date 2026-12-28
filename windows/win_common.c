#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windns.h>
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "win_kvm.h"

#define TX_QUEUE_CAP 1024u
static const ULONG_PTR KVM_INJECT_TAG = 0x4B564D31u;

typedef struct {
    CRITICAL_SECTION lock;
    HANDLE           has_items;
    Input_payload    items[TX_QUEUE_CAP];
    size_t           head;
    size_t           tail;
    volatile bool    stop;
} Tx_queue;

typedef struct {
    SOCKET          sock;
    Tx_queue       *tx;
    volatile LONG  *running;
} Net_ctx;

struct Win_mdns_handle {
    HMODULE h_dnsapi;
    DNS_SERVICE_INSTANCE instance;
    DNS_SERVICE_REGISTER_REQUEST req;
    bool registered;
};

static Tx_queue       g_tx;
static HHOOK          g_mouse_hook = NULL;
static HHOOK          g_kbd_hook   = NULL;
static volatile LONG  g_capture_enabled = 0;
static volatile LONG  g_session_running = 0;
static uint32_t       g_mouse_buttons   = 0;

/* Track pressed keys so MSG_RELEASE_ALL can cleanly release modifiers */
static bool g_key_down[256] = {0};
static bool g_key_ext[256]  = {0};

static bool tx_push(const Input_payload *ev) {
    EnterCriticalSection(&g_tx.lock);
    size_t next = (g_tx.head + 1u) % TX_QUEUE_CAP;
    if (next == g_tx.tail) {
        LeaveCriticalSection(&g_tx.lock);
        return false;
    }
    g_tx.items[g_tx.head] = *ev;
    g_tx.head = next;
    LeaveCriticalSection(&g_tx.lock);
    SetEvent(g_tx.has_items);
    return true;
}

static bool tx_pop(Input_payload *out, DWORD timeout_ms) {
    if (WaitForSingleObject(g_tx.has_items, timeout_ms) != WAIT_OBJECT_0) {
        return false;
    }
    EnterCriticalSection(&g_tx.lock);
    if (g_tx.tail == g_tx.head) {
        LeaveCriticalSection(&g_tx.lock);
        return false;
    }
    *out = g_tx.items[g_tx.tail];
    g_tx.tail = (g_tx.tail + 1u) % TX_QUEUE_CAP;
    if (g_tx.tail != g_tx.head) {
        SetEvent(g_tx.has_items);
    }
    LeaveCriticalSection(&g_tx.lock);
    return true;
}

bool kvm_send_all(SOCKET s, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        size_t rem = len - sent;
        int chunk = (int)(rem > 0x7fffffffu ? 0x7fffffffu : rem);
        int n = send(s, (const char *)(p + sent), chunk, 0);
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

bool kvm_recv_all(SOCKET s, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        size_t rem = len - got;
        int chunk = (int)(rem > 0x7fffffffu ? 0x7fffffffu : rem);
        int n = recv(s, (char *)(p + got), chunk, 0);
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

bool kvm_send_frame(SOCKET s, uint16_t msg_type, uint32_t seq,
                    const void *payload, uint32_t payload_len) {
    Packet_header hdr = {
        .magic       = KVM_MAGIC,
        .version     = KVM_VERSION,
        .msg_type    = msg_type,
        .payload_len = payload_len,
        .seq         = seq
    };
    uint8_t wire_hdr[KVM_HEADER_WIRE_SIZE];
    kvm_serialize_header(wire_hdr, &hdr);
    if (!kvm_send_all(s, wire_hdr, sizeof(wire_hdr))) return false;
    if (payload_len > 0 && payload != NULL) {
        if (!kvm_send_all(s, payload, payload_len)) return false;
    }
    return true;
}

void kvm_set_capture_enabled(bool enabled) {
    InterlockedExchange(&g_capture_enabled, enabled ? 1 : 0);
}

void kvm_release_all_remote_keys(void) {
    INPUT inputs[256];
    UINT count = 0;
    for (int code = 0; code < 256; ++code) {
        if (g_key_down[code]) {
            INPUT in = {0};
            in.type = KVM_INPUT_KEYBOARD;
            in.ki.wScan = (WORD)code;
            in.ki.dwFlags = KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP |
                            (g_key_ext[code] ? KEYEVENTF_EXTENDEDKEY : 0u);
            in.ki.dwExtraInfo = KVM_INJECT_TAG;
            inputs[count++] = in;
            g_key_down[code] = false;
            g_key_ext[code] = false;
        }
    }
    if (count > 0) {
        SendInput(count, inputs, sizeof(INPUT));
    }
}

static void inject_remote_input(const Input_payload *ev) {
    if (ev->type == KVM_INPUT_MOUSE) {
        const Mouse_payload *m = &ev->data.mouse;
        INPUT batch[4];
        UINT n = 0;

        if (m->dx != 0 || m->dy != 0 || m->is_absolute) {
            INPUT in = {0};
            in.type = KVM_INPUT_MOUSE;
            in.mi.dx = m->dx;
            in.mi.dy = m->dy;
            in.mi.dwFlags = m->is_absolute ? (MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE)
                                           : MOUSEEVENTF_MOVE;
            in.mi.dwExtraInfo = KVM_INJECT_TAG;
            batch[n++] = in;
        }
        if (m->wheel_v != 0) {
            INPUT in = {0};
            in.type = KVM_INPUT_MOUSE;
            in.mi.mouseData = (DWORD)(int32_t)m->wheel_v;
            in.mi.dwFlags = MOUSEEVENTF_WHEEL;
            in.mi.dwExtraInfo = KVM_INJECT_TAG;
            batch[n++] = in;
        }
        if (m->wheel_h != 0) {
            INPUT in = {0};
            in.type = KVM_INPUT_MOUSE;
            in.mi.mouseData = (DWORD)(int32_t)m->wheel_h;
            in.mi.dwFlags = MOUSEEVENTF_HWHEEL;
            in.mi.dwExtraInfo = KVM_INJECT_TAG;
            batch[n++] = in;
        }
        if (n > 0) {
            SendInput(n, batch, sizeof(INPUT));
        }

        /* Button state delta injection */
        static uint32_t prev_btns = 0;
        uint32_t changed = m->buttons ^ prev_btns;
        if (changed != 0) {
            struct { uint32_t mask, down_flag, up_flag, xdata; } map[] = {
                { MOUSE_BTN_LEFT,   MOUSEEVENTF_LEFTDOWN,   MOUSEEVENTF_LEFTUP,   0 },
                { MOUSE_BTN_RIGHT,  MOUSEEVENTF_RIGHTDOWN,  MOUSEEVENTF_RIGHTUP,  0 },
                { MOUSE_BTN_MIDDLE, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, 0 },
                { MOUSE_BTN_X1,     MOUSEEVENTF_XDOWN,      MOUSEEVENTF_XUP,      XBUTTON1 },
                { MOUSE_BTN_X2,     MOUSEEVENTF_XDOWN,      MOUSEEVENTF_XUP,      XBUTTON2 },
            };
            INPUT b_in[5] = {0};
            UINT bn = 0;
            for (size_t i = 0; i < 5; ++i) {
                if (changed & map[i].mask) {
                    bool is_down = (m->buttons & map[i].mask) != 0;
                    b_in[bn].type = KVM_INPUT_MOUSE;
                    b_in[bn].mi.dwFlags = is_down ? map[i].down_flag : map[i].up_flag;
                    b_in[bn].mi.mouseData = map[i].xdata;
                    b_in[bn].mi.dwExtraInfo = KVM_INJECT_TAG;
                    bn++;
                }
            }
            if (bn > 0) SendInput(bn, b_in, sizeof(INPUT));
            prev_btns = m->buttons;
        }
    } else if (ev->type == KVM_INPUT_KEYBOARD) {
        const Keyboard_payload *k = &ev->data.keyboard;
        WORD sc = (WORD)(k->code & 0xFFu);
        bool is_up = (k->state == 0u);
        INPUT in = {0};
        in.type = KVM_INPUT_KEYBOARD;
        in.ki.wScan = sc;
        in.ki.dwFlags = KEYEVENTF_SCANCODE |
                        (is_up ? KEYEVENTF_KEYUP : 0u) |
                        ((k->flags & KBD_EXTENDED) ? KEYEVENTF_EXTENDEDKEY : 0u);
        in.ki.dwExtraInfo = KVM_INJECT_TAG;
        SendInput(1, &in, sizeof(INPUT));

        if (!is_up) {
            g_key_down[sc] = true;
            g_key_ext[sc] = (k->flags & KBD_EXTENDED) != 0;
        } else {
            g_key_down[sc] = false;
            g_key_ext[sc] = false;
        }
    }
}

static LRESULT CALLBACK LowLevelMouseProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && InterlockedCompareExchange(&g_capture_enabled, 0, 0)) {
        const MSLLHOOKSTRUCT *ms = (const MSLLHOOKSTRUCT *)lParam;
        if (ms->dwExtraInfo != KVM_INJECT_TAG) {
            static bool has_prev = false;
            static POINT prev = {0, 0};

            Input_payload ev = {0};
            ev.type = KVM_INPUT_MOUSE;
            if (!has_prev) {
                prev = ms->pt;
                has_prev = true;
            }
            ev.data.mouse.dx = (int32_t)(ms->pt.x - prev.x);
            ev.data.mouse.dy = (int32_t)(ms->pt.y - prev.y);
            prev = ms->pt;

            switch (wParam) {
                case WM_LBUTTONDOWN: g_mouse_buttons |= MOUSE_BTN_LEFT;   break;
                case WM_LBUTTONUP:   g_mouse_buttons &= ~MOUSE_BTN_LEFT;  break;
                case WM_RBUTTONDOWN: g_mouse_buttons |= MOUSE_BTN_RIGHT;  break;
                case WM_RBUTTONUP:   g_mouse_buttons &= ~MOUSE_BTN_RIGHT; break;
                case WM_MBUTTONDOWN: g_mouse_buttons |= MOUSE_BTN_MIDDLE; break;
                case WM_MBUTTONUP:   g_mouse_buttons &= ~MOUSE_BTN_MIDDLE;break;
                case WM_XBUTTONDOWN:
                    g_mouse_buttons |= (HIWORD(ms->mouseData) == XBUTTON1) ? MOUSE_BTN_X1 : MOUSE_BTN_X2;
                    break;
                case WM_XBUTTONUP:
                    g_mouse_buttons &= ~((HIWORD(ms->mouseData) == XBUTTON1) ? MOUSE_BTN_X1 : MOUSE_BTN_X2);
                    break;
                case WM_MOUSEWHEEL:
                    ev.data.mouse.wheel_v = (int16_t)GET_WHEEL_DELTA_WPARAM(ms->mouseData);
                    break;
                case WM_MOUSEHWHEEL:
                    ev.data.mouse.wheel_h = (int16_t)GET_WHEEL_DELTA_WPARAM(ms->mouseData);
                    break;
                default:
                    break;
            }
            ev.data.mouse.buttons = g_mouse_buttons;
            tx_push(&ev);
        }
    }
    return CallNextHookEx(g_mouse_hook, nCode, wParam, lParam);
}

static LRESULT CALLBACK LowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && InterlockedCompareExchange(&g_capture_enabled, 0, 0)) {
        const KBDLLHOOKSTRUCT *ks = (const KBDLLHOOKSTRUCT *)lParam;
        if (ks->dwExtraInfo != KVM_INJECT_TAG) {
            Input_payload ev = {0};
            ev.type = KVM_INPUT_KEYBOARD;
            ev.data.keyboard.code = ks->scanCode;
            if (ks->flags & LLKHF_EXTENDED) {
                ev.data.keyboard.flags |= KBD_EXTENDED;
            }
            if (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN) {
                ev.data.keyboard.state = 1u;
            } else if (wParam == WM_KEYUP || wParam == WM_SYSKEYUP) {
                ev.data.keyboard.state = 0u;
            }
            tx_push(&ev);
        }
    }
    return CallNextHookEx(g_kbd_hook, nCode, wParam, lParam);
}

static DWORD WINAPI tx_thread_proc(LPVOID param) {
    Net_ctx *ctx = (Net_ctx *)param;
    uint32_t seq = 1u;

    while (!ctx->tx->stop && InterlockedCompareExchange(ctx->running, 0, 0)) {
        Input_payload ev;
        if (!tx_pop(&ev, 100)) continue;

        uint8_t wire_ev[KVM_INPUT_WIRE_SIZE];
        kvm_serialize_input(wire_ev, &ev);
        if (!kvm_send_frame(ctx->sock, MSG_INPUT, seq++, wire_ev, sizeof(wire_ev))) {
            break;
        }
    }
    InterlockedExchange(ctx->running, 0);
    return 0;
}

static DWORD WINAPI rx_thread_proc(LPVOID param) {
    Net_ctx *ctx = (Net_ctx *)param;
    uint32_t seq = 100000u;

    while (InterlockedCompareExchange(ctx->running, 0, 0)) {
        uint8_t wire_hdr[KVM_HEADER_WIRE_SIZE];
        if (!kvm_recv_all(ctx->sock, wire_hdr, sizeof(wire_hdr))) break;

        Packet_header hdr;
        kvm_deserialize_header(wire_hdr, &hdr);
        if (hdr.magic != KVM_MAGIC || hdr.version != KVM_VERSION || hdr.payload_len > 4096u) {
            break;
        }

        if (hdr.msg_type == MSG_INPUT && hdr.payload_len == KVM_INPUT_WIRE_SIZE) {
            uint8_t wire_ev[KVM_INPUT_WIRE_SIZE];
            if (!kvm_recv_all(ctx->sock, wire_ev, sizeof(wire_ev))) break;
            Input_payload ev;
            kvm_deserialize_input(wire_ev, &ev);
            inject_remote_input(&ev);
        } else if (hdr.msg_type == MSG_RELEASE_ALL) {
            kvm_release_all_remote_keys();
        } else if (hdr.msg_type == MSG_PING) {
            kvm_send_frame(ctx->sock, MSG_PONG, seq++, NULL, 0);
        } else if (hdr.payload_len > 0) {
            uint8_t drain[256];
            uint32_t rem = hdr.payload_len;
            while (rem > 0) {
                uint32_t chunk = rem > sizeof(drain) ? (uint32_t)sizeof(drain) : rem;
                if (!kvm_recv_all(ctx->sock, drain, chunk)) { rem = 0; goto done; }
                rem -= chunk;
            }
        }
    }
done:
    InterlockedExchange(ctx->running, 0);
    return 0;
}

int kvm_run_session_loop(SOCKET sock, bool initial_capture_enabled) {
    InitializeCriticalSection(&g_tx.lock);
    g_tx.has_items = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_tx.head = g_tx.tail = 0;
    g_tx.stop = false;

    kvm_set_capture_enabled(initial_capture_enabled);
    InterlockedExchange(&g_session_running, 1);

    g_mouse_hook = SetWindowsHookExW(WH_MOUSE_LL, LowLevelMouseProc, GetModuleHandleW(NULL), 0);
    g_kbd_hook   = SetWindowsHookExW(WH_KEYBOARD_LL, LowLevelKeyboardProc, GetModuleHandleW(NULL), 0);

    Net_ctx ctx = { .sock = sock, .tx = &g_tx, .running = &g_session_running };
    HANDLE tx_t = CreateThread(NULL, 0, tx_thread_proc, &ctx, 0, NULL);
    HANDLE rx_t = CreateThread(NULL, 0, rx_thread_proc, &ctx, 0, NULL);

    MSG msg;
    while (InterlockedCompareExchange(&g_session_running, 0, 0) &&
           GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_tx.stop = true;
    SetEvent(g_tx.has_items);
    shutdown(sock, SD_BOTH);

    WaitForSingleObject(tx_t, INFINITE);
    WaitForSingleObject(rx_t, INFINITE);
    CloseHandle(tx_t);
    CloseHandle(rx_t);

    if (g_mouse_hook) { UnhookWindowsHookEx(g_mouse_hook); g_mouse_hook = NULL; }
    if (g_kbd_hook)   { UnhookWindowsHookEx(g_kbd_hook);   g_kbd_hook = NULL; }

    kvm_release_all_remote_keys();
    CloseHandle(g_tx.has_items);
    DeleteCriticalSection(&g_tx.lock);
    return 0;
}

/* --- mDNS (DNS-SD via runtime-loaded dnsapi.dll for SDK compatibility) --- */

typedef DWORD (WINAPI *PFN_DnsServiceRegister)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD (WINAPI *PFN_DnsServiceDeRegister)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD (WINAPI *PFN_DnsServiceBrowse)(PDNS_SERVICE_BROWSE_REQUEST, PDNS_SERVICE_CANCEL);

typedef struct {
    HANDLE done_event;
    bool   found;
    wchar_t host[DNS_MAX_NAME_BUFFER_LENGTH];
    WORD    port;
} Browse_state;

static VOID WINAPI on_mdns_browse(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst) {
    Browse_state *st = (Browse_state *)ctx;
    if (status == ERROR_SUCCESS && inst && inst->pszHostName) {
        wcsncpy_s(st->host, _countof(st->host), inst->pszHostName, _TRUNCATE);
        st->port = inst->wPort;
        st->found = true;
        SetEvent(st->done_event);
    }
    if (inst) {
        /* DnsServiceFreeInstance if needed */
    }
}

Win_mdns_handle *kvm_mdns_register_host(const char *instance_name, uint16_t port) {
    HMODULE mod = LoadLibraryW(L"dnsapi.dll");
    if (!mod) return NULL;

    PFN_DnsServiceRegister pReg = (PFN_DnsServiceRegister)GetProcAddress(mod, "DnsServiceRegister");
    if (!pReg) { FreeLibrary(mod); return NULL; }

    Win_mdns_handle *h = (Win_mdns_handle *)calloc(1, sizeof(*h));
    if (!h) { FreeLibrary(mod); return NULL; }
    h->h_dnsapi = mod;

    wchar_t w_inst[128], w_host[MAX_COMPUTERNAME_LENGTH + 16], w_fqdn[256];
    DWORD comp_len = MAX_COMPUTERNAME_LENGTH + 1;
    wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1] = L"win-kvm";
    GetComputerNameW(comp, &comp_len);

    MultiByteToWideChar(CP_UTF8, 0, instance_name ? instance_name : "WinKVM", -1, w_inst, 128);
    swprintf(w_fqdn, 256, L"%ls._kvm._tcp.local.", w_inst);
    swprintf(w_host, _countof(w_host), L"%ls.local.", comp);

    h->instance.pszInstanceName = _wcsdup(w_fqdn);
    h->instance.pszHostName     = _wcsdup(w_host);
    h->instance.wPort           = port;

    h->req.Version                     = DNS_QUERY_REQUEST_VERSION1;
    h->req.InterfaceIndex              = 0;
    h->req.pServiceInstance            = &h->instance;
    h->req.pRegisterCompletionCallback = NULL;
    h->req.pQueryContext               = NULL;
    h->req.hCredentials                = NULL;

    if (pReg(&h->req, NULL) == DNS_REQUEST_PENDING) {
        h->registered = true;
        return h;
    }

    free(h->instance.pszInstanceName);
    free(h->instance.pszHostName);
    free(h);
    FreeLibrary(mod);
    return NULL;
}

void kvm_mdns_unregister(Win_mdns_handle *handle) {
    if (!handle) return;
    PFN_DnsServiceDeRegister pDereg =
        (PFN_DnsServiceDeRegister)GetProcAddress(handle->h_dnsapi, "DnsServiceDeRegister");
    if (pDereg && handle->registered) {
        pDereg(&handle->req, NULL);
    }
    free(handle->instance.pszInstanceName);
    free(handle->instance.pszHostName);
    FreeLibrary(handle->h_dnsapi);
    free(handle);
}

bool kvm_mdns_discover_host(char *out_host, size_t host_cap,
                            char *out_port, size_t port_cap,
                            DWORD timeout_ms) {
    HMODULE mod = LoadLibraryW(L"dnsapi.dll");
    if (!mod) return false;

    PFN_DnsServiceBrowse pBrowse = (PFN_DnsServiceBrowse)GetProcAddress(mod, "DnsServiceBrowse");
    if (!pBrowse) { FreeLibrary(mod); return false; }

    Browse_state st = {0};
    st.done_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    DNS_SERVICE_BROWSE_REQUEST req = {0};
    req.Version = DNS_QUERY_REQUEST_VERSION1;
    req.QueryName = L"_kvm._tcp.local.";
    req.pBrowseCallback = on_mdns_browse;
    req.pQueryContext = &st;

    DWORD status = pBrowse(&req, NULL);
    if (status == DNS_REQUEST_PENDING) {
        WaitForSingleObject(st.done_event, timeout_ms);
    }

    CloseHandle(st.done_event);
    FreeLibrary(mod);

    if (!st.found) return false;

    WideCharToMultiByte(CP_UTF8, 0, st.host, -1, out_host, (int)host_cap, NULL, NULL);
    if (st.port > 0 && out_port && port_cap > 0) {
        snprintf(out_port, port_cap, "%u", (unsigned)st.port);
    }
    return true;
}
