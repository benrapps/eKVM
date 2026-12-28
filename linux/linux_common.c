#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/wait.h>
#include "linux_kvm.h"

#define TX_QUEUE_CAP 1024u

typedef struct {
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    Input_payload   items[TX_QUEUE_CAP];
    size_t          head;
    size_t          tail;
    bool            stop;
} Tx_queue;

typedef struct {
    int             sock_fd;
    int             uinput_fd;
    Tx_queue       *tx;
    volatile sig_atomic_t *running;
} Io_ctx;

struct Linux_mdns_handle {
    pid_t pid;
};

static Tx_queue g_tx;
static volatile sig_atomic_t g_capture_enabled = 0;
static volatile sig_atomic_t g_running = 0;
static uint32_t g_mouse_buttons = 0;

/* Track pressed evdev keys for MSG_RELEASE_ALL */
static bool g_key_held[KEY_MAX + 1] = {0};

static bool tx_push(const Input_payload *ev) {
    pthread_mutex_lock(&g_tx.mtx);
    size_t next = (g_tx.head + 1u) % TX_QUEUE_CAP;
    if (next == g_tx.tail) {
        pthread_mutex_unlock(&g_tx.mtx);
        return false;
    }
    g_tx.items[g_tx.head] = *ev;
    g_tx.head = next;
    pthread_cond_signal(&g_tx.cv);
    pthread_mutex_unlock(&g_tx.mtx);
    return true;
}

static bool tx_pop(Input_payload *out) {
    pthread_mutex_lock(&g_tx.mtx);
    while (g_tx.tail == g_tx.head && !g_tx.stop && g_running) {
        pthread_cond_wait(&g_tx.cv, &g_tx.mtx);
    }
    if (g_tx.tail == g_tx.head || g_tx.stop || !g_running) {
        pthread_mutex_unlock(&g_tx.mtx);
        return false;
    }
    *out = g_tx.items[g_tx.tail];
    g_tx.tail = (g_tx.tail + 1u) % TX_QUEUE_CAP;
    pthread_mutex_unlock(&g_tx.mtx);
    return true;
}

bool kvm_send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        sent += (size_t)n;
    }
    return true;
}

bool kvm_recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n == 0) return false;
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        got += (size_t)n;
    }
    return true;
}

bool kvm_send_frame(int fd, uint16_t msg_type, uint32_t seq,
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
    if (!kvm_send_all(fd, wire_hdr, sizeof(wire_hdr))) return false;
    if (payload_len > 0 && payload != NULL) {
        if (!kvm_send_all(fd, payload, payload_len)) return false;
    }
    return true;
}

void kvm_set_capture_enabled(bool enabled) {
    g_capture_enabled = enabled ? 1 : 0;
}

static int setup_uinput(void) {
    int fd = open("/dev/uinput", O_WRONLY | O_NONBLOCK);
    if (fd < 0) return -1;

    ioctl(fd, UI_SET_EVBIT, EV_SYN);
    ioctl(fd, UI_SET_EVBIT, EV_KEY);
    ioctl(fd, UI_SET_EVBIT, EV_REL);

    ioctl(fd, UI_SET_RELBIT, REL_X);
    ioctl(fd, UI_SET_RELBIT, REL_Y);
    ioctl(fd, UI_SET_RELBIT, REL_WHEEL);
    ioctl(fd, UI_SET_RELBIT, REL_HWHEEL);

    ioctl(fd, UI_SET_KEYBIT, BTN_LEFT);
    ioctl(fd, UI_SET_KEYBIT, BTN_RIGHT);
    ioctl(fd, UI_SET_KEYBIT, BTN_MIDDLE);
    ioctl(fd, UI_SET_KEYBIT, BTN_SIDE);
    ioctl(fd, UI_SET_KEYBIT, BTN_EXTRA);

    for (int k = 1; k < KEY_MAX; ++k) {
        ioctl(fd, UI_SET_KEYBIT, k);
    }

    struct uinput_setup usetup = {0};
    usetup.id.bustype = BUS_USB;
    usetup.id.vendor  = 0x1209;
    usetup.id.product = 0x4B56;
    snprintf(usetup.name, UINPUT_MAX_NAME_SIZE, "KVM Virtual Input");

    if (ioctl(fd, UI_DEV_SETUP, &usetup) < 0 || ioctl(fd, UI_DEV_CREATE) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void uinput_emit(int fd, uint16_t type, uint16_t code, int32_t val) {
    struct input_event ie = {0};
    ie.type = type;
    ie.code = code;
    ie.value = val;
    const uint8_t *p = (const uint8_t *)&ie;
    size_t sent = 0;
    while (sent < sizeof(ie)) {
        ssize_t n = write(fd, p + sent, sizeof(ie) - sent);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        sent += (size_t)n;
    }
}

static void uinput_syn(int fd) {
    uinput_emit(fd, EV_SYN, SYN_REPORT, 0);
}

static void release_all_uinput_keys(int uinput_fd) {
    if (uinput_fd < 0) return;
    bool any = false;
    for (int k = 0; k <= KEY_MAX; ++k) {
        if (g_key_held[k]) {
            uinput_emit(uinput_fd, EV_KEY, (uint16_t)k, 0);
            g_key_held[k] = false;
            any = true;
        }
    }
    if (any) uinput_syn(uinput_fd);
}

static void inject_remote_input(int uinput_fd, const Input_payload *ev) {
    if (uinput_fd < 0) return;

    if (ev->type == KVM_INPUT_MOUSE) {
        const Mouse_payload *m = &ev->data.mouse;
        if (m->dx != 0) uinput_emit(uinput_fd, EV_REL, REL_X, m->dx);
        if (m->dy != 0) uinput_emit(uinput_fd, EV_REL, REL_Y, m->dy);
        if (m->wheel_v != 0) {
            uinput_emit(uinput_fd, EV_REL, REL_WHEEL, m->wheel_v / 120 ? m->wheel_v / 120 : (m->wheel_v > 0 ? 1 : -1));
        }
        if (m->wheel_h != 0) {
            uinput_emit(uinput_fd, EV_REL, REL_HWHEEL, m->wheel_h / 120 ? m->wheel_h / 120 : (m->wheel_h > 0 ? 1 : -1));
        }

        static uint32_t prev_btns = 0;
        uint32_t diff = m->buttons ^ prev_btns;
        struct { uint32_t mask; uint16_t code; } bmap[] = {
            { MOUSE_BTN_LEFT,   BTN_LEFT },
            { MOUSE_BTN_RIGHT,  BTN_RIGHT },
            { MOUSE_BTN_MIDDLE, BTN_MIDDLE },
            { MOUSE_BTN_X1,     BTN_SIDE },
            { MOUSE_BTN_X2,     BTN_EXTRA },
        };
        for (size_t i = 0; i < 5; ++i) {
            if (diff & bmap[i].mask) {
                int val = (m->buttons & bmap[i].mask) ? 1 : 0;
                uinput_emit(uinput_fd, EV_KEY, bmap[i].code, val);
            }
        }
        prev_btns = m->buttons;
        uinput_syn(uinput_fd);
    } else if (ev->type == KVM_INPUT_KEYBOARD) {
        const Keyboard_payload *k = &ev->data.keyboard;
        uint16_t code = (uint16_t)(k->code & 0xFFFFu);
        if (code > KEY_MAX) return;
        int val = (k->state == 0u) ? 0 : (k->state == 2u ? 2 : 1);
        uinput_emit(uinput_fd, EV_KEY, code, val);
        uinput_syn(uinput_fd);
        g_key_held[code] = (val != 0);
    }
}

/* Open all /dev/input/event* devices that have keyboard or relative mouse caps. */
static size_t open_input_devices(int *fds, size_t cap) {
    DIR *dir = opendir("/dev/input");
    if (!dir) return 0;

    size_t count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL && count < cap) {
        if (strncmp(ent->d_name, "event", 5) != 0) continue;
        char path[280];
        snprintf(path, sizeof(path), "/dev/input/%s", ent->d_name);
        int fd = open(path, O_RDONLY | O_NONBLOCK);
        if (fd < 0) continue;

        unsigned long evbits[(EV_MAX + 63) / 64] = {0};
        if (ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) < 0) {
            close(fd);
            continue;
        }
        bool has_key = (evbits[EV_KEY / 64] & (1UL << (EV_KEY % 64))) != 0;
        bool has_rel = (evbits[EV_REL / 64] & (1UL << (EV_REL % 64))) != 0;
        if (!has_key && !has_rel) {
            close(fd);
            continue;
        }
        fds[count++] = fd;
    }
    closedir(dir);
    return count;
}

static void *capture_thread_proc(void *arg) {
    (void)arg;
    int fds[32];
    size_t nfd = open_input_devices(fds, 32);
    bool grabbed = false;

    while (g_running) {
        bool want_grab = (g_capture_enabled != 0);
        if (want_grab && !grabbed) {
            for (size_t i = 0; i < nfd; ++i) ioctl(fds[i], EVIOCGRAB, 1);
            grabbed = true;
        } else if (!want_grab && grabbed) {
            for (size_t i = 0; i < nfd; ++i) ioctl(fds[i], EVIOCGRAB, 0);
            grabbed = false;
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        for (size_t i = 0; i < nfd; ++i) {
            FD_SET(fds[i], &rfds);
            if (fds[i] > maxfd) maxfd = fds[i];
        }
        if (maxfd < 0) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000000L };
            nanosleep(&ts, NULL);
            continue;
        }

        struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
        int r = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (r <= 0 || !g_capture_enabled) continue;

        for (size_t i = 0; i < nfd; ++i) {
            if (!FD_ISSET(fds[i], &rfds)) continue;
            struct input_event ie;
            while (read(fds[i], &ie, sizeof(ie)) == (ssize_t)sizeof(ie)) {
                if (ie.type == EV_KEY) {
                    if (ie.code == BTN_LEFT) {
                        if (ie.value) g_mouse_buttons |= MOUSE_BTN_LEFT; else g_mouse_buttons &= ~MOUSE_BTN_LEFT;
                    } else if (ie.code == BTN_RIGHT) {
                        if (ie.value) g_mouse_buttons |= MOUSE_BTN_RIGHT; else g_mouse_buttons &= ~MOUSE_BTN_RIGHT;
                    } else if (ie.code == BTN_MIDDLE) {
                        if (ie.value) g_mouse_buttons |= MOUSE_BTN_MIDDLE; else g_mouse_buttons &= ~MOUSE_BTN_MIDDLE;
                    } else if (ie.code == BTN_SIDE) {
                        if (ie.value) g_mouse_buttons |= MOUSE_BTN_X1; else g_mouse_buttons &= ~MOUSE_BTN_X1;
                    } else if (ie.code == BTN_EXTRA) {
                        if (ie.value) g_mouse_buttons |= MOUSE_BTN_X2; else g_mouse_buttons &= ~MOUSE_BTN_X2;
                    } else {
                        Input_payload ev = {0};
                        ev.type = KVM_INPUT_KEYBOARD;
                        ev.data.keyboard.code = ie.code;
                        ev.data.keyboard.state = (uint8_t)ie.value;
                        tx_push(&ev);
                        continue;
                    }
                    Input_payload ev = {0};
                    ev.type = KVM_INPUT_MOUSE;
                    ev.data.mouse.buttons = g_mouse_buttons;
                    tx_push(&ev);
                } else if (ie.type == EV_REL) {
                    Input_payload ev = {0};
                    ev.type = KVM_INPUT_MOUSE;
                    ev.data.mouse.buttons = g_mouse_buttons;
                    if (ie.code == REL_X) ev.data.mouse.dx = ie.value;
                    else if (ie.code == REL_Y) ev.data.mouse.dy = ie.value;
                    else if (ie.code == REL_WHEEL) ev.data.mouse.wheel_v = (int16_t)(ie.value * 120);
                    else if (ie.code == REL_HWHEEL) ev.data.mouse.wheel_h = (int16_t)(ie.value * 120);
                    tx_push(&ev);
                }
            }
        }
    }

    if (grabbed) {
        for (size_t i = 0; i < nfd; ++i) ioctl(fds[i], EVIOCGRAB, 0);
    }
    for (size_t i = 0; i < nfd; ++i) close(fds[i]);
    return NULL;
}

static void *tx_thread_proc(void *arg) {
    Io_ctx *ctx = (Io_ctx *)arg;
    uint32_t seq = 1u;
    Input_payload ev;
    while (tx_pop(&ev)) {
        uint8_t wire_ev[KVM_INPUT_WIRE_SIZE];
        kvm_serialize_input(wire_ev, &ev);
        if (!kvm_send_frame(ctx->sock_fd, MSG_INPUT, seq++, wire_ev, sizeof(wire_ev))) {
            break;
        }
    }
    g_running = 0;
    return NULL;
}

static void *rx_thread_proc(void *arg) {
    Io_ctx *ctx = (Io_ctx *)arg;
    uint32_t seq = 100000u;

    while (g_running) {
        uint8_t wire_hdr[KVM_HEADER_WIRE_SIZE];
        if (!kvm_recv_all(ctx->sock_fd, wire_hdr, sizeof(wire_hdr))) break;

        Packet_header hdr;
        kvm_deserialize_header(wire_hdr, &hdr);
        if (hdr.magic != KVM_MAGIC || hdr.version != KVM_VERSION || hdr.payload_len > 4096u) {
            break;
        }

        if (hdr.msg_type == MSG_INPUT && hdr.payload_len == KVM_INPUT_WIRE_SIZE) {
            uint8_t wire_ev[KVM_INPUT_WIRE_SIZE];
            if (!kvm_recv_all(ctx->sock_fd, wire_ev, sizeof(wire_ev))) break;
            Input_payload ev;
            kvm_deserialize_input(wire_ev, &ev);
            inject_remote_input(ctx->uinput_fd, &ev);
        } else if (hdr.msg_type == MSG_RELEASE_ALL) {
            release_all_uinput_keys(ctx->uinput_fd);
        } else if (hdr.msg_type == MSG_PING) {
            kvm_send_frame(ctx->sock_fd, MSG_PONG, seq++, NULL, 0);
        } else if (hdr.payload_len > 0) {
            uint8_t drain[256];
            uint32_t rem = hdr.payload_len;
            while (rem > 0) {
                uint32_t chunk = rem > sizeof(drain) ? (uint32_t)sizeof(drain) : rem;
                if (!kvm_recv_all(ctx->sock_fd, drain, chunk)) { rem = 0; goto done; }
                rem -= chunk;
            }
        }
    }
done:
    g_running = 0;
    return NULL;
}

int kvm_run_session_loop(int sock_fd, bool initial_capture_enabled) {
    pthread_mutex_init(&g_tx.mtx, NULL);
    pthread_cond_init(&g_tx.cv, NULL);
    g_tx.head = g_tx.tail = 0;
    g_tx.stop = false;

    kvm_set_capture_enabled(initial_capture_enabled);
    g_running = 1;

    int uinput_fd = setup_uinput();
    if (uinput_fd < 0) {
        fprintf(stderr, "Warning: /dev/uinput unavailable; remote injection disabled.\n");
    }

    Io_ctx ctx = { .sock_fd = sock_fd, .uinput_fd = uinput_fd, .tx = &g_tx, .running = &g_running };
    pthread_t cap_t, tx_t, rx_t;
    pthread_create(&cap_t, NULL, capture_thread_proc, &ctx);
    pthread_create(&tx_t, NULL, tx_thread_proc, &ctx);
    pthread_create(&rx_t, NULL, rx_thread_proc, &ctx);

    pthread_join(rx_t, NULL);
    g_tx.stop = true;
    pthread_cond_broadcast(&g_tx.cv);
    shutdown(sock_fd, SHUT_RDWR);
    pthread_join(tx_t, NULL);
    pthread_join(cap_t, NULL);

    release_all_uinput_keys(uinput_fd);
    if (uinput_fd >= 0) {
        ioctl(uinput_fd, UI_DEV_DESTROY);
        close(uinput_fd);
    }
    pthread_cond_destroy(&g_tx.cv);
    pthread_mutex_destroy(&g_tx.mtx);
    return 0;
}

/* --- mDNS via Avahi CLI helpers --- */

Linux_mdns_handle *kvm_mdns_publish_host(const char *instance_name, uint16_t port) {
    pid_t pid = fork();
    if (pid < 0) return NULL;
    if (pid == 0) {
        char port_str[16];
        snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
        execlp("avahi-publish-service", "avahi-publish-service",
               instance_name ? instance_name : "LinuxKVM-Host",
               "_kvm._tcp", port_str, "role=host", (char *)NULL);
        _exit(127);
    }
    Linux_mdns_handle *h = calloc(1, sizeof(*h));
    if (!h) {
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
        return NULL;
    }
    h->pid = pid;
    return h;
}

void kvm_mdns_unpublish(Linux_mdns_handle *handle) {
    if (!handle) return;
    if (handle->pid > 0) {
        kill(handle->pid, SIGTERM);
        waitpid(handle->pid, NULL, 0);
    }
    free(handle);
}

bool kvm_mdns_discover_host(char *out_host, size_t host_cap,
                            char *out_port, size_t port_cap,
                            int timeout_sec) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "timeout %d avahi-browse -r -t -p _kvm._tcp 2>/dev/null",
             timeout_sec > 0 ? timeout_sec : 5);
    FILE *fp = popen(cmd, "r");
    if (!fp) return false;

    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] != '=') continue;
        /* Format: =;iface;proto;name;type;domain;hostname;address;port;txt */
        char *fields[10] = {0};
        int idx = 0;
        char *p = line;
        while (p && idx < 10) {
            fields[idx++] = p;
            char *semi = strchr(p, ';');
            if (!semi) break;
            *semi = '\0';
            p = semi + 1;
        }
        if (idx >= 9 && fields[7][0] != '\0') {
            snprintf(out_host, host_cap, "%s", fields[7]);
            if (out_port && port_cap > 0 && fields[8][0] != '\0') {
                snprintf(out_port, port_cap, "%s", fields[8]);
            }
            found = true;
            break;
        }
    }
    pclose(fp);
    return found;
}
