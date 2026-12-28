#ifndef KVM_COMMON_H
#define KVM_COMMON_H

#include <stdint.h>
#include <stddef.h>

#define KVM_MAGIC        0x4B564D31u /* "KVM1" */
#define KVM_VERSION      1u
#define KVM_DEFAULT_PORT "5000"
#define KVM_MDNS_TYPE    "_kvm._tcp.local."
#define KVM_USERNAME_MAX 40u

enum {
    SYS_LINUX   = 1u,
    SYS_WINDOWS = 2u
};

enum {
    MSG_INIT        = 1u,
    MSG_INPUT       = 2u,
    MSG_PING        = 3u,
    MSG_PONG        = 4u,
    MSG_RELEASE_ALL = 5u
};

enum {
    KVM_INPUT_MOUSE    = 1u,
    KVM_INPUT_KEYBOARD = 2u
};

enum {
    MOUSE_BTN_LEFT   = 1u << 0,
    MOUSE_BTN_RIGHT  = 1u << 1,
    MOUSE_BTN_MIDDLE = 1u << 2,
    MOUSE_BTN_X1     = 1u << 3,
    MOUSE_BTN_X2     = 1u << 4
};

enum {
    KBD_EXTENDED = 1u << 0
};

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t msg_type;
    uint32_t payload_len;
    uint32_t seq;
} Packet_header;

typedef struct {
    uint32_t sys_type;
    uint16_t width;
    uint16_t height;
    char     username[KVM_USERNAME_MAX];
} Init_payload;

typedef struct {
    int32_t  dx;
    int32_t  dy;
    int16_t  wheel_v;
    int16_t  wheel_h;
    uint32_t buttons;
    uint8_t  is_absolute;
    uint8_t  reserved[3];
} Mouse_payload;

typedef struct {
    uint32_t code;
    uint8_t  state; /* 0 = up, 1 = down, 2 = repeat */
    uint8_t  flags; /* KBD_EXTENDED */
    uint8_t  reserved[2];
} Keyboard_payload;

typedef struct {
    uint32_t type;
    union {
        Mouse_payload    mouse;
        Keyboard_payload keyboard;
    } data;
} Input_payload;

#define KVM_HEADER_WIRE_SIZE 16u
#define KVM_INPUT_WIRE_SIZE  24u

static inline void kvm_write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static inline uint16_t kvm_read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void kvm_write_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline uint32_t kvm_read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void kvm_serialize_header(uint8_t out[KVM_HEADER_WIRE_SIZE], const Packet_header *h) {
    kvm_write_u32_be(out + 0,  h->magic);
    kvm_write_u16_be(out + 4,  h->version);
    kvm_write_u16_be(out + 6,  h->msg_type);
    kvm_write_u32_be(out + 8,  h->payload_len);
    kvm_write_u32_be(out + 12, h->seq);
}

static inline void kvm_deserialize_header(const uint8_t in[KVM_HEADER_WIRE_SIZE], Packet_header *h) {
    h->magic       = kvm_read_u32_be(in + 0);
    h->version     = kvm_read_u16_be(in + 4);
    h->msg_type    = kvm_read_u16_be(in + 6);
    h->payload_len = kvm_read_u32_be(in + 8);
    h->seq         = kvm_read_u32_be(in + 12);
}

static inline void kvm_serialize_input(uint8_t out[KVM_INPUT_WIRE_SIZE], const Input_payload *ev) {
    kvm_write_u32_be(out + 0, ev->type);
    if (ev->type == KVM_INPUT_MOUSE) {
        kvm_write_u32_be(out + 4,  (uint32_t)ev->data.mouse.dx);
        kvm_write_u32_be(out + 8,  (uint32_t)ev->data.mouse.dy);
        kvm_write_u16_be(out + 12, (uint16_t)ev->data.mouse.wheel_v);
        kvm_write_u16_be(out + 14, (uint16_t)ev->data.mouse.wheel_h);
        kvm_write_u32_be(out + 16, ev->data.mouse.buttons);
        out[20] = ev->data.mouse.is_absolute;
        out[21] = 0; out[22] = 0; out[23] = 0;
    } else {
        kvm_write_u32_be(out + 4, ev->data.keyboard.code);
        out[8] = ev->data.keyboard.state;
        out[9] = ev->data.keyboard.flags;
        out[10] = 0; out[11] = 0;
        memset(out + 12, 0, 12);
    }
}

static inline void kvm_deserialize_input(const uint8_t in[KVM_INPUT_WIRE_SIZE], Input_payload *ev) {
    memset(ev, 0, sizeof(*ev));
    ev->type = kvm_read_u32_be(in + 0);
    if (ev->type == KVM_INPUT_MOUSE) {
        ev->data.mouse.dx          = (int32_t)kvm_read_u32_be(in + 4);
        ev->data.mouse.dy          = (int32_t)kvm_read_u32_be(in + 8);
        ev->data.mouse.wheel_v     = (int16_t)kvm_read_u16_be(in + 12);
        ev->data.mouse.wheel_h     = (int16_t)kvm_read_u16_be(in + 14);
        ev->data.mouse.buttons     = kvm_read_u32_be(in + 16);
        ev->data.mouse.is_absolute = in[20];
    } else if (ev->type == KVM_INPUT_KEYBOARD) {
        ev->data.keyboard.code  = kvm_read_u32_be(in + 4);
        ev->data.keyboard.state = in[8];
        ev->data.keyboard.flags = in[9];
    }
}

#endif /* KVM_COMMON_H */
