#pragma once

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Firmware semantic version reported in RSP_HELLO */
#define VK_FW_VER_MAJOR                 1
#define VK_FW_VER_MINOR                 2
#define VK_FW_VER_PATCH                 4

/* BLE GATT specification (PROTOCOL.md Section 1.1) */
#define VK_BLE_PREFERRED_MTU            517

/* USB-OTG Composite Device specification (PROTOCOL.md Section 1.2) */
#define VK_USB_VID                      0x303A
#define VK_USB_PID                      0x4005
#define VK_USB_VENDOR_CLASS             0xFF
#define VK_USB_VENDOR_SUBCLASS          0x56 /* 'V' */
#define VK_USB_VENDOR_PROTOCOL          0x01
#define VK_USB_VENDOR_EP_SIZE           64

/* Packet framing (PROTOCOL.md Section 2) */
#define VK_FRAME_MAGIC_0                0x56 /* 'V' */
#define VK_FRAME_MAGIC_1                0x4B /* 'K' */
#define VK_FRAME_HDR_LEN                6
#define VK_MAX_PAYLOAD_LEN              4096
#define VK_MAX_FRAME_LEN                (VK_FRAME_HDR_LEN + VK_MAX_PAYLOAD_LEN)

#define VK_FLAG_PLAINTEXT               0x00
#define VK_FLAG_ENCRYPTED               0x01

/* Session cryptography & KDF parameters (PROTOCOL.md Section 3) */
#define VK_X25519_KEY_LEN               32
#define VK_HELLO_NONCE_LEN              16
#define VK_SESSION_KEY_LEN              32
#define VK_SESSION_HKDF_INFO            "VaultKey-Session-v1"
#define VK_SESSION_HKDF_INFO_LEN        19
#define VK_GCM_NONCE_LEN                12
#define VK_GCM_TAG_LEN                  16
#define VK_GCM_DIR_C2D                  0x00000001u
#define VK_GCM_DIR_D2C                  0x00000002u

#define VK_KDF_ITERATIONS               100000u
#define VK_SALT_LEN                     16
#define VK_VEK_LEN                      32

/* Lock states */
typedef enum {
    VK_LOCK_STATE_LOCKED = 0,
    VK_LOCK_STATE_UNLOCKED = 1,
    VK_LOCK_STATE_UNINIT = 2,
} vk_lock_state_t;

/* Transport identifiers */
typedef enum {
    VK_TRANSPORT_BLE = 0,
    VK_TRANSPORT_USB = 1,
    VK_TRANSPORT_COUNT = 2,
} vk_transport_id_t;

/* Inner command opcodes (PROTOCOL.md Section 4.1) */
typedef enum {
    VK_CMD_HELLO        = 0x01,
    VK_CMD_PING         = 0x02,
    VK_CMD_INIT_VAULT               = 0x10,
    VK_CMD_UNLOCK                   = 0x11,
    VK_CMD_LOCK                     = 0x12,
    VK_CMD_TIME_SYNC                = 0x13,
    VK_CMD_CHANGE_MASTER_PASSWORD   = 0x15,
    VK_CMD_LIST_ENTRIES             = 0x20,
    VK_CMD_GET_ENTRY    = 0x21,
    VK_CMD_UPSERT_ENTRY = 0x22,
    VK_CMD_DELETE_ENTRY = 0x23,
    VK_CMD_GET_TOTP     = 0x30,
    VK_CMD_AUTO_TYPE    = 0x40,
    VK_CMD_EXPORT_BEGIN     = 0x50,
    VK_CMD_EXPORT_CHUNK     = 0x51,
    VK_CMD_IMPORT_BEGIN     = 0x52,
    VK_CMD_IMPORT_CHUNK     = 0x53,
    VK_CMD_LIST_PASSKEYS    = 0x60,
    VK_CMD_DELETE_PASSKEY   = 0x61,
    VK_CMD_GET_FIDO_STATUS  = 0x62,
    VK_CMD_SET_FIDO_PIN     = 0x63,
} vk_opcode_t;

/* Inner status codes (PROTOCOL.md Section 4.2) */
typedef enum {
    VK_STATUS_OK              = 0x00,
    VK_STATUS_ERR_LOCKED      = 0x01,
    VK_STATUS_ERR_BAD_PASS    = 0x02,
    VK_STATUS_ERR_RATE_LIMIT  = 0x03,
    VK_STATUS_ERR_NO_TIME     = 0x04,
    VK_STATUS_ERR_NOT_FOUND   = 0x05,
    VK_STATUS_ERR_TOUCH_TMO   = 0x06,
    VK_STATUS_ERR_BAD_FORMAT  = 0x07,
    VK_STATUS_ERR_STORAGE     = 0x08,
    VK_STATUS_ERR_NO_SPACE    = 0x09,
} vk_status_t;

/* Features in RSP_HELLO: one bit for each optional part this firmware was built with. Never reuse a bit. */

/* Backup chunk size advertised in CMD_EXPORT_BEGIN */
#define VK_BACKUP_CHUNK_SIZE            1024

/* Little-Endian serialization helpers */
static inline uint16_t vk_read_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline void vk_write_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline uint32_t vk_read_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void vk_write_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void vk_write_u64_le(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (8 * i)) & 0xFFu);
    }
}

#ifdef __cplusplus
}
#endif
