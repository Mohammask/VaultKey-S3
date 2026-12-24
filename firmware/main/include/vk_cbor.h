#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Minimal zero-allocation RFC 8949 / CTAP2 CBOR encoder */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool overflow;
} vk_cbor_enc_t;

void vk_cbor_enc_init(vk_cbor_enc_t *e, uint8_t *buf, size_t cap);
void vk_cbor_enc_uint(vk_cbor_enc_t *e, uint64_t val);
void vk_cbor_enc_int(vk_cbor_enc_t *e, int64_t val);
void vk_cbor_enc_bytes(vk_cbor_enc_t *e, const uint8_t *data, size_t len);
void vk_cbor_enc_text(vk_cbor_enc_t *e, const char *str);
void vk_cbor_enc_text_len(vk_cbor_enc_t *e, const char *str, size_t len);
void vk_cbor_enc_array(vk_cbor_enc_t *e, size_t count);
void vk_cbor_enc_map(vk_cbor_enc_t *e, size_t count);
void vk_cbor_enc_bool(vk_cbor_enc_t *e, bool val);
void vk_cbor_enc_null(vk_cbor_enc_t *e);
void vk_cbor_enc_raw(vk_cbor_enc_t *e, const uint8_t *raw, size_t len);

/* Minimal zero-copy RFC 8949 / CTAP2 CBOR decoder */
typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    bool error;
} vk_cbor_dec_t;

typedef enum {
    VK_CBOR_UINT = 0,
    VK_CBOR_NINT = 1,
    VK_CBOR_BSTR = 2,
    VK_CBOR_TSTR = 3,
    VK_CBOR_ARR  = 4,
    VK_CBOR_MAP  = 5,
    VK_CBOR_TAG  = 6,
    VK_CBOR_SIMP = 7,
} vk_cbor_major_t;

void vk_cbor_dec_init(vk_cbor_dec_t *d, const uint8_t *buf, size_t len);
bool vk_cbor_dec_peek_major(const vk_cbor_dec_t *d, vk_cbor_major_t *out_major);
bool vk_cbor_dec_enter_map(vk_cbor_dec_t *d, size_t *out_count);
bool vk_cbor_dec_enter_array(vk_cbor_dec_t *d, size_t *out_count);
bool vk_cbor_dec_uint(vk_cbor_dec_t *d, uint64_t *out_val);
bool vk_cbor_dec_int(vk_cbor_dec_t *d, int64_t *out_val);
bool vk_cbor_dec_bool(vk_cbor_dec_t *d, bool *out_val);
bool vk_cbor_dec_bytes(vk_cbor_dec_t *d, const uint8_t **out_ptr, size_t *out_len);
bool vk_cbor_dec_text(vk_cbor_dec_t *d, const char **out_ptr, size_t *out_len);
bool vk_cbor_dec_skip(vk_cbor_dec_t *d);

#ifdef __cplusplus
}
#endif
