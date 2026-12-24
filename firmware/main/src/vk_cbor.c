#include "vk_cbor.h"
#include <string.h>

#define VK_CBOR_MAX_DEPTH 8

static void enc_byte(vk_cbor_enc_t *e, uint8_t b)
{
    if (e->overflow || e->len >= e->cap) {
        e->overflow = true;
        return;
    }
    e->buf[e->len++] = b;
}

static void enc_head(vk_cbor_enc_t *e, uint8_t major, uint64_t val)
{
    uint8_t prefix = (uint8_t)(major << 5);
    if (val < 24u) {
        enc_byte(e, (uint8_t)(prefix | val));
    } else if (val <= 0xFFu) {
        enc_byte(e, (uint8_t)(prefix | 24u));
        enc_byte(e, (uint8_t)val);
    } else if (val <= 0xFFFFu) {
        enc_byte(e, (uint8_t)(prefix | 25u));
        enc_byte(e, (uint8_t)((val >> 8) & 0xFFu));
        enc_byte(e, (uint8_t)(val & 0xFFu));
    } else if (val <= 0xFFFFFFFFu) {
        enc_byte(e, (uint8_t)(prefix | 26u));
        for (int i = 3; i >= 0; i--) {
            enc_byte(e, (uint8_t)((val >> (8 * i)) & 0xFFu));
        }
    } else {
        enc_byte(e, (uint8_t)(prefix | 27u));
        for (int i = 7; i >= 0; i--) {
            enc_byte(e, (uint8_t)((val >> (8 * i)) & 0xFFu));
        }
    }
}

void vk_cbor_enc_init(vk_cbor_enc_t *e, uint8_t *buf, size_t cap)
{
    e->buf = buf;
    e->cap = cap;
    e->len = 0;
    e->overflow = false;
}

void vk_cbor_enc_uint(vk_cbor_enc_t *e, uint64_t val)
{
    enc_head(e, VK_CBOR_UINT, val);
}

void vk_cbor_enc_int(vk_cbor_enc_t *e, int64_t val)
{
    if (val >= 0) {
        enc_head(e, VK_CBOR_UINT, (uint64_t)val);
    } else {
        /* CBOR negative integer encodes (-1 - val) */
        enc_head(e, VK_CBOR_NINT, (uint64_t)(-(val + 1)));
    }
}

void vk_cbor_enc_raw(vk_cbor_enc_t *e, const uint8_t *raw, size_t len)
{
    if (len == 0) {
        return;
    }
    if (!raw || e->overflow || len > e->cap - e->len) {
        e->overflow = true;
        return;
    }
    memcpy(e->buf + e->len, raw, len);
    e->len += len;
}

void vk_cbor_enc_bytes(vk_cbor_enc_t *e, const uint8_t *data, size_t len)
{
    enc_head(e, VK_CBOR_BSTR, (uint64_t)len);
    vk_cbor_enc_raw(e, data, len);
}

void vk_cbor_enc_text_len(vk_cbor_enc_t *e, const char *str, size_t len)
{
    enc_head(e, VK_CBOR_TSTR, (uint64_t)len);
    vk_cbor_enc_raw(e, (const uint8_t *)str, len);
}

void vk_cbor_enc_text(vk_cbor_enc_t *e, const char *str)
{
    size_t len = str ? strlen(str) : 0;
    vk_cbor_enc_text_len(e, str ? str : "", len);
}

void vk_cbor_enc_array(vk_cbor_enc_t *e, size_t count)
{
    enc_head(e, VK_CBOR_ARR, (uint64_t)count);
}

void vk_cbor_enc_map(vk_cbor_enc_t *e, size_t count)
{
    enc_head(e, VK_CBOR_MAP, (uint64_t)count);
}

void vk_cbor_enc_bool(vk_cbor_enc_t *e, bool val)
{
    enc_byte(e, val ? 0xF5u : 0xF4u);
}

void vk_cbor_enc_null(vk_cbor_enc_t *e)
{
    enc_byte(e, 0xF6u);
}

/* Decoder */
void vk_cbor_dec_init(vk_cbor_dec_t *d, const uint8_t *buf, size_t len)
{
    d->buf = buf;
    d->len = len;
    d->pos = 0;
    d->error = false;
}

static bool dec_read_head(vk_cbor_dec_t *d, vk_cbor_major_t *out_major, uint64_t *out_arg)
{
    if (d->error || d->pos >= d->len) {
        d->error = true;
        return false;
    }
    uint8_t ib = d->buf[d->pos++];
    *out_major = (vk_cbor_major_t)(ib >> 5);
    uint8_t ai = ib & 0x1Fu;

    if (ai < 24u) {
        *out_arg = ai;
        return true;
    }
    size_t nbytes = 0;
    if (ai == 24u) nbytes = 1;
    else if (ai == 25u) nbytes = 2;
    else if (ai == 26u) nbytes = 4;
    else if (ai == 27u) nbytes = 8;
    else {
        /* Indefinite length or reserved additional info unsupported in CTAP2 canonical CBOR */
        d->error = true;
        return false;
    }

    if (nbytes > d->len - d->pos) {
        d->error = true;
        return false;
    }
    uint64_t val = 0;
    for (size_t i = 0; i < nbytes; i++) {
        val = (val << 8) | d->buf[d->pos++];
    }
    *out_arg = val;
    return true;
}

bool vk_cbor_dec_peek_major(const vk_cbor_dec_t *d, vk_cbor_major_t *out_major)
{
    if (d->error || d->pos >= d->len) {
        return false;
    }
    *out_major = (vk_cbor_major_t)(d->buf[d->pos] >> 5);
    return true;
}

bool vk_cbor_dec_enter_map(vk_cbor_dec_t *d, size_t *out_count)
{
    vk_cbor_major_t m;
    uint64_t arg;
    if (!dec_read_head(d, &m, &arg) || m != VK_CBOR_MAP || arg > 64u) {
        d->error = true;
        return false;
    }
    *out_count = (size_t)arg;
    return true;
}

bool vk_cbor_dec_enter_array(vk_cbor_dec_t *d, size_t *out_count)
{
    vk_cbor_major_t m;
    uint64_t arg;
    if (!dec_read_head(d, &m, &arg) || m != VK_CBOR_ARR || arg > 64u) {
        d->error = true;
        return false;
    }
    *out_count = (size_t)arg;
    return true;
}

bool vk_cbor_dec_uint(vk_cbor_dec_t *d, uint64_t *out_val)
{
    vk_cbor_major_t m;
    uint64_t arg;
    if (!dec_read_head(d, &m, &arg) || m != VK_CBOR_UINT) {
        d->error = true;
        return false;
    }
    *out_val = arg;
    return true;
}

bool vk_cbor_dec_int(vk_cbor_dec_t *d, int64_t *out_val)
{
    vk_cbor_major_t m;
    uint64_t arg;
    if (!dec_read_head(d, &m, &arg)) {
        return false;
    }
    if (m == VK_CBOR_UINT) {
        if (arg > (uint64_t)INT64_MAX) {
            d->error = true;
            return false;
        }
        *out_val = (int64_t)arg;
        return true;
    }
    if (m == VK_CBOR_NINT) {
        if (arg > (uint64_t)INT64_MAX) {
            d->error = true;
            return false;
        }
        *out_val = -1 - (int64_t)arg;
        return true;
    }
    d->error = true;
    return false;
}

bool vk_cbor_dec_bool(vk_cbor_dec_t *d, bool *out_val)
{
    if (d->error || d->pos >= d->len) {
        d->error = true;
        return false;
    }
    uint8_t b = d->buf[d->pos++];
    if (b == 0xF4u) {
        *out_val = false;
        return true;
    }
    if (b == 0xF5u) {
        *out_val = true;
        return true;
    }
    d->error = true;
    return false;
}

bool vk_cbor_dec_bytes(vk_cbor_dec_t *d, const uint8_t **out_ptr, size_t *out_len)
{
    vk_cbor_major_t m;
    uint64_t arg;
    if (!dec_read_head(d, &m, &arg) || m != VK_CBOR_BSTR || arg > d->len - d->pos) {
        d->error = true;
        return false;
    }
    *out_ptr = d->buf + d->pos;
    *out_len = (size_t)arg;
    d->pos += (size_t)arg;
    return true;
}

bool vk_cbor_dec_text(vk_cbor_dec_t *d, const char **out_ptr, size_t *out_len)
{
    vk_cbor_major_t m;
    uint64_t arg;
    if (!dec_read_head(d, &m, &arg) || m != VK_CBOR_TSTR || arg > d->len - d->pos) {
        d->error = true;
        return false;
    }
    *out_ptr = (const char *)(d->buf + d->pos);
    *out_len = (size_t)arg;
    d->pos += (size_t)arg;
    return true;
}

static bool dec_skip_depth(vk_cbor_dec_t *d, int depth)
{
    if (depth > VK_CBOR_MAX_DEPTH || d->error || d->pos >= d->len) {
        d->error = true;
        return false;
    }
    vk_cbor_major_t m;
    uint64_t arg;
    if (!dec_read_head(d, &m, &arg)) {
        return false;
    }
    switch (m) {
    case VK_CBOR_UINT:
    case VK_CBOR_NINT:
    case VK_CBOR_SIMP:
        return true;
    case VK_CBOR_BSTR:
    case VK_CBOR_TSTR:
        if (arg > d->len - d->pos) {
            d->error = true;
            return false;
        }
        d->pos += (size_t)arg;
        return true;
    case VK_CBOR_TAG:
        return dec_skip_depth(d, depth + 1);
    case VK_CBOR_ARR:
        if (arg > 64u) {
            d->error = true;
            return false;
        }
        for (uint64_t i = 0; i < arg; i++) {
            if (!dec_skip_depth(d, depth + 1)) {
                return false;
            }
        }
        return true;
    case VK_CBOR_MAP:
        if (arg > 64u) {
            d->error = true;
            return false;
        }
        for (uint64_t i = 0; i < arg; i++) {
            if (!dec_skip_depth(d, depth + 1) || !dec_skip_depth(d, depth + 1)) {
                return false;
            }
        }
        return true;
    }
    d->error = true;
    return false;
}

bool vk_cbor_dec_skip(vk_cbor_dec_t *d)
{
    return dec_skip_depth(d, 0);
}
