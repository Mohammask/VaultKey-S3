#include "vk_ctap2.h"
#include "vk_cbor.h"
#include "vk_crypto.h"
#include "vk_fido_store.h"
#include "vk_storage.h"
#include "vk_ux.h"

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static const char *TAG = "vk_ctap2";

#define CTAP2_CMD_MAKE_CREDENTIAL       0x01
#define CTAP2_CMD_GET_ASSERTION         0x02
#define CTAP2_CMD_GET_INFO              0x04
#define CTAP2_CMD_CLIENT_PIN            0x06
#define CTAP2_CMD_RESET                 0x07
#define CTAP2_CMD_GET_NEXT_ASSERTION    0x08

#define CTAP2_MAX_MSG_SIZE              1200u
#define CTAP2_TOUCH_TIMEOUT_MS          15000u
#define CTAP2_RESET_BOOT_WINDOW_US      10000000LL /* 10s per CTAP2 spec */
#define CTAP2_NEXT_ASSERT_TIMEOUT_US    30000000LL
#define CTAP2_MAX_MULTI_ASSERT          8u
#define CTAP2_MAX_CRED_LIST             16u

#define CTAP2_FLAG_UP                   0x01u
#define CTAP2_FLAG_UV                   0x04u
#define CTAP2_FLAG_AT                   0x40u

typedef struct {
    vk_ctap2_keepalive_cb_t cb;
    void *ctx;
    uint8_t status;
} keepalive_bridge_t;

static void ux_keepalive_adapter(void *arg)
{
    keepalive_bridge_t *b = (keepalive_bridge_t *)arg;
    if (b && b->cb) {
        b->cb(b->ctx, b->status);
    }
}

/* Zero-secret 12-entry circular trace buffer (command tag + hex status + short label only) */
static portMUX_TYPE s_trace_mux = portMUX_INITIALIZER_UNLOCKED;
static char s_trace_ring[VK_FIDO_TRACE_CAP][VK_FIDO_TRACE_LINE_LEN];
static size_t s_trace_head = 0;
static size_t s_trace_count = 0;

void vk_ctap2_trace_record(const char *cmd, uint8_t status, const char *detail)
{
    char line[VK_FIDO_TRACE_LINE_LEN];
    if (detail && detail[0] != '\0') {
        snprintf(line, sizeof(line), "%s 0x%02X %s", cmd ? cmd : "?", status, detail);
    } else {
        snprintf(line, sizeof(line), "%s 0x%02X", cmd ? cmd : "?", status);
    }
    portENTER_CRITICAL(&s_trace_mux);
    memcpy(s_trace_ring[s_trace_head], line, VK_FIDO_TRACE_LINE_LEN);
    s_trace_head = (s_trace_head + 1u) % VK_FIDO_TRACE_CAP;
    if (s_trace_count < VK_FIDO_TRACE_CAP) {
        s_trace_count++;
    }
    portEXIT_CRITICAL(&s_trace_mux);
}

size_t vk_ctap2_trace_snapshot(char out_lines[][VK_FIDO_TRACE_LINE_LEN], size_t max_lines)
{
    if (!out_lines || max_lines == 0) {
        return 0;
    }
    portENTER_CRITICAL(&s_trace_mux);
    size_t n = (s_trace_count < max_lines) ? s_trace_count : max_lines;
    size_t start = (s_trace_head + VK_FIDO_TRACE_CAP - n) % VK_FIDO_TRACE_CAP;
    for (size_t i = 0; i < n; i++) {
        size_t idx = (start + i) % VK_FIDO_TRACE_CAP;
        memcpy(out_lines[i], s_trace_ring[idx], VK_FIDO_TRACE_LINE_LEN);
    }
    portEXIT_CRITICAL(&s_trace_mux);
    return n;
}

static size_t status_traced(uint8_t *rsp, const char *cmd, uint8_t status, const char *detail)
{
    vk_ctap2_trace_record(cmd, status, detail);
    rsp[0] = status;
    return 1;
}

/* Shared CTAP2 state guarded by s_state_mux (leaf spinlock: never held across I/O, crypto, or other locks) */
static portMUX_TYPE s_state_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t s_ka_priv[32];
static uint8_t s_ka_pub[65];
static uint8_t s_pin_token[16];
static bool s_pin_token_valid = false;
static uint32_t s_pin_token_gen = 0;
#define CTAP2_RTC_PIN_MAGIC             0x564B5031u /* "VKP1" */

typedef struct {
    uint32_t magic;
    uint8_t consec_fails;
    uint8_t pad[3];
    uint32_t checksum;
} ctap2_rtc_pin_state_t;

static RTC_NOINIT_ATTR ctap2_rtc_pin_state_t s_rtc_pin_state;

static uint32_t ctap2_rtc_checksum(uint32_t magic, uint8_t fails)
{
    return (magic ^ 0xA5C35A3Cu) ^ ((uint32_t)fails * 0x01010101u);
}

static uint8_t s_consec_pin_fails = 0;
static bool s_power_cycled = false;

static void ctap2_rtc_save_fails_locked(uint8_t fails)
{
    if (fails > 3u) {
        fails = 3u;
    }
    s_consec_pin_fails = fails;
    s_rtc_pin_state.magic = CTAP2_RTC_PIN_MAGIC;
    s_rtc_pin_state.consec_fails = fails;
    s_rtc_pin_state.pad[0] = 0;
    s_rtc_pin_state.pad[1] = 0;
    s_rtc_pin_state.pad[2] = 0;
    s_rtc_pin_state.checksum = ctap2_rtc_checksum(CTAP2_RTC_PIN_MAGIC, fails);
}

static void ctap2_rtc_save_fails(uint8_t fails)
{
    portENTER_CRITICAL(&s_state_mux);
    ctap2_rtc_save_fails_locked(fails);
    portEXIT_CRITICAL(&s_state_mux);
}

static uint8_t ctap2_get_consec_fails(void)
{
    portENTER_CRITICAL(&s_state_mux);
    uint8_t fails = s_consec_pin_fails;
    portEXIT_CRITICAL(&s_state_mux);
    return fails;
}

static uint8_t ctap2_inc_consec_fails(void)
{
    portENTER_CRITICAL(&s_state_mux);
    uint8_t next = (s_consec_pin_fails < 3u) ? (uint8_t)(s_consec_pin_fails + 1u) : 3u;
    ctap2_rtc_save_fails_locked(next);
    portEXIT_CRITICAL(&s_state_mux);
    return next;
}

static uint32_t ctap2_get_token_gen(void)
{
    portENTER_CRITICAL(&s_state_mux);
    uint32_t gen = s_pin_token_gen;
    portEXIT_CRITICAL(&s_state_mux);
    return gen;
}

/* Single-threaded vk_fido_task scratch buffers (kept off task stack) */
static vk_passkey_record_t s_mkcred_rec;
static vk_passkey_record_t s_assert_matches[CTAP2_MAX_MULTI_ASSERT];
static vk_passkey_record_t s_next_cur_rec;

/* Multi-assertion session state for authenticatorGetNextAssertion (0x08), guarded by s_state_mux */
static vk_passkey_record_t s_next_asserts[CTAP2_MAX_MULTI_ASSERT];
static size_t s_next_total = 0;
static size_t s_next_idx = 0;
static uint8_t s_next_cdh[32];
static uint8_t s_next_uv = 0;
static bool s_next_include_user = true;
static int64_t s_next_deadline_us = 0;

static void clear_next_assertions_locked(void)
{
    if (s_next_total > 0) {
        vk_crypto_zeroize(s_next_asserts, sizeof(s_next_asserts));
    }
    vk_crypto_zeroize(s_next_cdh, sizeof(s_next_cdh));
    s_next_total = 0;
    s_next_idx = 0;
    s_next_uv = 0;
    s_next_include_user = false;
    s_next_deadline_us = 0;
}

static void clear_next_assertions(void)
{
    portENTER_CRITICAL(&s_state_mux);
    clear_next_assertions_locked();
    portEXIT_CRITICAL(&s_state_mux);
}

static void regen_ka_keypair(void)
{
    uint8_t new_priv[32];
    uint8_t new_pub[65];
    if (vk_crypto_p256_keypair(new_priv, new_pub) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to generate P-256 key-agreement pair");
        portENTER_CRITICAL(&s_state_mux);
        vk_crypto_zeroize(s_ka_priv, sizeof(s_ka_priv));
        vk_crypto_zeroize(s_ka_pub, sizeof(s_ka_pub));
        portEXIT_CRITICAL(&s_state_mux);
        return;
    }
    portENTER_CRITICAL(&s_state_mux);
    memcpy(s_ka_priv, new_priv, sizeof(s_ka_priv));
    memcpy(s_ka_pub, new_pub, sizeof(s_ka_pub));
    portEXIT_CRITICAL(&s_state_mux);
    vk_crypto_zeroize(new_priv, sizeof(new_priv));
    vk_crypto_zeroize(new_pub, sizeof(new_pub));
}

static void refresh_led_after_fido(void)
{
    vk_ux_refresh_status_led(false, (int)vk_storage_get_lock_state());
}

static void encode_cose_p256_key(vk_cbor_enc_t *e, int64_t alg, const uint8_t pub65[65])
{
    /* Canonical CTAP2 COSE_Key map order: 1, 3, -1, -2, -3 */
    vk_cbor_enc_map(e, 5);
    vk_cbor_enc_int(e, 1);
    vk_cbor_enc_int(e, 2); /* EC2 */
    vk_cbor_enc_int(e, 3);
    vk_cbor_enc_int(e, alg);
    vk_cbor_enc_int(e, -1);
    vk_cbor_enc_int(e, 1); /* P-256 */
    vk_cbor_enc_int(e, -2);
    vk_cbor_enc_bytes(e, pub65 + 1, 32);
    vk_cbor_enc_int(e, -3);
    vk_cbor_enc_bytes(e, pub65 + 33, 32);
}

static bool parse_cose_peer_pubkey(vk_cbor_dec_t *d, uint8_t out_pub65[65])
{
    size_t mcount = 0;
    if (!vk_cbor_dec_enter_map(d, &mcount)) return false;

    bool has_kty = false, has_crv = false, has_x = false, has_y = false;
    int64_t kty = 0, crv = 0;
    const uint8_t *x = NULL, *y = NULL;
    size_t xlen = 0, ylen = 0;

    for (size_t i = 0; i < mcount; i++) {
        int64_t key = 0;
        if (!vk_cbor_dec_int(d, &key)) return false;
        if (key == 1) {
            if (!vk_cbor_dec_int(d, &kty)) return false;
            has_kty = true;
        } else if (key == -1) {
            if (!vk_cbor_dec_int(d, &crv)) return false;
            has_crv = true;
        } else if (key == -2) {
            if (!vk_cbor_dec_bytes(d, &x, &xlen) || xlen != 32) return false;
            has_x = true;
        } else if (key == -3) {
            if (!vk_cbor_dec_bytes(d, &y, &ylen) || ylen != 32) return false;
            has_y = true;
        } else {
            if (!vk_cbor_dec_skip(d)) return false;
        }
    }

    if (!has_kty || kty != 2 || !has_crv || crv != 1 || !has_x || !has_y) {
        return false;
    }
    out_pub65[0] = 0x04;
    memcpy(out_pub65 + 1, x, 32);
    memcpy(out_pub65 + 33, y, 32);
    return true;
}

static bool compute_shared_secret(const uint8_t peer_pub65[65], uint8_t out_secret32[32])
{
    uint8_t ka_priv_copy[32];
    portENTER_CRITICAL(&s_state_mux);
    memcpy(ka_priv_copy, s_ka_priv, sizeof(ka_priv_copy));
    portEXIT_CRITICAL(&s_state_mux);

    uint8_t raw_x[32];
    esp_err_t ecdh_err = vk_crypto_p256_ecdh(ka_priv_copy, peer_pub65, raw_x);
    vk_crypto_zeroize(ka_priv_copy, sizeof(ka_priv_copy));
    if (ecdh_err != ESP_OK) {
        return false;
    }
    esp_err_t err = vk_crypto_sha256(raw_x, 32, out_secret32);
    vk_crypto_zeroize(raw_x, sizeof(raw_x));
    return err == ESP_OK;
}

static bool verify_pin_auth_16(const uint8_t *key, size_t key_len,
                               const uint8_t *msg, size_t msg_len,
                               const uint8_t *param, size_t param_len)
{
    if (!key || key_len == 0 || !param || param_len != 16) return false;
    uint8_t mac[32];
    if (vk_crypto_hmac_sha256(key, key_len, msg, msg_len, mac) != ESP_OK) return false;
    bool match = vk_crypto_ct_equal(mac, param, 16);
    vk_crypto_zeroize(mac, sizeof(mac));
    return match;
}

static bool verify_pin_token_auth(const uint8_t cdh[32], const uint8_t *param, size_t param_len)
{
    uint8_t tok_copy[16];
    portENTER_CRITICAL(&s_state_mux);
    bool valid = s_pin_token_valid;
    if (valid) {
        memcpy(tok_copy, s_pin_token, sizeof(tok_copy));
    }
    portEXIT_CRITICAL(&s_state_mux);
    if (!valid) {
        return false;
    }
    bool match = verify_pin_auth_16(tok_copy, sizeof(tok_copy), cdh, 32, param, param_len);
    vk_crypto_zeroize(tok_copy, sizeof(tok_copy));
    return match;
}

static size_t trim_pin_len(const uint8_t *buf, size_t max_len)
{
    size_t len = 0;
    while (len < max_len && buf[len] != 0x00) {
        len++;
    }
    return len;
}

static bool check_pub_key_cred_params_es256(vk_cbor_dec_t *d)
{
    size_t count = 0;
    if (!vk_cbor_dec_enter_array(d, &count)) return false;
    bool found_es256 = false;
    for (size_t i = 0; i < count; i++) {
        size_t mcount = 0;
        if (!vk_cbor_dec_enter_map(d, &mcount)) return false;
        bool is_pk = false;
        int64_t alg = 0;
        for (size_t j = 0; j < mcount; j++) {
            const char *k = NULL;
            size_t klen = 0;
            if (!vk_cbor_dec_text(d, &k, &klen)) return false;
            if (klen == 4 && memcmp(k, "type", 4) == 0) {
                const char *v = NULL;
                size_t vlen = 0;
                if (!vk_cbor_dec_text(d, &v, &vlen)) return false;
                if (vlen == 10 && memcmp(v, "public-key", 10) == 0) is_pk = true;
            } else if (klen == 3 && memcmp(k, "alg", 3) == 0) {
                if (!vk_cbor_dec_int(d, &alg)) return false;
            } else {
                if (!vk_cbor_dec_skip(d)) return false;
            }
        }
        if (is_pk && alg == -7) {
            found_es256 = true;
        }
    }
    return found_es256;
}

typedef struct {
    const uint8_t *id;
    size_t len;
} cred_ref_t;

static bool parse_cred_desc_list(vk_cbor_dec_t *d, cred_ref_t *out, size_t max_items, size_t *out_count)
{
    size_t count = 0;
    if (!vk_cbor_dec_enter_array(d, &count)) return false;
    size_t n = 0;
    for (size_t i = 0; i < count; i++) {
        size_t mcount = 0;
        if (!vk_cbor_dec_enter_map(d, &mcount)) return false;
        const uint8_t *cid = NULL;
        size_t cid_len = 0;
        bool is_pk = false;
        for (size_t j = 0; j < mcount; j++) {
            const char *k = NULL;
            size_t klen = 0;
            if (!vk_cbor_dec_text(d, &k, &klen)) return false;
            if (klen == 2 && memcmp(k, "id", 2) == 0) {
                if (!vk_cbor_dec_bytes(d, &cid, &cid_len)) return false;
            } else if (klen == 4 && memcmp(k, "type", 4) == 0) {
                const char *v = NULL;
                size_t vlen = 0;
                if (!vk_cbor_dec_text(d, &v, &vlen)) return false;
                if (vlen == 10 && memcmp(v, "public-key", 10) == 0) is_pk = true;
            } else {
                if (!vk_cbor_dec_skip(d)) return false;
            }
        }
        if (is_pk && cid && cid_len > 0 && n < max_items) {
            out[n].id = cid;
            out[n].len = cid_len;
            n++;
        }
    }
    *out_count = n;
    return true;
}

static size_t status_only(uint8_t *rsp, uint8_t status)
{
    rsp[0] = status;
    return 1;
}

static void copy_str_bounded(char *dst, size_t dst_cap, const char *src, size_t src_len)
{
    if (!dst || dst_cap == 0) return;
    size_t n = (src_len < dst_cap - 1) ? src_len : (dst_cap - 1);
    if (src && n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static size_t handle_get_info(uint8_t *rsp, size_t rsp_cap)
{
    uint8_t buf[256];
    vk_cbor_enc_t e;
    vk_cbor_enc_init(&e, buf, sizeof(buf));

    bool pin_set = vk_fido_store_is_pin_set();
    /* Strictly ascending canonical integer keys: 0x01..0x0A */
    vk_cbor_enc_map(&e, 10);

    /* 0x01: versions */
    vk_cbor_enc_uint(&e, 0x01);
    vk_cbor_enc_array(&e, 1);
    vk_cbor_enc_text(&e, "FIDO_2_0");

    /* 0x02: extensions (explicit empty array [] to prevent Android GmsCore NPE) */
    vk_cbor_enc_uint(&e, 0x02);
    vk_cbor_enc_array(&e, 0);

    /* 0x03: aaguid */
    vk_cbor_enc_uint(&e, 0x03);
    vk_cbor_enc_bytes(&e, VK_FIDO_AAGUID, VK_FIDO_AAGUID_LEN);

    /* 0x04: options (canonical text order by length then lex: "rk", "up", "plat", "clientPin") */
    vk_cbor_enc_uint(&e, 0x04);
    vk_cbor_enc_map(&e, 4);
    vk_cbor_enc_text(&e, "rk");
    vk_cbor_enc_bool(&e, true);
    vk_cbor_enc_text(&e, "up");
    vk_cbor_enc_bool(&e, true);
    vk_cbor_enc_text(&e, "plat");
    vk_cbor_enc_bool(&e, false);
    vk_cbor_enc_text(&e, "clientPin");
    vk_cbor_enc_bool(&e, pin_set);

    /* 0x05: maxMsgSize */
    vk_cbor_enc_uint(&e, 0x05);
    vk_cbor_enc_uint(&e, CTAP2_MAX_MSG_SIZE);

    /* 0x06: pinUvAuthProtocols */
    vk_cbor_enc_uint(&e, 0x06);
    vk_cbor_enc_array(&e, 1);
    vk_cbor_enc_uint(&e, 1);

    /* 0x07: maxCredentialCountInList */
    vk_cbor_enc_uint(&e, 0x07);
    vk_cbor_enc_uint(&e, CTAP2_MAX_CRED_LIST);

    /* 0x08: maxCredentialIdLength */
    vk_cbor_enc_uint(&e, 0x08);
    vk_cbor_enc_uint(&e, 128u);

    /* 0x09: transports */
    vk_cbor_enc_uint(&e, 0x09);
    vk_cbor_enc_array(&e, 1);
    vk_cbor_enc_text(&e, "usb");

    /* 0x0A: algorithms (canonical inner map order: "alg" len 3 before "type" len 4) */
    vk_cbor_enc_uint(&e, 0x0A);
    vk_cbor_enc_array(&e, 1);
    vk_cbor_enc_map(&e, 2);
    vk_cbor_enc_text(&e, "alg");
    vk_cbor_enc_int(&e, -7);
    vk_cbor_enc_text(&e, "type");
    vk_cbor_enc_text(&e, "public-key");

    if (e.overflow || 1 + e.len > rsp_cap) {
        return status_only(rsp, CTAP2_ERR_PROCESSING);
    }
    rsp[0] = CTAP2_OK;
    memcpy(rsp + 1, buf, e.len);
    return 1 + e.len;
}

static size_t handle_client_pin(const uint8_t *params, size_t params_len,
                                uint8_t *rsp, size_t rsp_cap,
                                vk_ctap2_keepalive_cb_t keepalive_cb,
                                void *keepalive_ctx)
{
    vk_cbor_dec_t d;
    vk_cbor_dec_init(&d, params, params_len);
    size_t mcount = 0;
    if (!vk_cbor_dec_enter_map(&d, &mcount)) {
        return status_only(rsp, CTAP2_ERR_INVALID_CBOR);
    }

    uint64_t proto = 0, subcmd = 0;
    bool has_proto = false, has_subcmd = false, has_peer_ka = false;
    uint8_t peer_pub[65];
    const uint8_t *pin_auth = NULL, *new_pin_enc = NULL, *pin_hash_enc = NULL;
    size_t pin_auth_len = 0, new_pin_enc_len = 0, pin_hash_enc_len = 0;

    for (size_t i = 0; i < mcount; i++) {
        uint64_t key = 0;
        if (!vk_cbor_dec_uint(&d, &key)) return status_only(rsp, CTAP2_ERR_INVALID_CBOR);
        switch (key) {
        case 0x01:
            if (!vk_cbor_dec_uint(&d, &proto)) return status_only(rsp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
            has_proto = true;
            break;
        case 0x02:
            if (!vk_cbor_dec_uint(&d, &subcmd)) return status_only(rsp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
            has_subcmd = true;
            break;
        case 0x03:
            if (!parse_cose_peer_pubkey(&d, peer_pub)) return status_only(rsp, CTAP2_ERR_INVALID_CBOR);
            has_peer_ka = true;
            break;
        case 0x04:
            if (!vk_cbor_dec_bytes(&d, &pin_auth, &pin_auth_len)) return status_only(rsp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
            break;
        case 0x05:
            if (!vk_cbor_dec_bytes(&d, &new_pin_enc, &new_pin_enc_len)) return status_only(rsp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
            break;
        case 0x06:
            if (!vk_cbor_dec_bytes(&d, &pin_hash_enc, &pin_hash_enc_len)) return status_only(rsp, CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
            break;
        default:
            if (!vk_cbor_dec_skip(&d)) return status_only(rsp, CTAP2_ERR_INVALID_CBOR);
            break;
        }
    }

    if (!has_subcmd) {
        return status_traced(rsp, "PIN", CTAP2_ERR_MISSING_PARAMETER, "nosub");
    }
    char pin_tag[8];
    snprintf(pin_tag, sizeof(pin_tag), "PIN:%02X", (unsigned)(subcmd & 0xFFu));
    /* Android/Chrome may omit pinProtocol on getRetries (0x01); enforce proto=1 on all other subcommands */
    if (has_proto && proto != 1) {
        return status_traced(rsp, pin_tag, CTAP1_ERR_INVALID_PARAMETER, "proto");
    }
    if (subcmd != 0x01 && !has_proto) {
        return status_traced(rsp, pin_tag, CTAP2_ERR_MISSING_PARAMETER, "noproto");
    }

    keepalive_bridge_t proc_bridge = {
        .cb = keepalive_cb,
        .ctx = keepalive_ctx,
        .status = CTAP2_KEEPALIVE_PROCESSING,
    };

    uint8_t opt_vek[VK_VEK_LEN];
    const uint8_t *vek_ptr = vk_storage_copy_vek_if_unlocked(opt_vek) ? opt_vek : NULL;
    size_t out_len = 1;
    rsp[0] = CTAP2_OK;

    switch (subcmd) {
    case 0x01: { /* getRetries */
        vk_cbor_enc_t e;
        vk_cbor_enc_init(&e, rsp + 1, rsp_cap - 1);
        vk_cbor_enc_map(&e, 1);
        vk_cbor_enc_uint(&e, 0x03);
        vk_cbor_enc_uint(&e, vk_fido_store_get_pin_retries());
        out_len = 1 + e.len;
        break;
    }

    case 0x02: { /* getKeyAgreement */
        uint8_t ka_pub_copy[65];
        portENTER_CRITICAL(&s_state_mux);
        memcpy(ka_pub_copy, s_ka_pub, sizeof(ka_pub_copy));
        portEXIT_CRITICAL(&s_state_mux);
        vk_cbor_enc_t e;
        vk_cbor_enc_init(&e, rsp + 1, rsp_cap - 1);
        vk_cbor_enc_map(&e, 1);
        vk_cbor_enc_uint(&e, 0x01);
        encode_cose_p256_key(&e, -25, ka_pub_copy);
        out_len = 1 + e.len;
        break;
    }

    case 0x03: { /* setPIN */
        if (vk_fido_store_is_pin_set()) {
            out_len = status_only(rsp, CTAP2_ERR_NOT_ALLOWED);
            break;
        }
        if (!has_peer_ka || !pin_auth || !new_pin_enc || new_pin_enc_len < 64 || (new_pin_enc_len % 16u) != 0) {
            out_len = status_only(rsp, CTAP2_ERR_MISSING_PARAMETER);
            break;
        }
        uint8_t shared[32];
        if (!compute_shared_secret(peer_pub, shared)) {
            out_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER);
            break;
        }
        if (!verify_pin_auth_16(shared, sizeof(shared), new_pin_enc, new_pin_enc_len, pin_auth, pin_auth_len)) {
            vk_crypto_zeroize(shared, sizeof(shared));
            out_len = status_only(rsp, CTAP2_ERR_PIN_AUTH_INVALID);
            break;
        }
        uint8_t pin_plain[128] = {0};
        if (new_pin_enc_len > sizeof(pin_plain)) {
            vk_crypto_zeroize(shared, sizeof(shared));
            out_len = status_only(rsp, CTAP2_ERR_PIN_POLICY_VIOLATION);
            break;
        }
        static const uint8_t zero_iv[16] = {0};
        esp_err_t err = vk_crypto_aes256_cbc_decrypt_nopad(shared, zero_iv, new_pin_enc, new_pin_enc_len, pin_plain);
        vk_crypto_zeroize(shared, sizeof(shared));
        size_t pin_len = (err == ESP_OK) ? trim_pin_len(pin_plain, new_pin_enc_len) : 0;
        if (err != ESP_OK || pin_len < 4 || pin_len > 63) {
            vk_crypto_zeroize(pin_plain, sizeof(pin_plain));
            out_len = status_only(rsp, CTAP2_ERR_PIN_POLICY_VIOLATION);
            break;
        }
        if (keepalive_cb) keepalive_cb(keepalive_ctx, CTAP2_KEEPALIVE_PROCESSING);
        uint8_t digest[32];
        vk_crypto_sha256(pin_plain, pin_len, digest);
        vk_crypto_zeroize(pin_plain, sizeof(pin_plain));
        err = vk_fido_store_set_pin_ex(digest, vek_ptr, ux_keepalive_adapter, &proc_bridge);
        vk_crypto_zeroize(digest, sizeof(digest));
        if (err != ESP_OK) {
            out_len = status_only(rsp, (err == ESP_ERR_INVALID_STATE) ? CTAP2_ERR_OPERATION_DENIED : CTAP2_ERR_PROCESSING);
        }
        break;
    }

    case 0x04: { /* changePIN */
        if (!vk_fido_store_is_pin_set()) {
            out_len = status_only(rsp, CTAP2_ERR_PIN_NOT_SET);
            break;
        }
        if (vk_fido_store_get_pin_retries() == 0) {
            out_len = status_only(rsp, CTAP2_ERR_PIN_BLOCKED);
            break;
        }
        if (ctap2_get_consec_fails() >= 3) {
            out_len = status_only(rsp, CTAP2_ERR_PIN_AUTH_BLOCKED);
            break;
        }
        if (!has_peer_ka || !pin_auth || !new_pin_enc || !pin_hash_enc ||
            new_pin_enc_len < 64 || (new_pin_enc_len % 16u) != 0 || pin_hash_enc_len != 16 ||
            new_pin_enc_len > 128) {
            out_len = status_only(rsp, CTAP2_ERR_MISSING_PARAMETER);
            break;
        }
        uint8_t shared[32];
        if (!compute_shared_secret(peer_pub, shared)) {
            out_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER);
            break;
        }
        uint8_t concat[144];
        memcpy(concat, new_pin_enc, new_pin_enc_len);
        memcpy(concat + new_pin_enc_len, pin_hash_enc, 16);
        bool auth_ok = verify_pin_auth_16(shared, sizeof(shared), concat, new_pin_enc_len + 16, pin_auth, pin_auth_len);
        vk_crypto_zeroize(concat, sizeof(concat));
        if (!auth_ok) {
            vk_crypto_zeroize(shared, sizeof(shared));
            out_len = status_only(rsp, CTAP2_ERR_PIN_AUTH_INVALID);
            break;
        }
        static const uint8_t zero_iv[16] = {0};
        uint8_t old_hash16[16];
        uint8_t new_pin_plain[128] = {0};
        esp_err_t e1 = vk_crypto_aes256_cbc_decrypt_nopad(shared, zero_iv, pin_hash_enc, 16, old_hash16);
        esp_err_t e2 = vk_crypto_aes256_cbc_decrypt_nopad(shared, zero_iv, new_pin_enc, new_pin_enc_len, new_pin_plain);
        vk_crypto_zeroize(shared, sizeof(shared));
        size_t new_len = (e2 == ESP_OK) ? trim_pin_len(new_pin_plain, new_pin_enc_len) : 0;
        if (e1 != ESP_OK || e2 != ESP_OK || new_len < 4 || new_len > 63) {
            vk_crypto_zeroize(old_hash16, sizeof(old_hash16));
            vk_crypto_zeroize(new_pin_plain, sizeof(new_pin_plain));
            out_len = status_only(rsp, CTAP2_ERR_PIN_POLICY_VIOLATION);
            break;
        }
        if (keepalive_cb) keepalive_cb(keepalive_ctx, CTAP2_KEEPALIVE_PROCESSING);
        uint8_t new_digest[32];
        vk_crypto_sha256(new_pin_plain, new_len, new_digest);
        vk_crypto_zeroize(new_pin_plain, sizeof(new_pin_plain));
        uint32_t pin_gen = ctap2_get_token_gen();
        esp_err_t err = vk_fido_store_change_pin_ex(old_hash16, new_digest, vek_ptr, ux_keepalive_adapter, &proc_bridge);
        vk_crypto_zeroize(old_hash16, sizeof(old_hash16));
        vk_crypto_zeroize(new_digest, sizeof(new_digest));
        if (err == ESP_OK) {
            /* Per CTAP2 spec, invalidate existing pinToken on changePIN */
            portENTER_CRITICAL(&s_state_mux);
            if (s_pin_token_gen == pin_gen) {
                ctap2_rtc_save_fails_locked(0);
            }
            vk_crypto_zeroize(s_pin_token, sizeof(s_pin_token));
            s_pin_token_valid = false;
            s_pin_token_gen++;
            clear_next_assertions_locked();
            portEXIT_CRITICAL(&s_state_mux);
        } else if (err == ESP_ERR_NOT_ALLOWED) {
            out_len = status_only(rsp, CTAP2_ERR_PIN_BLOCKED);
        } else if (err == ESP_ERR_INVALID_RESPONSE) {
            uint8_t fails = ctap2_inc_consec_fails();
            regen_ka_keypair();
            out_len = status_only(rsp, (fails >= 3) ? CTAP2_ERR_PIN_AUTH_BLOCKED : CTAP2_ERR_PIN_INVALID);
        } else {
            out_len = status_only(rsp, CTAP2_ERR_PROCESSING);
        }
        break;
    }

    case 0x05: { /* getPinToken */
        if (!vk_fido_store_is_pin_set()) {
            out_len = status_only(rsp, CTAP2_ERR_PIN_NOT_SET);
            break;
        }
        if (vk_fido_store_get_pin_retries() == 0) {
            out_len = status_only(rsp, CTAP2_ERR_PIN_BLOCKED);
            break;
        }
        if (ctap2_get_consec_fails() >= 3) {
            out_len = status_only(rsp, CTAP2_ERR_PIN_AUTH_BLOCKED);
            break;
        }
        if (!has_peer_ka || !pin_hash_enc || pin_hash_enc_len != 16) {
            out_len = status_only(rsp, CTAP2_ERR_MISSING_PARAMETER);
            break;
        }
        uint8_t shared[32];
        if (!compute_shared_secret(peer_pub, shared)) {
            out_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER);
            break;
        }
        static const uint8_t zero_iv[16] = {0};
        uint8_t pin_hash16[16];
        esp_err_t derr = vk_crypto_aes256_cbc_decrypt_nopad(shared, zero_iv, pin_hash_enc, 16, pin_hash16);
        if (derr != ESP_OK) {
            vk_crypto_zeroize(shared, sizeof(shared));
            out_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER);
            break;
        }
        if (keepalive_cb) keepalive_cb(keepalive_ctx, CTAP2_KEEPALIVE_PROCESSING);
        uint32_t pin_gen = ctap2_get_token_gen();
        esp_err_t verr = vk_fido_store_verify_pin_and_unlock_ex(pin_hash16, vek_ptr, ux_keepalive_adapter, &proc_bridge);
        vk_crypto_zeroize(pin_hash16, sizeof(pin_hash16));
        if (verr != ESP_OK) {
            vk_crypto_zeroize(shared, sizeof(shared));
            if (verr == ESP_ERR_NOT_ALLOWED) {
                out_len = status_only(rsp, CTAP2_ERR_PIN_BLOCKED);
            } else if (verr == ESP_ERR_INVALID_RESPONSE) {
                uint8_t fails = ctap2_inc_consec_fails();
                regen_ka_keypair();
                out_len = status_only(rsp, (fails >= 3) ? CTAP2_ERR_PIN_AUTH_BLOCKED : CTAP2_ERR_PIN_INVALID);
            } else {
                out_len = status_only(rsp, CTAP2_ERR_PROCESSING);
            }
            break;
        }

        uint8_t new_tok[16];
        vk_crypto_random(new_tok, sizeof(new_tok));
        bool published = false;
        portENTER_CRITICAL(&s_state_mux);
        if (s_pin_token_gen == pin_gen) {
            ctap2_rtc_save_fails_locked(0);
            memcpy(s_pin_token, new_tok, sizeof(s_pin_token));
            s_pin_token_valid = true;
            published = true;
        }
        portEXIT_CRITICAL(&s_state_mux);
        if (!published) {
            vk_crypto_zeroize(new_tok, sizeof(new_tok));
            vk_crypto_zeroize(shared, sizeof(shared));
            out_len = status_only(rsp, CTAP2_ERR_OPERATION_DENIED);
            break;
        }

        /* PIN Protocol v1: strictly 16-byte pinToken -> CBOR 0x00 A1 02 50 <16B> (20B total) */
        uint8_t token_enc[16];
        vk_crypto_aes256_cbc_encrypt_nopad(shared, zero_iv, new_tok, sizeof(new_tok), token_enc);
        vk_crypto_zeroize(new_tok, sizeof(new_tok));
        vk_crypto_zeroize(shared, sizeof(shared));

        vk_cbor_enc_t e;
        vk_cbor_enc_init(&e, rsp + 1, rsp_cap - 1);
        vk_cbor_enc_map(&e, 1);
        vk_cbor_enc_uint(&e, 0x02);
        vk_cbor_enc_bytes(&e, token_enc, sizeof(token_enc));
        vk_crypto_zeroize(token_enc, sizeof(token_enc));
        out_len = 1 + e.len;
        break;
    }

    default:
        out_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER);
        break;
    }

    vk_crypto_zeroize(opt_vek, sizeof(opt_vek));
    if (subcmd == 0x05 && rsp[0] == CTAP2_OK) {
        char len_detail[16];
        snprintf(len_detail, sizeof(len_detail), "L%u", (unsigned)out_len);
        vk_ctap2_trace_record(pin_tag, rsp[0], len_detail);
    } else {
        vk_ctap2_trace_record(pin_tag, rsp[0], (rsp[0] == CTAP2_OK) ? "ok" : "err");
    }
    return out_len;
}

static bool parse_make_cred_options(vk_cbor_dec_t *d, bool *out_rk, bool *out_uv,
                                    uint8_t *out_err, const char **out_detail)
{
    size_t om = 0;
    if (!vk_cbor_dec_enter_map(d, &om)) {
        *out_err = CTAP2_ERR_INVALID_CBOR;
        *out_detail = "opt";
        return false;
    }
    for (size_t j = 0; j < om; j++) {
        const char *k = NULL;
        size_t kl = 0;
        bool bv = false;
        if (!vk_cbor_dec_text(d, &k, &kl) || !vk_cbor_dec_bool(d, &bv)) {
            *out_err = CTAP2_ERR_INVALID_CBOR;
            *out_detail = "opt_kv";
            return false;
        }
        if (kl == 2 && memcmp(k, "rk", 2) == 0) {
            *out_rk = bv;
        } else if (kl == 2 && memcmp(k, "uv", 2) == 0) {
            *out_uv = bv;
        } else if (kl == 2 && memcmp(k, "up", 2) == 0) {
            /* Some clients send "up": true in MakeCredential; only reject explicit false */
            if (!bv) {
                *out_err = CTAP2_ERR_INVALID_OPTION;
                *out_detail = "opt_up";
                return false;
            }
        } else if (bv) {
            *out_err = CTAP2_ERR_UNSUPPORTED_OPTION;
            *out_detail = "opt_unk";
            return false;
        }
    }
    return true;
}

static size_t handle_make_credential(const uint8_t *params, size_t params_len,
                                     uint8_t *rsp, size_t rsp_cap,
                                     volatile bool *cancel_flag,
                                     vk_ctap2_keepalive_cb_t keepalive_cb,
                                     void *keepalive_ctx)
{
    vk_cbor_dec_t d;
    vk_cbor_dec_init(&d, params, params_len);
    size_t mcount = 0;
    if (!vk_cbor_dec_enter_map(&d, &mcount)) {
        return status_only(rsp, CTAP2_ERR_INVALID_CBOR);
    }

    const uint8_t *cdh = NULL;
    size_t cdh_len = 0;
    char rp_id[VK_FIDO_RP_ID_MAX] = {0};
    char rp_name[VK_FIDO_RP_NAME_MAX] = {0};
    bool has_rp = false, has_user = false, has_params = false, es256_ok = false;
    uint8_t user_id[VK_FIDO_USER_ID_MAX] = {0};
    size_t user_id_len = 0;
    char user_name[VK_FIDO_USER_NAME_MAX] = {0};
    char user_disp[VK_FIDO_USER_DISP_MAX] = {0};
    cred_ref_t exclude_list[CTAP2_MAX_CRED_LIST];
    size_t exclude_count = 0;
    bool opt_rk = false, opt_uv = false;
    const uint8_t *pin_auth = NULL;
    size_t pin_auth_len = 0;
    bool has_pin_auth = false;
    bool has_pin_proto = false;
    uint64_t pin_proto = 1;

    for (size_t i = 0; i < mcount; i++) {
        uint64_t key = 0;
        if (!vk_cbor_dec_uint(&d, &key)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "key");
        switch (key) {
        case 0x01:
            if (!vk_cbor_dec_bytes(&d, &cdh, &cdh_len) || cdh_len != 32) {
                return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "cdh");
            }
            break;
        case 0x02: { /* rp */
            size_t rm = 0;
            if (!vk_cbor_dec_enter_map(&d, &rm)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "rp");
            for (size_t j = 0; j < rm; j++) {
                const char *k = NULL, *v = NULL;
                size_t kl = 0, vl = 0;
                if (!vk_cbor_dec_text(&d, &k, &kl)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "rp_k");
                if (kl == 2 && memcmp(k, "id", 2) == 0) {
                    if (!vk_cbor_dec_text(&d, &v, &vl)) return status_traced(rsp, "MKCRED", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "rp_id");
                    copy_str_bounded(rp_id, sizeof(rp_id), v, vl);
                    has_rp = (vl > 0);
                } else if (kl == 4 && memcmp(k, "name", 4) == 0) {
                    if (!vk_cbor_dec_text(&d, &v, &vl)) return status_traced(rsp, "MKCRED", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "rp_nm");
                    copy_str_bounded(rp_name, sizeof(rp_name), v, vl);
                } else {
                    if (!vk_cbor_dec_skip(&d)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "rp_sk");
                }
            }
            break;
        }
        case 0x03: { /* user */
            size_t um = 0;
            if (!vk_cbor_dec_enter_map(&d, &um)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "usr");
            for (size_t j = 0; j < um; j++) {
                const char *k = NULL, *v = NULL;
                size_t kl = 0, vl = 0;
                if (!vk_cbor_dec_text(&d, &k, &kl)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "usr_k");
                if (kl == 2 && memcmp(k, "id", 2) == 0) {
                    const uint8_t *uid = NULL;
                    size_t ul = 0;
                    if (!vk_cbor_dec_bytes(&d, &uid, &ul) || ul > VK_FIDO_USER_ID_MAX) {
                        return status_traced(rsp, "MKCRED", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "usr_id");
                    }
                    memcpy(user_id, uid, ul);
                    user_id_len = ul;
                    has_user = true;
                } else if (kl == 4 && memcmp(k, "name", 4) == 0) {
                    if (!vk_cbor_dec_text(&d, &v, &vl)) return status_traced(rsp, "MKCRED", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "usr_nm");
                    copy_str_bounded(user_name, sizeof(user_name), v, vl);
                } else if (kl == 11 && memcmp(k, "displayName", 11) == 0) {
                    if (!vk_cbor_dec_text(&d, &v, &vl)) return status_traced(rsp, "MKCRED", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "usr_dn");
                    copy_str_bounded(user_disp, sizeof(user_disp), v, vl);
                } else {
                    if (!vk_cbor_dec_skip(&d)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "usr_sk");
                }
            }
            break;
        }
        case 0x04:
            has_params = true;
            es256_ok = check_pub_key_cred_params_es256(&d);
            if (d.error) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "params");
            break;
        case 0x05:
            if (!parse_cred_desc_list(&d, exclude_list, CTAP2_MAX_CRED_LIST, &exclude_count)) {
                return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "excl");
            }
            break;
        case 0x07: { /* options */
            uint8_t opt_err = CTAP2_ERR_INVALID_CBOR;
            const char *opt_detail = "opt";
            if (!parse_make_cred_options(&d, &opt_rk, &opt_uv, &opt_err, &opt_detail)) {
                return status_traced(rsp, "MKCRED", opt_err, opt_detail);
            }
            break;
        }
        case 0x08:
            if (!vk_cbor_dec_bytes(&d, &pin_auth, &pin_auth_len)) {
                return status_traced(rsp, "MKCRED", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "pa");
            }
            has_pin_auth = true;
            break;
        case 0x09:
            if (!vk_cbor_dec_uint(&d, &pin_proto)) return status_traced(rsp, "MKCRED", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "pp");
            has_pin_proto = true;
            break;
        default:
            if (!vk_cbor_dec_skip(&d)) return status_traced(rsp, "MKCRED", CTAP2_ERR_INVALID_CBOR, "skip");
            break;
        }
    }

    if (!cdh || !has_rp || !has_user || !has_params) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_MISSING_PARAMETER, "miss");
    }
    if (!es256_ok) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_UNSUPPORTED_ALGORITHM, "alg");
    }
    if (opt_uv) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_UNSUPPORTED_OPTION, "opt_uv");
    }

    bool pin_set = vk_fido_store_is_pin_set();
    bool uv_verified = false;
    if (has_pin_auth) {
        if (pin_auth_len == 0) {
            if (pin_set && vk_fido_store_get_pin_retries() == 0) {
                return status_traced(rsp, "MKCRED", CTAP2_ERR_PIN_BLOCKED, "blocked");
            }
            return status_traced(rsp, "MKCRED", pin_set ? CTAP2_ERR_PIN_AUTH_INVALID : CTAP2_ERR_PIN_NOT_SET, "pa_0");
        }
        if (pin_set && vk_fido_store_get_pin_retries() == 0) {
            return status_traced(rsp, "MKCRED", CTAP2_ERR_PIN_BLOCKED, "blocked");
        }
        if ((has_pin_proto && pin_proto != 1) ||
            !verify_pin_token_auth(cdh, pin_auth, pin_auth_len)) {
            return status_traced(rsp, "MKCRED", CTAP2_ERR_PIN_AUTH_INVALID, "pa_bad");
        }
        uv_verified = true;
    } else if (pin_set) {
        return status_traced(rsp, "MKCRED",
                             (vk_fido_store_get_pin_retries() == 0) ? CTAP2_ERR_PIN_BLOCKED : CTAP2_ERR_PIN_REQUIRED,
                             "pin_req");
    }

    /* Require FIDO_KEY unlocked in SRAM (via phone unlock or PIN verification) */
    if (!vk_fido_store_is_key_unlocked()) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_OPERATION_DENIED, "locked");
    }

    /* Wait for physical BOOT short press with pulsing Cyan LED + 100ms UPNEEDED keepalives */
    keepalive_bridge_t bridge = {
        .cb = keepalive_cb,
        .ctx = keepalive_ctx,
        .status = CTAP2_KEEPALIVE_UPNEEDED,
    };
    bool touched = vk_ux_wait_for_touch_cancellable(CTAP2_TOUCH_TIMEOUT_MS, true, cancel_flag,
                                                    ux_keepalive_adapter, &bridge);
    refresh_led_after_fido();
    if (cancel_flag && *cancel_flag) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_KEEPALIVE_CANCEL, "cancel");
    }
    if (!touched) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_USER_ACTION_TIMEOUT, "touch_to");
    }

    if (keepalive_cb) keepalive_cb(keepalive_ctx, CTAP2_KEEPALIVE_PROCESSING);

    uint8_t rp_id_hash[32];
    vk_crypto_sha256((const uint8_t *)rp_id, strlen(rp_id), rp_id_hash);

    /* Enforce excludeList after UP check per CTAP2 spec */
    for (size_t i = 0; i < exclude_count; i++) {
        if (vk_fido_store_find_by_cred_id(rp_id_hash, exclude_list[i].id, exclude_list[i].len, NULL)) {
            return status_traced(rsp, "MKCRED", CTAP2_ERR_CREDENTIAL_EXCLUDED, "excl");
        }
    }

    uint8_t priv[32];
    uint8_t pub[65];
    if (vk_crypto_p256_keypair(priv, pub) != ESP_OK) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_PROCESSING, "key_err");
    }

    memset(&s_mkcred_rec, 0, sizeof(s_mkcred_rec));
    s_mkcred_rec.is_discoverable = opt_rk;
    memcpy(s_mkcred_rec.rp_id_hash, rp_id_hash, 32);
    snprintf(s_mkcred_rec.rp_id, sizeof(s_mkcred_rec.rp_id), "%s", rp_id);
    const char *rn = rp_name[0] ? rp_name : rp_id;
    copy_str_bounded(s_mkcred_rec.rp_name, sizeof(s_mkcred_rec.rp_name), rn, strlen(rn));
    memcpy(s_mkcred_rec.user_id, user_id, user_id_len);
    s_mkcred_rec.user_id_len = user_id_len;
    snprintf(s_mkcred_rec.user_name, sizeof(s_mkcred_rec.user_name), "%s", user_name);
    const char *ud = user_disp[0] ? user_disp : user_name;
    copy_str_bounded(s_mkcred_rec.user_display_name, sizeof(s_mkcred_rec.user_display_name), ud, strlen(ud));
    memcpy(s_mkcred_rec.priv_key, priv, 32);
    s_mkcred_rec.sign_count = 0;
    s_mkcred_rec.created_at = (int64_t)time(NULL);

    /*
     * Persist BOTH discoverable (rk=true) and non-discoverable (rk=false / omitted) credentials
     * encrypted under FIDO_KEY in /vault/passkeys.bin so security keys registered from desktop
     * apps (e.g. Discord) remain visible, manageable, and backed up with the vault.
     * Legacy 92-byte stateless wrapped credential IDs remain accepted on GetAssertion/excludeList.
     */
    vk_crypto_random(s_mkcred_rec.cred_id, VK_FIDO_CRED_ID_LEN);
    s_mkcred_rec.cred_id_len = VK_FIDO_CRED_ID_LEN;
    uint32_t new_id = 0;
    esp_err_t serr = vk_fido_store_save_discoverable(&s_mkcred_rec, &new_id);
    vk_crypto_zeroize(priv, sizeof(priv));
    vk_crypto_zeroize(s_mkcred_rec.priv_key, sizeof(s_mkcred_rec.priv_key));

    if (serr != ESP_OK) {
        vk_crypto_zeroize(&s_mkcred_rec, sizeof(s_mkcred_rec));
        return status_traced(rsp, "MKCRED",
                             (serr == ESP_ERR_NO_MEM) ? CTAP2_ERR_KEY_STORE_FULL : CTAP2_ERR_PROCESSING,
                             (serr == ESP_ERR_NO_MEM) ? "full" : "save_err");
    }

    /* Build CBOR COSE_Key */
    uint8_t cose_buf[96];
    vk_cbor_enc_t ce;
    vk_cbor_enc_init(&ce, cose_buf, sizeof(cose_buf));
    encode_cose_p256_key(&ce, -7, pub);

    /* Build authenticatorData */
    uint8_t auth_data[256];
    size_t ad_len = 0;
    memcpy(auth_data + ad_len, rp_id_hash, 32);
    ad_len += 32;
    auth_data[ad_len++] = (uint8_t)(CTAP2_FLAG_UP | CTAP2_FLAG_AT | (uv_verified ? CTAP2_FLAG_UV : 0u));
    /* signCount = 0 (4B BE) */
    auth_data[ad_len++] = 0;
    auth_data[ad_len++] = 0;
    auth_data[ad_len++] = 0;
    auth_data[ad_len++] = 0;
    /* AAGUID (16B) */
    memcpy(auth_data + ad_len, VK_FIDO_AAGUID, VK_FIDO_AAGUID_LEN);
    ad_len += VK_FIDO_AAGUID_LEN;
    /* credentialIdLength (2B BE) */
    auth_data[ad_len++] = (uint8_t)((s_mkcred_rec.cred_id_len >> 8) & 0xFFu);
    auth_data[ad_len++] = (uint8_t)(s_mkcred_rec.cred_id_len & 0xFFu);
    memcpy(auth_data + ad_len, s_mkcred_rec.cred_id, s_mkcred_rec.cred_id_len);
    ad_len += s_mkcred_rec.cred_id_len;
    vk_crypto_zeroize(&s_mkcred_rec, sizeof(s_mkcred_rec));
    memcpy(auth_data + ad_len, cose_buf, ce.len);
    ad_len += ce.len;

    /* Response map: {0x01: "none", 0x02: authData, 0x03: {}} */
    vk_cbor_enc_t e;
    vk_cbor_enc_init(&e, rsp + 1, rsp_cap - 1);
    vk_cbor_enc_map(&e, 3);
    vk_cbor_enc_uint(&e, 0x01);
    vk_cbor_enc_text(&e, "none");
    vk_cbor_enc_uint(&e, 0x02);
    vk_cbor_enc_bytes(&e, auth_data, ad_len);
    vk_cbor_enc_uint(&e, 0x03);
    vk_cbor_enc_map(&e, 0);

    if (e.overflow) {
        return status_traced(rsp, "MKCRED", CTAP2_ERR_PROCESSING, "ovf");
    }
    vk_ctap2_trace_record("MKCRED", CTAP2_OK,
                          opt_rk ? (uv_verified ? "rk1_uv" : "rk1")
                                 : (uv_verified ? "rk0_uv" : "rk0"));
    rsp[0] = CTAP2_OK;
    return 1 + e.len;
}

static size_t build_assertion_response(const vk_passkey_record_t *rec,
                                       const uint8_t cdh[32],
                                       uint8_t flags,
                                       uint32_t new_sc,
                                       size_t total_matches,
                                       bool include_user,
                                       uint8_t *rsp, size_t rsp_cap)
{
    uint8_t to_sign[37 + 32];
    memcpy(to_sign, rec->rp_id_hash, 32);
    to_sign[32] = flags;
    to_sign[33] = (uint8_t)((new_sc >> 24) & 0xFFu);
    to_sign[34] = (uint8_t)((new_sc >> 16) & 0xFFu);
    to_sign[35] = (uint8_t)((new_sc >> 8) & 0xFFu);
    to_sign[36] = (uint8_t)(new_sc & 0xFFu);
    memcpy(to_sign + 37, cdh, 32);

    uint8_t hash[32];
    vk_crypto_sha256(to_sign, sizeof(to_sign), hash);

    uint8_t der_sig[72];
    size_t der_len = 0;
    if (vk_crypto_p256_sign_hash_der(rec->priv_key, hash, der_sig, sizeof(der_sig), &der_len) != ESP_OK) {
        return status_only(rsp, CTAP2_ERR_PROCESSING);
    }

    bool emit_user = include_user && (rec->user_id_len > 0 || rec->user_name[0] || rec->user_display_name[0]);
    size_t map_items = 3;
    if (emit_user) map_items++;
    if (total_matches > 1) map_items++;

    vk_cbor_enc_t e;
    vk_cbor_enc_init(&e, rsp + 1, rsp_cap - 1);
    vk_cbor_enc_map(&e, map_items);

    /* 0x01: credential */
    vk_cbor_enc_uint(&e, 0x01);
    vk_cbor_enc_map(&e, 2);
    vk_cbor_enc_text(&e, "id");
    vk_cbor_enc_bytes(&e, rec->cred_id, rec->cred_id_len);
    vk_cbor_enc_text(&e, "type");
    vk_cbor_enc_text(&e, "public-key");

    /* 0x02: authData */
    vk_cbor_enc_uint(&e, 0x02);
    vk_cbor_enc_bytes(&e, to_sign, 37);

    /* 0x03: signature */
    vk_cbor_enc_uint(&e, 0x03);
    vk_cbor_enc_bytes(&e, der_sig, der_len);

    /* 0x04: user (for discoverable / empty-allowList assertions) */
    if (emit_user) {
        vk_cbor_enc_uint(&e, 0x04);
        size_t ucount = 1;
        if (rec->user_name[0]) ucount++;
        if (rec->user_display_name[0]) ucount++;
        vk_cbor_enc_map(&e, ucount);
        vk_cbor_enc_text(&e, "id");
        vk_cbor_enc_bytes(&e, rec->user_id, rec->user_id_len);
        if (rec->user_name[0]) {
            vk_cbor_enc_text(&e, "name");
            vk_cbor_enc_text(&e, rec->user_name);
        }
        if (rec->user_display_name[0]) {
            vk_cbor_enc_text(&e, "displayName");
            vk_cbor_enc_text(&e, rec->user_display_name);
        }
    }

    /* 0x05: numberOfCredentials (only on first response if > 1) */
    if (total_matches > 1) {
        vk_cbor_enc_uint(&e, 0x05);
        vk_cbor_enc_uint(&e, (uint64_t)total_matches);
    }

    if (e.overflow) {
        return status_only(rsp, CTAP2_ERR_PROCESSING);
    }
    rsp[0] = CTAP2_OK;
    return 1 + e.len;
}

static size_t handle_get_assertion(const uint8_t *params, size_t params_len,
                                   uint8_t *rsp, size_t rsp_cap,
                                   volatile bool *cancel_flag,
                                   vk_ctap2_keepalive_cb_t keepalive_cb,
                                   void *keepalive_ctx)
{
    clear_next_assertions();

    vk_cbor_dec_t d;
    vk_cbor_dec_init(&d, params, params_len);
    size_t mcount = 0;
    if (!vk_cbor_dec_enter_map(&d, &mcount)) {
        return status_only(rsp, CTAP2_ERR_INVALID_CBOR);
    }

    char rp_id[VK_FIDO_RP_ID_MAX] = {0};
    bool has_rp = false;
    const uint8_t *cdh = NULL;
    size_t cdh_len = 0;
    cred_ref_t allow_list[CTAP2_MAX_CRED_LIST];
    size_t allow_count = 0;
    bool opt_up = true, opt_uv = false;
    const uint8_t *pin_auth = NULL;
    size_t pin_auth_len = 0;
    bool has_pin_auth = false;
    bool has_pin_proto = false;
    uint64_t pin_proto = 1;

    for (size_t i = 0; i < mcount; i++) {
        uint64_t key = 0;
        if (!vk_cbor_dec_uint(&d, &key)) return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_CBOR, "key");
        switch (key) {
        case 0x01: {
            const char *s = NULL;
            size_t sl = 0;
            if (!vk_cbor_dec_text(&d, &s, &sl) || sl == 0) return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_CBOR, "rp");
            copy_str_bounded(rp_id, sizeof(rp_id), s, sl);
            has_rp = true;
            break;
        }
        case 0x02:
            if (!vk_cbor_dec_bytes(&d, &cdh, &cdh_len) || cdh_len != 32) {
                return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_CBOR, "cdh");
            }
            break;
        case 0x03:
            if (!parse_cred_desc_list(&d, allow_list, CTAP2_MAX_CRED_LIST, &allow_count)) {
                return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_CBOR, "allow");
            }
            break;
        case 0x05: {
            size_t om = 0;
            if (!vk_cbor_dec_enter_map(&d, &om)) return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_CBOR, "opt");
            for (size_t j = 0; j < om; j++) {
                const char *k = NULL;
                size_t kl = 0;
                bool bv = false;
                if (!vk_cbor_dec_text(&d, &k, &kl) || !vk_cbor_dec_bool(&d, &bv)) {
                    return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_CBOR, "opt_kv");
                }
                if (kl == 2 && memcmp(k, "up", 2) == 0) opt_up = bv;
                else if (kl == 2 && memcmp(k, "uv", 2) == 0) opt_uv = bv;
                else if (kl == 2 && memcmp(k, "rk", 2) == 0) return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_OPTION, "opt_rk");
                else if (bv) return status_traced(rsp, "GETASS", CTAP2_ERR_UNSUPPORTED_OPTION, "opt_unk");
            }
            break;
        }
        case 0x06:
            if (!vk_cbor_dec_bytes(&d, &pin_auth, &pin_auth_len)) {
                return status_traced(rsp, "GETASS", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "pa");
            }
            has_pin_auth = true;
            break;
        case 0x07:
            if (!vk_cbor_dec_uint(&d, &pin_proto)) return status_traced(rsp, "GETASS", CTAP2_ERR_CBOR_UNEXPECTED_TYPE, "pp");
            has_pin_proto = true;
            break;
        default:
            if (!vk_cbor_dec_skip(&d)) return status_traced(rsp, "GETASS", CTAP2_ERR_INVALID_CBOR, "skip");
            break;
        }
    }

    if (!has_rp || !cdh) return status_traced(rsp, "GETASS", CTAP2_ERR_MISSING_PARAMETER, "miss");
    if (opt_uv) return status_traced(rsp, "GETASS", CTAP2_ERR_UNSUPPORTED_OPTION, "opt_uv");

    bool pin_set = vk_fido_store_is_pin_set();
    bool uv_verified = false;
    if (has_pin_auth) {
        if (pin_auth_len == 0) {
            if (pin_set && vk_fido_store_get_pin_retries() == 0) {
                return status_traced(rsp, "GETASS", CTAP2_ERR_PIN_BLOCKED, "blocked");
            }
            return status_traced(rsp, "GETASS", pin_set ? CTAP2_ERR_PIN_AUTH_INVALID : CTAP2_ERR_PIN_NOT_SET, "pa_0");
        }
        if (pin_set && vk_fido_store_get_pin_retries() == 0) {
            return status_traced(rsp, "GETASS", CTAP2_ERR_PIN_BLOCKED, "blocked");
        }
        if ((has_pin_proto && pin_proto != 1) ||
            !verify_pin_token_auth(cdh, pin_auth, pin_auth_len)) {
            return status_traced(rsp, "GETASS", CTAP2_ERR_PIN_AUTH_INVALID, "pa_bad");
        }
        uv_verified = true;
    }

    if (!vk_fido_store_is_key_unlocked()) {
        char lk_detail[16];
        snprintf(lk_detail, sizeof(lk_detail), "lk_al%u", (unsigned)allow_count);
        return status_traced(rsp, "GETASS",
                             pin_set ? ((vk_fido_store_get_pin_retries() == 0) ? CTAP2_ERR_PIN_BLOCKED : CTAP2_ERR_PIN_REQUIRED)
                                     : CTAP2_ERR_OPERATION_DENIED,
                             lk_detail);
    }

    uint32_t op_gen = ctap2_get_token_gen();
    uint8_t rp_id_hash[32];
    vk_crypto_sha256((const uint8_t *)rp_id, strlen(rp_id), rp_id_hash);

    size_t match_count = 0;
    size_t out_len = 0;

    if (allow_count > 0) {
        for (size_t i = 0; i < allow_count && match_count < CTAP2_MAX_MULTI_ASSERT; i++) {
            if (vk_fido_store_find_by_cred_id(rp_id_hash, allow_list[i].id, allow_list[i].len, &s_assert_matches[match_count])) {
                match_count++;
            }
        }
    } else {
        vk_fido_store_find_by_rp(rp_id_hash, s_assert_matches, CTAP2_MAX_MULTI_ASSERT, &match_count);
    }

    if (match_count == 0) {
        char nc_detail[16];
        snprintf(nc_detail, sizeof(nc_detail), "al%u_no", (unsigned)allow_count);
        out_len = status_traced(rsp, "GETASS", CTAP2_ERR_NO_CREDENTIALS, nc_detail);
        goto cleanup;
    }

    /* Return user metadata whenever matched via empty allowList (passkey login) or marked discoverable */
    bool include_user = (allow_count == 0) || s_assert_matches[0].is_discoverable;

    /* Silent probe (up: false) succeeds only if credential matched without prompting or bumping signCount */
    if (!opt_up) {
        uint8_t flags = (uint8_t)(uv_verified ? CTAP2_FLAG_UV : 0u);
        out_len = build_assertion_response(&s_assert_matches[0], cdh, flags, s_assert_matches[0].sign_count, 1, include_user, rsp, rsp_cap);
        vk_ctap2_trace_record("GETASS", rsp[0], s_assert_matches[0].is_discoverable ? "sil_rk" : "sil_nd");
        goto cleanup;
    }

    keepalive_bridge_t bridge = {
        .cb = keepalive_cb,
        .ctx = keepalive_ctx,
        .status = CTAP2_KEEPALIVE_UPNEEDED,
    };
    bool touched = vk_ux_wait_for_touch_cancellable(CTAP2_TOUCH_TIMEOUT_MS, true, cancel_flag,
                                                    ux_keepalive_adapter, &bridge);
    refresh_led_after_fido();
    if (cancel_flag && *cancel_flag) {
        out_len = status_traced(rsp, "GETASS", CTAP2_ERR_KEEPALIVE_CANCEL, "cancel");
        goto cleanup;
    }
    if (!touched) {
        out_len = status_traced(rsp, "GETASS", CTAP2_ERR_USER_ACTION_TIMEOUT, "touch_to");
        goto cleanup;
    }

    if (keepalive_cb) keepalive_cb(keepalive_ctx, CTAP2_KEEPALIVE_PROCESSING);

    uint8_t flags = (uint8_t)(CTAP2_FLAG_UP | (uv_verified ? CTAP2_FLAG_UV : 0u));
    uint32_t new_sc = 0;
    /* Never sign with a counter that was not persisted */
    if (vk_fido_store_bump_sign_count(s_assert_matches[0].id, s_assert_matches[0].is_discoverable, &new_sc) != ESP_OK) {
        out_len = status_traced(rsp, "GETASS", CTAP2_ERR_PROCESSING, "counter");
        goto cleanup;
    }
    out_len = build_assertion_response(&s_assert_matches[0], cdh, flags, new_sc, match_count, include_user, rsp, rsp_cap);
    vk_ctap2_trace_record("GETASS", rsp[0],
                          (rsp[0] != CTAP2_OK) ? "sig_err"
                          : (s_assert_matches[0].is_discoverable
                                ? (uv_verified ? "ok_uv" : "ok")
                                : (uv_verified ? "nd_uv" : "nd")));

    if (match_count > 1 && rsp[0] == CTAP2_OK) {
        int64_t deadline_us = esp_timer_get_time() + CTAP2_NEXT_ASSERT_TIMEOUT_US;
        portENTER_CRITICAL(&s_state_mux);
        if (s_pin_token_gen == op_gen) {
            memcpy(s_next_asserts, s_assert_matches, match_count * sizeof(vk_passkey_record_t));
            s_next_total = match_count;
            s_next_idx = 1;
            memcpy(s_next_cdh, cdh, 32);
            s_next_uv = uv_verified ? CTAP2_FLAG_UV : 0u;
            s_next_include_user = include_user;
            s_next_deadline_us = deadline_us;
        }
        portEXIT_CRITICAL(&s_state_mux);
    }

cleanup:
    vk_crypto_zeroize(s_assert_matches, sizeof(s_assert_matches));
    return out_len;
}

static size_t handle_get_next_assertion(uint8_t *rsp, size_t rsp_cap)
{
    int64_t now = esp_timer_get_time();
    uint8_t cdh_copy[32];
    uint8_t uv_flag = 0;
    bool include_user = false;
    bool have_rec = false;
    bool exhausted = false;

    portENTER_CRITICAL(&s_state_mux);
    if (s_next_total == 0 || s_next_idx >= s_next_total || now > s_next_deadline_us) {
        clear_next_assertions_locked();
    } else {
        s_next_cur_rec = s_next_asserts[s_next_idx];
        vk_crypto_zeroize(&s_next_asserts[s_next_idx], sizeof(vk_passkey_record_t));
        s_next_idx++;
        memcpy(cdh_copy, s_next_cdh, sizeof(cdh_copy));
        uv_flag = s_next_uv;
        include_user = s_next_include_user || s_next_cur_rec.is_discoverable;
        exhausted = (s_next_idx >= s_next_total);
        if (exhausted) {
            clear_next_assertions_locked();
        }
        have_rec = true;
    }
    portEXIT_CRITICAL(&s_state_mux);

    if (!have_rec) {
        return status_only(rsp, CTAP2_ERR_NOT_ALLOWED);
    }

    uint8_t flags = (uint8_t)(CTAP2_FLAG_UP | uv_flag);
    uint32_t new_sc = 0;
    if (vk_fido_store_bump_sign_count(s_next_cur_rec.id, s_next_cur_rec.is_discoverable, &new_sc) != ESP_OK) {
        vk_crypto_zeroize(&s_next_cur_rec, sizeof(s_next_cur_rec));
        clear_next_assertions();
        return status_only(rsp, CTAP2_ERR_PROCESSING);
    }
    size_t out_len = build_assertion_response(&s_next_cur_rec, cdh_copy, flags, new_sc, 1,
                                              include_user, rsp, rsp_cap);
    vk_crypto_zeroize(&s_next_cur_rec, sizeof(s_next_cur_rec));
    if (!exhausted) {
        int64_t next_deadline = esp_timer_get_time() + CTAP2_NEXT_ASSERT_TIMEOUT_US;
        portENTER_CRITICAL(&s_state_mux);
        if (s_next_total > 0 && s_next_idx < s_next_total) {
            s_next_deadline_us = next_deadline;
        }
        portEXIT_CRITICAL(&s_state_mux);
    }
    return out_len;
}

static size_t handle_reset(uint8_t *rsp,
                           volatile bool *cancel_flag,
                           vk_ctap2_keepalive_cb_t keepalive_cb,
                           void *keepalive_ctx)
{
    /* CTAP2 spec: authenticatorReset only allowed within 10s of genuine power-on */
    if (!s_power_cycled ||
        (esp_timer_get_time() - vk_fido_store_get_boot_time_us()) > CTAP2_RESET_BOOT_WINDOW_US) {
        return status_only(rsp, CTAP2_ERR_NOT_ALLOWED);
    }

    keepalive_bridge_t bridge = {
        .cb = keepalive_cb,
        .ctx = keepalive_ctx,
        .status = CTAP2_KEEPALIVE_UPNEEDED,
    };
    bool touched = vk_ux_wait_for_touch_cancellable(CTAP2_TOUCH_TIMEOUT_MS, true, cancel_flag,
                                                    ux_keepalive_adapter, &bridge);
    refresh_led_after_fido();
    if (cancel_flag && *cancel_flag) {
        return status_only(rsp, CTAP2_ERR_KEEPALIVE_CANCEL);
    }
    if (!touched) {
        return status_only(rsp, CTAP2_ERR_USER_ACTION_TIMEOUT);
    }

    vk_ctap2_invalidate_pin_token();
    return (vk_fido_store_reset() == ESP_OK)
           ? status_only(rsp, CTAP2_OK)
           : status_only(rsp, CTAP2_ERR_PROCESSING);
}

void vk_ctap2_self_test(void)
{
    /* Verify canonical COSE_Key map key ordering: 1, 3, -1, -2, -3 (0x01, 0x03, 0x20, 0x21, 0x22) */
    uint8_t pub[65];
    memset(pub, 0x11, sizeof(pub));
    pub[0] = 0x04;
    uint8_t cose[96];
    vk_cbor_enc_t e;
    vk_cbor_enc_init(&e, cose, sizeof(cose));
    encode_cose_p256_key(&e, -7, pub);
    bool cose_ok = !e.overflow && e.len == 77 && cose[0] == 0xA5 &&
                   cose[1] == 0x01 && cose[2] == 0x02 &&
                   cose[3] == 0x03 && cose[4] == 0x26 &&
                   cose[5] == 0x20 && cose[6] == 0x01 &&
                   cose[7] == 0x21 && cose[42] == 0x22;
    /* Verify canonical PIN:05 16-byte pinToken CBOR encoding: {2: bstr(16)} -> A1 02 50 <16B> (19B) */
    uint8_t dummy_tok[16] = {0};
    uint8_t tok_cbor[32];
    vk_cbor_enc_t te;
    vk_cbor_enc_init(&te, tok_cbor, sizeof(tok_cbor));
    vk_cbor_enc_map(&te, 1);
    vk_cbor_enc_uint(&te, 0x02);
    vk_cbor_enc_bytes(&te, dummy_tok, sizeof(dummy_tok));
    bool tok_ok = !te.overflow && te.len == 19 &&
                  tok_cbor[0] == 0xA1 && tok_cbor[1] == 0x02 && tok_cbor[2] == 0x50;
    /* Verify canonical GetInfo CBOR map (keys 0x01..0x0A, non-null extensions/transports/algorithms) */
    uint8_t info_buf[256];
    size_t info_len = handle_get_info(info_buf, sizeof(info_buf));
    bool info_ok = (info_len > 2 && info_buf[0] == CTAP2_OK);
    bool has_ext = false, has_transports = false, has_algos = false, opt_order_ok = false;
    if (info_ok) {
        vk_cbor_dec_t d;
        vk_cbor_dec_init(&d, info_buf + 1, info_len - 1);
        size_t mcount = 0;
        if (!vk_cbor_dec_enter_map(&d, &mcount) || mcount != 10u) {
            info_ok = false;
        } else {
            uint64_t prev_key = 0;
            for (size_t i = 0; i < mcount && info_ok; i++) {
                uint64_t key = 0;
                if (!vk_cbor_dec_uint(&d, &key) || key != (i + 1u) || (i > 0 && key <= prev_key)) {
                    info_ok = false;
                    break;
                }
                prev_key = key;
                if (key == 0x02) {
                    size_t ac = 99;
                    if (vk_cbor_dec_enter_array(&d, &ac) && ac == 0u) has_ext = true;
                    else info_ok = false;
                } else if (key == 0x04) {
                    static const char *const exp_opt[4] = {"rk", "up", "plat", "clientPin"};
                    size_t om = 0;
                    if (!vk_cbor_dec_enter_map(&d, &om) || om != 4u) {
                        info_ok = false;
                    } else {
                        opt_order_ok = true;
                        for (size_t j = 0; j < 4u && info_ok; j++) {
                            const char *ok_s = NULL;
                            size_t ok_l = 0;
                            bool bv = false;
                            if (!vk_cbor_dec_text(&d, &ok_s, &ok_l) || !vk_cbor_dec_bool(&d, &bv)) {
                                info_ok = false;
                                break;
                            }
                            if (ok_l != strlen(exp_opt[j]) || memcmp(ok_s, exp_opt[j], ok_l) != 0) {
                                opt_order_ok = false;
                            }
                            if (j == 2u && bv) opt_order_ok = false; /* plat must be false */
                        }
                    }
                } else if (key == 0x09) {
                    size_t ac = 0;
                    const char *t = NULL;
                    size_t tl = 0;
                    if (vk_cbor_dec_enter_array(&d, &ac) && ac == 1u &&
                        vk_cbor_dec_text(&d, &t, &tl) && tl == 3u && memcmp(t, "usb", 3) == 0) {
                        has_transports = true;
                    } else {
                        info_ok = false;
                    }
                } else if (key == 0x0A) {
                    size_t ac = 0, am = 0;
                    const char *k0 = NULL, *k1 = NULL, *tv = NULL;
                    size_t k0l = 0, k1l = 0, tvl = 0;
                    int64_t alg = 0;
                    if (vk_cbor_dec_enter_array(&d, &ac) && ac == 1u &&
                        vk_cbor_dec_enter_map(&d, &am) && am == 2u &&
                        vk_cbor_dec_text(&d, &k0, &k0l) && k0l == 3u && memcmp(k0, "alg", 3) == 0 &&
                        vk_cbor_dec_int(&d, &alg) && alg == -7 &&
                        vk_cbor_dec_text(&d, &k1, &k1l) && k1l == 4u && memcmp(k1, "type", 4) == 0 &&
                        vk_cbor_dec_text(&d, &tv, &tvl) && tvl == 10u && memcmp(tv, "public-key", 10) == 0) {
                        has_algos = true;
                    } else {
                        info_ok = false;
                    }
                } else if (!vk_cbor_dec_skip(&d)) {
                    info_ok = false;
                }
            }
            if (info_ok && d.pos != d.len) {
                info_ok = false;
            }
        }
    }
    info_ok = info_ok && has_ext && opt_order_ok && has_transports && has_algos;
    /* Non-destructive in-memory check for MakeCredential options (rk:true, rk:false, omitted) */
    bool opt_parse_ok = true;
    {
        uint8_t obuf[32];
        vk_cbor_enc_t oe;
        vk_cbor_dec_t od;
        bool rk = false, uv = false;
        uint8_t oerr = 0;
        const char *odet = NULL;

        /* Case 1: {"rk": true, "up": true} */
        vk_cbor_enc_init(&oe, obuf, sizeof(obuf));
        vk_cbor_enc_map(&oe, 2);
        vk_cbor_enc_text(&oe, "rk");
        vk_cbor_enc_bool(&oe, true);
        vk_cbor_enc_text(&oe, "up");
        vk_cbor_enc_bool(&oe, true);
        vk_cbor_dec_init(&od, obuf, oe.len);
        opt_parse_ok = opt_parse_ok && parse_make_cred_options(&od, &rk, &uv, &oerr, &odet) && rk && !uv;

        /* Case 2: {"up": true, "rk": true} (reversed key order) */
        rk = false;
        uv = false;
        vk_cbor_enc_init(&oe, obuf, sizeof(obuf));
        vk_cbor_enc_map(&oe, 2);
        vk_cbor_enc_text(&oe, "up");
        vk_cbor_enc_bool(&oe, true);
        vk_cbor_enc_text(&oe, "rk");
        vk_cbor_enc_bool(&oe, true);
        vk_cbor_dec_init(&od, obuf, oe.len);
        opt_parse_ok = opt_parse_ok && parse_make_cred_options(&od, &rk, &uv, &oerr, &odet) && rk && !uv;

        /* Case 3: {"rk": false} */
        rk = true;
        vk_cbor_enc_init(&oe, obuf, sizeof(obuf));
        vk_cbor_enc_map(&oe, 1);
        vk_cbor_enc_text(&oe, "rk");
        vk_cbor_enc_bool(&oe, false);
        vk_cbor_dec_init(&od, obuf, oe.len);
        opt_parse_ok = opt_parse_ok && parse_make_cred_options(&od, &rk, &uv, &oerr, &odet) && !rk;

        /* Case 4: {} (omitted -> rk stays false) */
        rk = false;
        vk_cbor_enc_init(&oe, obuf, sizeof(obuf));
        vk_cbor_enc_map(&oe, 0);
        vk_cbor_dec_init(&od, obuf, oe.len);
        opt_parse_ok = opt_parse_ok && parse_make_cred_options(&od, &rk, &uv, &oerr, &odet) && !rk;
    }

    /* Non-destructive in-memory check for discoverable & non-discoverable (92B + allowList transports) flows */
    bool flow_ok = false;
    {
        uint8_t test_key[VK_FIDO_KEY_LEN];
        uint8_t test_priv[32], test_pub[65], unwrapped[32];
        uint8_t rp_hash[32], bad_rp_hash[32], cdh[32];
        uint8_t wrapped_cred[VK_FIDO_NONDISC_CRED_LEN];
        memset(test_key, 0x42, sizeof(test_key));
        memset(rp_hash, 0xA5, sizeof(rp_hash));
        memset(bad_rp_hash, 0x5A, sizeof(bad_rp_hash));
        memset(cdh, 0x77, sizeof(cdh));

        if (vk_crypto_p256_keypair(test_priv, test_pub) == ESP_OK &&
            vk_fido_store_wrap_nondisc_with_key(test_key, test_priv, rp_hash, wrapped_cred) == ESP_OK &&
            vk_fido_store_unwrap_nondisc_with_key(test_key, wrapped_cred, sizeof(wrapped_cred), rp_hash, unwrapped) == ESP_OK &&
            vk_crypto_ct_equal(test_priv, unwrapped, 32) &&
            vk_fido_store_unwrap_nondisc_with_key(test_key, wrapped_cred, sizeof(wrapped_cred), bad_rp_hash, unwrapped) != ESP_OK) {
            /* Verify allowList parsing skips extra "transports": ["usb"] on 92-byte credential ID */
            uint8_t al_buf[160];
            vk_cbor_enc_t ae;
            vk_cbor_enc_init(&ae, al_buf, sizeof(al_buf));
            vk_cbor_enc_array(&ae, 1);
            vk_cbor_enc_map(&ae, 3);
            vk_cbor_enc_text(&ae, "id");
            vk_cbor_enc_bytes(&ae, wrapped_cred, sizeof(wrapped_cred));
            vk_cbor_enc_text(&ae, "type");
            vk_cbor_enc_text(&ae, "public-key");
            vk_cbor_enc_text(&ae, "transports");
            vk_cbor_enc_array(&ae, 1);
            vk_cbor_enc_text(&ae, "usb");

            vk_cbor_dec_t ad;
            vk_cbor_dec_init(&ad, al_buf, ae.len);
            cred_ref_t refs[2];
            size_t ref_cnt = 0;
            bool al_ok = parse_cred_desc_list(&ad, refs, 2, &ref_cnt) &&
                         ref_cnt == 1u && refs[0].len == VK_FIDO_NONDISC_CRED_LEN &&
                         memcmp(refs[0].id, wrapped_cred, sizeof(wrapped_cred)) == 0;

            /* Verify build_assertion_response for both discoverable (user present) and non-discoverable (user omitted) */
            vk_passkey_record_t *rk_rec = calloc(1, sizeof(vk_passkey_record_t));
            vk_passkey_record_t *nd_rec = calloc(1, sizeof(vk_passkey_record_t));
            uint8_t *ga_buf = calloc(1, 384);
            bool rk_assert_ok = false;
            bool nd_assert_ok = false;
            if (rk_rec && nd_rec && ga_buf) {
                rk_rec->is_discoverable = true;
                rk_rec->cred_id_len = VK_FIDO_CRED_ID_LEN;
                memset(rk_rec->cred_id, 0x33, VK_FIDO_CRED_ID_LEN);
                memcpy(rk_rec->rp_id_hash, rp_hash, 32);
                rk_rec->user_id_len = 4;
                memcpy(rk_rec->user_id, "alex", 4);
                snprintf(rk_rec->user_name, sizeof(rk_rec->user_name), "alex");
                memcpy(rk_rec->priv_key, test_priv, 32);

                nd_rec->is_discoverable = false;
                nd_rec->cred_id_len = VK_FIDO_NONDISC_CRED_LEN;
                memcpy(nd_rec->cred_id, wrapped_cred, VK_FIDO_NONDISC_CRED_LEN);
                memcpy(nd_rec->rp_id_hash, rp_hash, 32);
                memcpy(nd_rec->priv_key, unwrapped, 32);

                size_t ga_rk_len = build_assertion_response(rk_rec, cdh, 0x05u, 1u, 1u, true, ga_buf, 384);
                rk_assert_ok = (ga_rk_len > 2 && ga_buf[0] == CTAP2_OK && ga_buf[1] == 0xA4u); /* keys 1..4 */
                size_t ga_nd_len = build_assertion_response(nd_rec, cdh, 0x01u, 1u, 1u, false, ga_buf, 384);
                nd_assert_ok = (ga_nd_len > 2 && ga_buf[0] == CTAP2_OK && ga_buf[1] == 0xA3u); /* keys 1..3 */
            }
            flow_ok = al_ok && rk_assert_ok && nd_assert_ok;
            if (rk_rec) { vk_crypto_zeroize(rk_rec, sizeof(*rk_rec)); free(rk_rec); }
            if (nd_rec) { vk_crypto_zeroize(nd_rec, sizeof(*nd_rec)); free(nd_rec); }
            if (ga_buf) { vk_crypto_zeroize(ga_buf, 384); free(ga_buf); }
        }
        vk_crypto_zeroize(test_key, sizeof(test_key));
        vk_crypto_zeroize(test_priv, sizeof(test_priv));
        vk_crypto_zeroize(unwrapped, sizeof(unwrapped));
        vk_crypto_zeroize(wrapped_cred, sizeof(wrapped_cred));
    }

    /* Verify UV flag masks match CTAP2 spec */
    uint8_t mk_flags = (uint8_t)(CTAP2_FLAG_UP | CTAP2_FLAG_AT | CTAP2_FLAG_UV);
    uint8_t ga_flags = (uint8_t)(CTAP2_FLAG_UP | CTAP2_FLAG_UV);
    if (cose_ok && tok_ok && info_ok && opt_parse_ok && flow_ok && mk_flags == 0x45u && ga_flags == 0x05u) {
        ESP_LOGI(TAG, "CTAP2 self-test PASSED (COSE + pinToken16 + GetInfo(L%u) + opts + rk/nd flow + UV)",
                 (unsigned)info_len);
    } else {
        ESP_LOGE(TAG, "CTAP2 self-test FAILED (cose=%d tok=%d info=%d ext=%d opt=%d tr=%d alg=%d op=%d flow=%d)",
                 cose_ok ? 1 : 0, tok_ok ? 1 : 0, info_ok ? 1 : 0,
                 has_ext ? 1 : 0, opt_order_ok ? 1 : 0, has_transports ? 1 : 0,
                 has_algos ? 1 : 0, opt_parse_ok ? 1 : 0, flow_ok ? 1 : 0);
    }
}

esp_err_t vk_ctap2_init(void)
{
    /* Only a true power-on opens the reset window and clears per-boot PIN fail limit */
    s_power_cycled = (esp_reset_reason() == ESP_RST_POWERON);
    if (s_power_cycled) {
        ctap2_rtc_save_fails(0);
    } else if (s_rtc_pin_state.magic == CTAP2_RTC_PIN_MAGIC &&
               s_rtc_pin_state.checksum == ctap2_rtc_checksum(s_rtc_pin_state.magic,
                                                              s_rtc_pin_state.consec_fails)) {
        uint8_t restored = (s_rtc_pin_state.consec_fails > 3u) ? 3u : s_rtc_pin_state.consec_fails;
        if (restored != s_rtc_pin_state.consec_fails) {
            ctap2_rtc_save_fails(restored);
        } else {
            s_consec_pin_fails = restored;
        }
    } else {
        ctap2_rtc_save_fails(0);
    }
    regen_ka_keypair();
    return ESP_OK;
}

void vk_ctap2_on_lock(void)
{
    /* Keep s_consec_pin_fails / s_rtc_pin_state intact so locking cannot bypass 0x34 lockout */
    portENTER_CRITICAL(&s_state_mux);
    vk_crypto_zeroize(s_pin_token, sizeof(s_pin_token));
    s_pin_token_valid = false;
    s_pin_token_gen++;
    clear_next_assertions_locked();
    portEXIT_CRITICAL(&s_state_mux);
}

void vk_ctap2_invalidate_pin_token(void)
{
    portENTER_CRITICAL(&s_state_mux);
    vk_crypto_zeroize(s_pin_token, sizeof(s_pin_token));
    s_pin_token_valid = false;
    s_pin_token_gen++;
    clear_next_assertions_locked();
    ctap2_rtc_save_fails_locked(0);
    portEXIT_CRITICAL(&s_state_mux);
    regen_ka_keypair();
}

size_t vk_ctap2_handle_cbor(const uint8_t *req, size_t req_len,
                            uint8_t *rsp, size_t rsp_cap,
                            volatile bool *cancel_flag,
                            vk_ctap2_keepalive_cb_t keepalive_cb,
                            void *keepalive_ctx)
{
    if (!req || req_len == 0 || !rsp || rsp_cap < 4) {
        return status_traced(rsp, "CBOR", CTAP1_ERR_INVALID_COMMAND, "empty");
    }
    uint8_t cmd = req[0];
    const uint8_t *params = req + 1;
    size_t params_len = req_len - 1;

    ESP_LOGI(TAG, "CTAP2 cmd=0x%02x len=%u", cmd, (unsigned)params_len);
    switch (cmd) {
    case CTAP2_CMD_GET_INFO: {
        size_t n = handle_get_info(rsp, rsp_cap);
        vk_ctap2_trace_record("INFO", rsp[0], (rsp[0] == CTAP2_OK) ? "ok" : "err");
        return n;
    }
    case CTAP2_CMD_CLIENT_PIN:
        return handle_client_pin(params, params_len, rsp, rsp_cap, keepalive_cb, keepalive_ctx);
    case CTAP2_CMD_MAKE_CREDENTIAL:
        return handle_make_credential(params, params_len, rsp, rsp_cap, cancel_flag, keepalive_cb, keepalive_ctx);
    case CTAP2_CMD_GET_ASSERTION:
        return handle_get_assertion(params, params_len, rsp, rsp_cap, cancel_flag, keepalive_cb, keepalive_ctx);
    case CTAP2_CMD_GET_NEXT_ASSERTION: {
        size_t n = handle_get_next_assertion(rsp, rsp_cap);
        vk_ctap2_trace_record("NEXTA", rsp[0], (rsp[0] == CTAP2_OK) ? "ok" : "err");
        return n;
    }
    case CTAP2_CMD_RESET: {
        size_t n = handle_reset(rsp, cancel_flag, keepalive_cb, keepalive_ctx);
        vk_ctap2_trace_record("RESET", rsp[0], (rsp[0] == CTAP2_OK) ? "ok" : "err");
        return n;
    }
    default:
        return status_traced(rsp, "CBOR", CTAP1_ERR_INVALID_COMMAND, "unk");
    }
}
