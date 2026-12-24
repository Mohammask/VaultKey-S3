#include "vk_crypto.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "psa/crypto.h"
#include "soc/soc_caps.h"
#include <string.h>

#if defined(SOC_SHA_SUPPORT_RESUME) && defined(CONFIG_MBEDTLS_HARDWARE_SHA) && __has_include("sha/sha_core.h") && __has_include("hal/sha_hal.h")
#include "sha/sha_core.h"
#include "hal/sha_hal.h"
#define VK_USE_HW_SHA256_MIDSTATE 1
#else
#define VK_USE_HW_SHA256_MIDSTATE 0
#endif

#if __has_include("mbedtls/platform_util.h")
#include "mbedtls/platform_util.h"
#define VK_HAS_MBEDTLS_ZEROIZE 1
#endif

static const char *TAG = "vk_crypto";
static bool s_psa_initialized = false;
static esp_err_t vk_crypto_pbkdf2_self_test(void);

esp_err_t vk_crypto_init(void)
{
    if (s_psa_initialized) {
        return ESP_OK;
    }
    psa_status_t st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    s_psa_initialized = true;
    return vk_crypto_pbkdf2_self_test();
}

void vk_crypto_zeroize(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return;
    }
#if defined(VK_HAS_MBEDTLS_ZEROIZE)
    mbedtls_platform_zeroize(ptr, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
#endif
}

void vk_crypto_random(void *buf, size_t len)
{
    if (buf != NULL && len > 0) {
        esp_fill_random(buf, len);
    }
}

esp_err_t vk_crypto_sha256(const uint8_t *in, size_t in_len, uint8_t out32[32])
{
    if (!in || !out32 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    size_t out_len = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256, in, in_len, out32, 32, &out_len);
    return (st == PSA_SUCCESS && out_len == 32) ? ESP_OK : ESP_FAIL;
}

esp_err_t vk_crypto_hmac_sha1(const uint8_t *key, size_t key_len,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t out20[20])
{
    if (!key || key_len == 0 || !msg || !out20 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_1));

    psa_key_id_t key_id = 0;
    psa_status_t st = psa_import_key(&attr, key, key_len, &key_id);
    if (st != PSA_SUCCESS) {
        return ESP_FAIL;
    }

    size_t mac_len = 0;
    st = psa_mac_compute(key_id, PSA_ALG_HMAC(PSA_ALG_SHA_1), msg, msg_len, out20, 20, &mac_len);
    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS && mac_len == 20) ? ESP_OK : ESP_FAIL;
}

esp_err_t vk_crypto_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                                const uint8_t *ikm, size_t ikm_len,
                                const uint8_t *info, size_t info_len,
                                uint8_t *okm, size_t okm_len)
{
    if (!ikm || !okm || okm_len == 0 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t st = psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    if (st == PSA_SUCCESS && salt && salt_len > 0) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm, ikm_len);
    }
    if (st == PSA_SUCCESS && info && info_len > 0) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, info, info_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_output_bytes(&op, okm, okm_len);
    }
    psa_key_derivation_abort(&op);
    return (st == PSA_SUCCESS) ? ESP_OK : ESP_FAIL;
}

static esp_err_t vk_crypto_pbkdf2_psa_ref(const char *password, size_t password_len,
                                          const uint8_t *salt, size_t salt_len,
                                          uint32_t iterations,
                                          uint8_t *out_key, size_t out_len)
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t st = psa_key_derivation_setup(&op, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_input_integer(&op, PSA_KEY_DERIVATION_INPUT_COST, iterations);
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_PASSWORD,
                                            (const uint8_t *)password, password_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_key_derivation_output_bytes(&op, out_key, out_len);
    }
    psa_key_derivation_abort(&op);
    return (st == PSA_SUCCESS) ? ESP_OK : ESP_FAIL;
}

#if VK_USE_HW_SHA256_MIDSTATE
/*
 * Zero-allocation, midstate-cached PBKDF2-HMAC-SHA256 using ESP32-S3 hardware SHA-256 block
 * resume mode (no malloc/free, no DMA descriptor setup, 2 HW block ops per iteration instead of
 * 4, and only 1 HW lock/unlock + cooperative yield every 2,500 iterations).
 */
#define VK_PBKDF2_YIELD_INTERVAL 2500u

static void vk_write_u64_be(uint8_t out[8], uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        out[i] = (uint8_t)(v & 0xFFu);
        v >>= 8;
    }
}

static void vk_hmac_sha256_u1_hw(const uint8_t ipad_state[32],
                                 const uint8_t opad_state[32],
                                 const uint8_t *salt, size_t salt_len,
                                 uint32_t block_idx,
                                 uint8_t out_u1[32])
{
    static const uint8_t s_pad_96[32] = {
        0x80, 0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0x03, 0x00 /* (64 + 32) * 8 = 768 bits */
    };
    _Alignas(4) uint8_t blk[64];
    _Alignas(4) uint8_t state_tmp[32];
    uint8_t idx_be[4] = {
        (uint8_t)((block_idx >> 24) & 0xFFu),
        (uint8_t)((block_idx >> 16) & 0xFFu),
        (uint8_t)((block_idx >> 8) & 0xFFu),
        (uint8_t)(block_idx & 0xFFu),
    };

    /* Stream (salt || BE32(block_idx)) starting from the precomputed ipad midstate */
    memcpy(state_tmp, ipad_state, 32);
    esp_sha_write_digest_state(SHA2_256, state_tmp);

    size_t pos = 0;
    size_t s_off = 0;
    bool first_after_load = true;
    while (s_off < salt_len) {
        size_t take = 64u - pos;
        if (take > salt_len - s_off) {
            take = salt_len - s_off;
        }
        memcpy(blk + pos, salt + s_off, take);
        pos += take;
        s_off += take;
        if (pos == 64u) {
            if (!first_after_load) {
                sha_hal_wait_idle();
            }
            esp_sha_block(SHA2_256, blk, false);
            first_after_load = false;
            pos = 0;
        }
    }

    for (size_t i = 0; i < 4u; i++) {
        blk[pos++] = idx_be[i];
        if (pos == 64u) {
            if (!first_after_load) {
                sha_hal_wait_idle();
            }
            esp_sha_block(SHA2_256, blk, false);
            first_after_load = false;
            pos = 0;
        }
    }

    blk[pos++] = 0x80u;
    if (pos > 56u) {
        memset(blk + pos, 0, 64u - pos);
        if (!first_after_load) {
            sha_hal_wait_idle();
        }
        esp_sha_block(SHA2_256, blk, false);
        first_after_load = false;
        pos = 0;
    }
    memset(blk + pos, 0, 56u - pos);
    uint64_t total_bits = ((uint64_t)(64u + salt_len + 4u)) << 3;
    vk_write_u64_be(blk + 56, total_bits);
    if (!first_after_load) {
        sha_hal_wait_idle();
    }
    esp_sha_block(SHA2_256, blk, false);
    esp_sha_read_digest_state(SHA2_256, blk); /* inner hash -> blk[0..31]; waits idle */

    /* Outer hash starting from the precomputed opad midstate */
    memcpy(blk + 32, s_pad_96, 32);
    memcpy(state_tmp, opad_state, 32);
    esp_sha_write_digest_state(SHA2_256, state_tmp);
    esp_sha_block(SHA2_256, blk, false);
    esp_sha_read_digest_state(SHA2_256, out_u1); /* waits idle */

    vk_crypto_zeroize(blk, sizeof(blk));
    vk_crypto_zeroize(state_tmp, sizeof(state_tmp));
}

esp_err_t vk_crypto_pbkdf2_sha256(const char *password, size_t password_len,
                                  const uint8_t *salt, size_t salt_len,
                                  uint32_t iterations,
                                  uint8_t *out_key, size_t out_len)
{
    return vk_crypto_pbkdf2_sha256_ex(password, password_len, salt, salt_len,
                                      iterations, out_key, out_len, NULL, NULL);
}

esp_err_t vk_crypto_pbkdf2_sha256_ex(const char *password, size_t password_len,
                                     const uint8_t *salt, size_t salt_len,
                                     uint32_t iterations,
                                     uint8_t *out_key, size_t out_len,
                                     vk_pbkdf2_progress_cb_t progress_cb,
                                     void *progress_ctx)
{
    if (!password || !salt || !out_key || out_len == 0 || iterations == 0 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }

    static const uint8_t s_pad_96[32] = {
        0x80, 0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0, 0,
        0,    0, 0, 0, 0, 0, 0x03, 0x00 /* (64 + 32) * 8 = 768 bits */
    };

    _Alignas(4) uint8_t key_buf[32];
    _Alignas(4) uint8_t ipad[64];
    _Alignas(4) uint8_t opad[64];
    _Alignas(4) uint8_t ipad_state[32];
    _Alignas(4) uint8_t opad_state[32];
    _Alignas(4) uint8_t blk[64];
    _Alignas(4) uint8_t t_acc[32];

    const uint8_t *key_ptr = (const uint8_t *)password;
    size_t key_len = password_len;
    if (key_len > 64u) {
        esp_err_t herr = vk_crypto_sha256(key_ptr, key_len, key_buf);
        if (herr != ESP_OK) {
            vk_crypto_zeroize(key_buf, sizeof(key_buf));
            return herr;
        }
        key_ptr = key_buf;
        key_len = 32u;
    }

    memset(ipad, 0x36, sizeof(ipad));
    memset(opad, 0x5C, sizeof(opad));
    for (size_t i = 0; i < key_len; i++) {
        ipad[i] ^= key_ptr[i];
        opad[i] ^= key_ptr[i];
    }
    vk_crypto_zeroize(key_buf, sizeof(key_buf));

    /* Precompute ipad and opad 32-byte midstates once using hardware SHA-256 */
    esp_sha_acquire_hardware();
    esp_sha_set_mode(SHA2_256);
    esp_sha_block(SHA2_256, ipad, true);
    esp_sha_read_digest_state(SHA2_256, ipad_state);
    esp_sha_block(SHA2_256, opad, true);
    esp_sha_read_digest_state(SHA2_256, opad_state);
    vk_crypto_zeroize(ipad, sizeof(ipad));
    vk_crypto_zeroize(opad, sizeof(opad));

    uint32_t blocks = (uint32_t)((out_len + 31u) / 32u);
    size_t out_offset = 0;
    int64_t last_cb_us = esp_timer_get_time();

    for (uint32_t block_idx = 1u; block_idx <= blocks; block_idx++) {
        vk_hmac_sha256_u1_hw(ipad_state, opad_state, salt, salt_len, block_idx, blk);
        memcpy(t_acc, blk, 32u);
        memcpy(blk + 32, s_pad_96, 32u);

        uint32_t *t_words = (uint32_t *)t_acc;
        const uint32_t *b_words = (const uint32_t *)blk;

        for (uint32_t iter = 1u; iter < iterations; iter++) {
            /* Inner: SHA256(ipad_state || U_i || pad_96) -> blk[0..31] */
            esp_sha_write_digest_state(SHA2_256, ipad_state);
            esp_sha_block(SHA2_256, blk, false);
            esp_sha_read_digest_state(SHA2_256, blk);

            /* Outer: SHA256(opad_state || inner || pad_96) -> blk[0..31] = U_{i+1} */
            esp_sha_write_digest_state(SHA2_256, opad_state);
            esp_sha_block(SHA2_256, blk, false);
            esp_sha_read_digest_state(SHA2_256, blk);

            t_words[0] ^= b_words[0];
            t_words[1] ^= b_words[1];
            t_words[2] ^= b_words[2];
            t_words[3] ^= b_words[3];
            t_words[4] ^= b_words[4];
            t_words[5] ^= b_words[5];
            t_words[6] ^= b_words[6];
            t_words[7] ^= b_words[7];

            if ((iter % VK_PBKDF2_YIELD_INTERVAL) == 0u) {
                esp_sha_release_hardware();
                if (progress_cb && (esp_timer_get_time() - last_cb_us) >= 100000LL) {
                    progress_cb(progress_ctx);
                    last_cb_us = esp_timer_get_time();
                }
                vTaskDelay(1);
                esp_sha_acquire_hardware();
                esp_sha_set_mode(SHA2_256);
            }
        }

        size_t copy_len = out_len - out_offset;
        if (copy_len > 32u) {
            copy_len = 32u;
        }
        memcpy(out_key + out_offset, t_acc, copy_len);
        out_offset += copy_len;
    }

    esp_sha_release_hardware();

    vk_crypto_zeroize(ipad_state, sizeof(ipad_state));
    vk_crypto_zeroize(opad_state, sizeof(opad_state));
    vk_crypto_zeroize(blk, sizeof(blk));
    vk_crypto_zeroize(t_acc, sizeof(t_acc));
    return ESP_OK;
}
#else
esp_err_t vk_crypto_pbkdf2_sha256(const char *password, size_t password_len,
                                  const uint8_t *salt, size_t salt_len,
                                  uint32_t iterations,
                                  uint8_t *out_key, size_t out_len)
{
    return vk_crypto_pbkdf2_sha256_ex(password, password_len, salt, salt_len,
                                      iterations, out_key, out_len, NULL, NULL);
}

esp_err_t vk_crypto_pbkdf2_sha256_ex(const char *password, size_t password_len,
                                     const uint8_t *salt, size_t salt_len,
                                     uint32_t iterations,
                                     uint8_t *out_key, size_t out_len,
                                     vk_pbkdf2_progress_cb_t progress_cb,
                                     void *progress_ctx)
{
    (void)progress_cb;
    (void)progress_ctx;
    if (!password || !salt || !out_key || out_len == 0 || iterations == 0 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    return vk_crypto_pbkdf2_psa_ref(password, password_len, salt, salt_len, iterations, out_key, out_len);
}
#endif

/* Boot-time verification against canonical PBKDF2-HMAC-SHA256 vectors and TF-PSA-Crypto */
static esp_err_t vk_crypto_pbkdf2_self_test(void)
{
    static const uint8_t s_vec_c1[32] = {
        0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
        0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b
    };
    static const uint8_t s_vec_c2[32] = {
        0xae, 0x4d, 0x0c, 0x95, 0xaf, 0x6b, 0x46, 0xd3, 0x2d, 0x0a, 0xdf, 0xf9, 0x28, 0xf0, 0x6d, 0xd0,
        0x2a, 0x30, 0x3f, 0x8e, 0xf3, 0xc2, 0x51, 0xdf, 0xd6, 0xe2, 0xd8, 0x5a, 0x95, 0x47, 0x4c, 0x43
    };
    static const uint8_t s_vec_c4096[32] = {
        0xc5, 0xe4, 0x78, 0xd5, 0x92, 0x88, 0xc8, 0x41, 0xaa, 0x53, 0x0d, 0xb6, 0x84, 0x5c, 0x4c, 0x8d,
        0x96, 0x28, 0x93, 0xa0, 0x01, 0xce, 0x4e, 0x11, 0xa4, 0x96, 0x38, 0x73, 0xaa, 0x98, 0x13, 0x4a
    };
    static const uint8_t s_vec_long[32] = {
        0x99, 0x21, 0x57, 0x98, 0x55, 0xb6, 0x36, 0xa8, 0x6a, 0xb6, 0x1e, 0x9f, 0x5f, 0x23, 0x3d, 0xc1,
        0xbf, 0xca, 0x75, 0x95, 0xfd, 0x1b, 0x4c, 0x46, 0xcf, 0x68, 0xf0, 0x6d, 0xd7, 0x9f, 0x43, 0x67
    };

    const char *pw_std = "password";
    const char *salt_std = "salt";
    const char *pw_long = "passwordPASSWORDpasswordpasswordPASSWORDpasswordpasswordPASSWORDpassword";
    const char *salt_long = "saltSALTsaltSALTsaltSALTsaltSALTsalt";
    uint8_t got[32];
    uint8_t ref[32];

    if (vk_crypto_pbkdf2_sha256(pw_std, 8, (const uint8_t *)salt_std, 4, 1, got, 32) != ESP_OK ||
        !vk_crypto_ct_equal(got, s_vec_c1, 32)) {
        ESP_LOGE(TAG, "PBKDF2-HMAC-SHA256 self-test FAILED (c=1)");
        return ESP_FAIL;
    }
    if (vk_crypto_pbkdf2_sha256(pw_std, 8, (const uint8_t *)salt_std, 4, 2, got, 32) != ESP_OK ||
        !vk_crypto_ct_equal(got, s_vec_c2, 32)) {
        ESP_LOGE(TAG, "PBKDF2-HMAC-SHA256 self-test FAILED (c=2)");
        return ESP_FAIL;
    }
    if (vk_crypto_pbkdf2_sha256(pw_std, 8, (const uint8_t *)salt_std, 4, 4096, got, 32) != ESP_OK ||
        !vk_crypto_ct_equal(got, s_vec_c4096, 32)) {
        ESP_LOGE(TAG, "PBKDF2-HMAC-SHA256 self-test FAILED (c=4096)");
        return ESP_FAIL;
    }
    if (vk_crypto_pbkdf2_sha256(pw_long, 72, (const uint8_t *)salt_long, 36, 10, got, 32) != ESP_OK ||
        !vk_crypto_ct_equal(got, s_vec_long, 32)) {
        ESP_LOGE(TAG, "PBKDF2-HMAC-SHA256 self-test FAILED (long key > 64B)");
        return ESP_FAIL;
    }
    if (vk_crypto_pbkdf2_sha256("vaultkey-test", 13, (const uint8_t *)"0123456789abcdef", 16, 100, got, 32) != ESP_OK ||
        vk_crypto_pbkdf2_psa_ref("vaultkey-test", 13, (const uint8_t *)"0123456789abcdef", 16, 100, ref, 32) != ESP_OK ||
        !vk_crypto_ct_equal(got, ref, 32)) {
        ESP_LOGE(TAG, "PBKDF2-HMAC-SHA256 PSA cross-check FAILED");
        return ESP_FAIL;
    }

    vk_crypto_zeroize(got, sizeof(got));
    vk_crypto_zeroize(ref, sizeof(ref));
    ESP_LOGI(TAG, "PBKDF2-HMAC-SHA256 midstate self-test PASSED (hw=%d, RFC+PSA match)",
             VK_USE_HW_SHA256_MIDSTATE);
    return ESP_OK;
}

static psa_key_id_t vk_import_aes256_gcm_key(const uint8_t key[32], psa_key_usage_t usage)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);

    psa_key_id_t key_id = 0;
    if (psa_import_key(&attr, key, 32, &key_id) != PSA_SUCCESS) {
        return 0;
    }
    return key_id;
}

esp_err_t vk_crypto_gcm_encrypt(const uint8_t key[32],
                                const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *plain, size_t len,
                                uint8_t *cipher, uint8_t tag[16])
{
    if (!key || !nonce || !tag || (len > 0 && (!plain || !cipher)) || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t key_id = vk_import_aes256_gcm_key(key, PSA_KEY_USAGE_ENCRYPT);
    if (key_id == 0) {
        return ESP_FAIL;
    }

    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    size_t out_len = 0, finish_len = 0, tag_len = 0;
    psa_status_t st = psa_aead_encrypt_setup(&op, key_id, PSA_ALG_GCM);
    if (st == PSA_SUCCESS) {
        st = psa_aead_set_nonce(&op, nonce, 12);
    }
    if (st == PSA_SUCCESS && aad && aad_len > 0) {
        st = psa_aead_update_ad(&op, aad, aad_len);
    }
    if (st == PSA_SUCCESS && len > 0) {
        st = psa_aead_update(&op, plain, len, cipher, len, &out_len);
    }
    if (st == PSA_SUCCESS) {
        uint8_t *fin_ptr = (cipher != NULL) ? (cipher + out_len) : NULL;
        size_t fin_cap = (len > out_len) ? (len - out_len) : 0;
        st = psa_aead_finish(&op, fin_ptr, fin_cap, &finish_len, tag, 16, &tag_len);
    }
    if (st != PSA_SUCCESS) {
        psa_aead_abort(&op);
    }
    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS && tag_len == 16) ? ESP_OK : ESP_FAIL;
}

esp_err_t vk_crypto_gcm_decrypt(const uint8_t key[32],
                                const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *cipher, size_t len,
                                const uint8_t tag[16],
                                uint8_t *plain)
{
    if (!key || !nonce || !tag || (len > 0 && (!cipher || !plain)) || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t key_id = vk_import_aes256_gcm_key(key, PSA_KEY_USAGE_DECRYPT);
    if (key_id == 0) {
        return ESP_FAIL;
    }

    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    size_t out_len = 0, finish_len = 0;
    psa_status_t st = psa_aead_decrypt_setup(&op, key_id, PSA_ALG_GCM);
    if (st == PSA_SUCCESS) {
        st = psa_aead_set_nonce(&op, nonce, 12);
    }
    if (st == PSA_SUCCESS && aad && aad_len > 0) {
        st = psa_aead_update_ad(&op, aad, aad_len);
    }
    if (st == PSA_SUCCESS && len > 0) {
        st = psa_aead_update(&op, cipher, len, plain, len, &out_len);
    }
    if (st == PSA_SUCCESS) {
        uint8_t *fin_ptr = (plain != NULL) ? (plain + out_len) : NULL;
        size_t fin_cap = (len > out_len) ? (len - out_len) : 0;
        st = psa_aead_verify(&op, fin_ptr, fin_cap, &finish_len, tag, 16);
    }
    if (st != PSA_SUCCESS) {
        psa_aead_abort(&op);
        if (plain && len > 0) {
            vk_crypto_zeroize(plain, len);
        }
    }
    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS) ? ESP_OK : ESP_ERR_INVALID_RESPONSE;
}

bool vk_crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0;
}

esp_err_t vk_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out32[32])
{
    if (!key || key_len == 0 || (!msg && msg_len > 0) || !out32 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));

    psa_key_id_t key_id = 0;
    psa_status_t st = psa_import_key(&attr, key, key_len, &key_id);
    if (st != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t mac_len = 0;
    static const uint8_t empty = 0;
    st = psa_mac_compute(key_id, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                         msg ? msg : &empty, msg_len, out32, 32, &mac_len);
    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS && mac_len == 32) ? ESP_OK : ESP_FAIL;
}

static esp_err_t vk_crypto_aes256_cbc_op(bool encrypt,
                                         const uint8_t key[32],
                                         const uint8_t iv[16],
                                         const uint8_t *in, size_t len,
                                         uint8_t *out)
{
    if (!key || !iv || !in || !out || len == 0 || (len % 16u) != 0 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);

    psa_key_id_t key_id = 0;
    if (psa_import_key(&attr, key, 32, &key_id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }

    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    psa_status_t st = encrypt
                      ? psa_cipher_encrypt_setup(&op, key_id, PSA_ALG_CBC_NO_PADDING)
                      : psa_cipher_decrypt_setup(&op, key_id, PSA_ALG_CBC_NO_PADDING);
    if (st == PSA_SUCCESS) {
        st = psa_cipher_set_iv(&op, iv, 16);
    }
    size_t out_len = 0, fin_len = 0;
    if (st == PSA_SUCCESS) {
        st = psa_cipher_update(&op, in, len, out, len, &out_len);
    }
    if (st == PSA_SUCCESS) {
        st = psa_cipher_finish(&op, out + out_len, len - out_len, &fin_len);
    }
    if (st != PSA_SUCCESS) {
        psa_cipher_abort(&op);
        vk_crypto_zeroize(out, len);
    }
    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS && (out_len + fin_len) == len) ? ESP_OK : ESP_FAIL;
}

esp_err_t vk_crypto_aes256_cbc_encrypt_nopad(const uint8_t key[32],
                                             const uint8_t iv[16],
                                             const uint8_t *plain, size_t len,
                                             uint8_t *cipher)
{
    return vk_crypto_aes256_cbc_op(true, key, iv, plain, len, cipher);
}

esp_err_t vk_crypto_aes256_cbc_decrypt_nopad(const uint8_t key[32],
                                             const uint8_t iv[16],
                                             const uint8_t *cipher, size_t len,
                                             uint8_t *plain)
{
    return vk_crypto_aes256_cbc_op(false, key, iv, cipher, len, plain);
}

esp_err_t vk_crypto_p256_keypair(uint8_t priv32[32], uint8_t pub65[65])
{
    if (!priv32 || !pub65 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t key_id = 0;
    psa_status_t st = psa_generate_key(&attr, &key_id);
    if (st != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t priv_len = 0, pub_len = 0;
    st = psa_export_key(key_id, priv32, 32, &priv_len);
    if (st == PSA_SUCCESS) {
        st = psa_export_public_key(key_id, pub65, 65, &pub_len);
    }
    psa_destroy_key(key_id);
    if (st != PSA_SUCCESS || priv_len != 32 || pub_len != 65 || pub65[0] != 0x04) {
        vk_crypto_zeroize(priv32, 32);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t vk_crypto_p256_public_from_priv(const uint8_t priv32[32], uint8_t pub65[65])
{
    if (!priv32 || !pub65 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t key_id = 0;
    if (psa_import_key(&attr, priv32, 32, &key_id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t pub_len = 0;
    psa_status_t st = psa_export_public_key(key_id, pub65, 65, &pub_len);
    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS && pub_len == 65 && pub65[0] == 0x04) ? ESP_OK : ESP_FAIL;
}

esp_err_t vk_crypto_p256_ecdh(const uint8_t priv32[32], const uint8_t peer_pub65[65], uint8_t shared32[32])
{
    if (!priv32 || !peer_pub65 || !shared32 || peer_pub65[0] != 0x04 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

    psa_key_id_t key_id = 0;
    if (psa_import_key(&attr, priv32, 32, &key_id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t out_len = 0;
    psa_status_t st = psa_raw_key_agreement(
        PSA_ALG_ECDH, key_id,
        peer_pub65, 65,
        shared32, 32, &out_len
    );
    psa_destroy_key(key_id);
    if (st != PSA_SUCCESS || out_len != 32) {
        vk_crypto_zeroize(shared32, 32);
        return ESP_FAIL;
    }
    return ESP_OK;
}

static size_t encode_der_int(const uint8_t in[32], uint8_t *out)
{
    size_t start = 0;
    while (start < 31 && in[start] == 0x00) {
        start++;
    }
    bool need_pad = (in[start] & 0x80u) != 0;
    size_t body = (32 - start) + (need_pad ? 1 : 0);
    out[0] = 0x02;
    out[1] = (uint8_t)body;
    size_t idx = 2;
    if (need_pad) {
        out[idx++] = 0x00;
    }
    memcpy(out + idx, in + start, 32 - start);
    return 2 + body;
}

esp_err_t vk_crypto_p256_sign_hash_der(const uint8_t priv32[32], const uint8_t hash32[32],
                                       uint8_t *der_out, size_t der_cap, size_t *der_len)
{
    if (!priv32 || !hash32 || !der_out || der_cap < 72 || !der_len || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t key_id = 0;
    if (psa_import_key(&attr, priv32, 32, &key_id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    uint8_t raw_sig[64];
    size_t raw_len = 0;
    psa_status_t st = psa_sign_hash(
        key_id, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        hash32, 32,
        raw_sig, sizeof(raw_sig), &raw_len
    );
    psa_destroy_key(key_id);
    if (st != PSA_SUCCESS || raw_len != 64) {
        vk_crypto_zeroize(raw_sig, sizeof(raw_sig));
        return ESP_FAIL;
    }

    uint8_t r_der[35];
    uint8_t s_der[35];
    size_t r_len = encode_der_int(raw_sig, r_der);
    size_t s_len = encode_der_int(raw_sig + 32, s_der);
    vk_crypto_zeroize(raw_sig, sizeof(raw_sig));

    size_t seq_len = r_len + s_len;
    if (2 + seq_len > der_cap) {
        return ESP_ERR_INVALID_SIZE;
    }
    der_out[0] = 0x30;
    der_out[1] = (uint8_t)seq_len;
    memcpy(der_out + 2, r_der, r_len);
    memcpy(der_out + 2 + r_len, s_der, s_len);
    *der_len = 2 + seq_len;
    return ESP_OK;
}
