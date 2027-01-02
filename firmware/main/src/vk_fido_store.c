#include "vk_fido_store.h"
#include "vk_crypto.h"
#include "vk_ctap2.h"
#include "board_config.h"

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *TAG = "vk_fido_store";

/* Unique fixed 16-byte VaultKey-S3 AAGUID ("VKS3FIDO2" + version) */
const uint8_t VK_FIDO_AAGUID[VK_FIDO_AAGUID_LEN] = {
    0x56, 0x4B, 0x53, 0x33, 0x46, 0x49, 0x44, 0x4F,
    0x32, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01
};

#define VK_FIDO_META_MAGIC      "VKFM"
#define VK_FIDO_PK_MAGIC        "VKPK"
#define VK_FIDO_FORMAT_VER      1u
#define VK_FIDO_PIN_KDF_ITERS   100000u
#define VK_FIDO_PIN_KDF_MIN     (VK_FIDO_PIN_KDF_ITERS / 10u)
#define VK_FIDO_PIN_KDF_MAX     (2u * VK_FIDO_PIN_KDF_ITERS)

#define VK_NVS_NS               "vk_sec"
#define VK_NVS_KEY_PIN_RETRIES  "fido_pin_r"
#define VK_NVS_KEY_PIN_MAX_R    "fido_max_r"
#define VK_NVS_KEY_NONDISC_SC   "fido_sc"
#define VK_FIDO_NONDISC_AAD     "VKFIDO-ND-v1"

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint32_t version;
    uint8_t has_vek_wrap;
    uint8_t has_pin_wrap;
    uint8_t reserved;
    uint8_t counters_stale; /* Set by a restore until the signature counters have been raised */
    /* VEK-wrapped FIDO_KEY slot */
    uint8_t vek_nonce[VK_GCM_NONCE_LEN];
    uint8_t vek_wrapped_key[VK_FIDO_KEY_LEN];
    uint8_t vek_tag[VK_GCM_TAG_LEN];
    /* PIN-wrapped FIDO_KEY slot (PBKDF2 over LEFT(SHA-256(pin), 16)) */
    uint8_t pin_salt[VK_SALT_LEN];
    uint32_t pin_kdf_iters;
    uint8_t pin_nonce[VK_GCM_NONCE_LEN];
    uint8_t pin_wrapped_key[VK_FIDO_KEY_LEN];
    uint8_t pin_tag[VK_GCM_TAG_LEN];
} vk_fido_meta_file_t;

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint32_t version;
    uint32_t next_id;
    uint8_t nonce[VK_GCM_NONCE_LEN];
    uint32_t cipher_len;
} vk_passkeys_prefix_t;

/* Unwrapped 256-bit FIDO_KEY strictly resides in internal SRAM */
static uint8_t s_fido_key[VK_FIDO_KEY_LEN];
static bool s_fido_key_unlocked = false;
static bool s_unlocked_by_pin = false;
static bool s_meta_loaded = false;
static vk_fido_meta_file_t s_meta;
static uint8_t s_pin_retries = VK_FIDO_PIN_MAX_RETRIES;
static uint8_t s_pin_max_retries = VK_FIDO_PIN_MAX_RETRIES;
static uint32_t s_passkey_count = 0;
static uint32_t s_nondisc_sc = 0;
static int64_t s_boot_time_us = 0;

static SemaphoreHandle_t s_mutex = NULL;
static esp_timer_handle_t s_fido_idle_timer = NULL;

static void *vk_alloc_staging(size_t size)
{
    void *ptr = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!ptr) {
        ptr = heap_caps_malloc(size, MALLOC_CAP_8BIT);
    }
    return ptr;
}

static bool file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static esp_err_t write_file_atomic(const char *tmp_path, const char *dst_path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(tmp_path, "wb");
    if (!f) {
        return ESP_FAIL;
    }
    size_t w = (len > 0) ? fwrite(data, 1, len, f) : 0;
    if (w != len || fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        unlink(tmp_path);
        return ESP_FAIL;
    }
    fclose(f);
    if (rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
        return ESP_FAIL;
    }
    return ESP_OK;
}

static esp_err_t read_file_all(const char *path, uint8_t **out_buf, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        return ESP_ERR_NOT_FOUND;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return ESP_FAIL;
    }
    long sz = ftell(f);
    if (sz < 0 || sz > (256 * 1024)) {
        fclose(f);
        return ESP_ERR_INVALID_SIZE;
    }
    rewind(f);
    uint8_t *buf = vk_alloc_staging((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return ESP_ERR_NO_MEM;
    }
    size_t n = (sz > 0) ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (n != (size_t)sz) {
        free(buf);
        return ESP_FAIL;
    }
    buf[n] = '\0';
    *out_buf = buf;
    *out_len = n;
    return ESP_OK;
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = hex[in[i] & 0x0Fu];
    }
    out[len * 2] = '\0';
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_to_bytes(const char *hex, uint8_t *out, size_t max_bytes, size_t *out_bytes)
{
    if (!hex) {
        *out_bytes = 0;
        return false;
    }
    size_t hlen = strlen(hex);
    if ((hlen % 2u) != 0 || (hlen / 2u) > max_bytes) {
        return false;
    }
    for (size_t i = 0; i < hlen / 2u; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_bytes = hlen / 2u;
    return true;
}

static esp_err_t nvs_load_u8(const char *key, uint8_t def_val, uint8_t *out_val)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        *out_val = def_val;
        return err;
    }
    uint8_t val = def_val;
    err = nvs_get_u8(h, key, &val);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        val = def_val;
        err = ESP_OK;
    }
    nvs_close(h);
    *out_val = val;
    return err;
}

static esp_err_t nvs_save_u8(const char *key, uint8_t val)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_u8(h, key, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

static esp_err_t nvs_load_u32(const char *key, uint32_t def_val, uint32_t *out_val)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        *out_val = def_val;
        return err;
    }
    uint32_t val = def_val;
    err = nvs_get_u32(h, key, &val);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        val = def_val;
        err = ESP_OK;
    }
    nvs_close(h);
    *out_val = val;
    return err;
}

static esp_err_t nvs_save_u32(const char *key, uint32_t val)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_u32(h, key, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

static void reset_idle_timer_locked(void)
{
    if (!s_fido_idle_timer) {
        return;
    }
    esp_timer_stop(s_fido_idle_timer);
    if (s_fido_key_unlocked) {
        uint64_t us = (uint64_t)VK_AUTO_LOCK_TIMEOUT_SEC * 1000000ULL;
        esp_timer_start_once(s_fido_idle_timer, us);
    }
}

#define VK_FIDO_IDLE_RETRY_US   (200ULL * 1000ULL)

static void fido_idle_cb(void *arg)
{
    (void)arg;
    if (!vk_fido_store_try_lock()) {
        if (s_fido_idle_timer && !esp_timer_is_active(s_fido_idle_timer)) {
            esp_timer_start_once(s_fido_idle_timer, VK_FIDO_IDLE_RETRY_US);
        }
        return;
    }
    ESP_LOGI(TAG, "FIDO2 idle timeout; zeroizing FIDO_KEY");
}

static esp_err_t load_meta_locked(void)
{
    FILE *f = fopen(VK_FIDO_META_PATH, "rb");
    if (!f) {
        memset(&s_meta, 0, sizeof(s_meta));
        s_meta_loaded = false;
        return ESP_ERR_NOT_FOUND;
    }
    vk_fido_meta_file_t tmp = {0};
    size_t n = fread(&tmp, 1, sizeof(tmp), f);
    fclose(f);
    if (n != sizeof(tmp) || memcmp(tmp.magic, VK_FIDO_META_MAGIC, 4) != 0 || tmp.version != VK_FIDO_FORMAT_VER) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    if (tmp.pin_kdf_iters > VK_FIDO_PIN_KDF_MAX ||
        (tmp.pin_kdf_iters != 0 && tmp.pin_kdf_iters < VK_FIDO_PIN_KDF_MIN)) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    s_meta = tmp;
    s_meta_loaded = true;
    return ESP_OK;
}

static esp_err_t save_meta_locked(void)
{
    memcpy(s_meta.magic, VK_FIDO_META_MAGIC, 4);
    s_meta.version = VK_FIDO_FORMAT_VER;
    esp_err_t err = write_file_atomic(VK_FIDO_META_TMP_PATH, VK_FIDO_META_PATH,
                                      (const uint8_t *)&s_meta, sizeof(s_meta));
    if (err == ESP_OK) {
        s_meta_loaded = true;
    }
    return err;
}

static esp_err_t wrap_fido_with_vek_locked(const uint8_t vek[VK_VEK_LEN])
{
    static const uint8_t aad[8] = {'V', 'K', 'F', 'M', '-', 'V', 'E', 'K'};
    vk_crypto_random(s_meta.vek_nonce, sizeof(s_meta.vek_nonce));
    esp_err_t err = vk_crypto_gcm_encrypt(
        vek, s_meta.vek_nonce,
        aad, sizeof(aad),
        s_fido_key, VK_FIDO_KEY_LEN,
        s_meta.vek_wrapped_key, s_meta.vek_tag
    );
    if (err == ESP_OK) {
        s_meta.has_vek_wrap = 1;
    }
    return err;
}

static esp_err_t unwrap_fido_with_vek_locked(const uint8_t vek[VK_VEK_LEN], uint8_t out_key[VK_FIDO_KEY_LEN])
{
    static const uint8_t aad[8] = {'V', 'K', 'F', 'M', '-', 'V', 'E', 'K'};
    return vk_crypto_gcm_decrypt(
        vek, s_meta.vek_nonce,
        aad, sizeof(aad),
        s_meta.vek_wrapped_key, VK_FIDO_KEY_LEN,
        s_meta.vek_tag,
        out_key
    );
}

static esp_err_t derive_pin_wrap_key(const uint8_t pin_hash16[16],
                                     const uint8_t salt[VK_SALT_LEN],
                                     uint32_t iters,
                                     uint8_t out_key[32],
                                     vk_fido_progress_cb_t progress_cb,
                                     void *progress_ctx)
{
    return vk_crypto_pbkdf2_sha256_ex((const char *)pin_hash16, 16, salt, VK_SALT_LEN, iters,
                                      out_key, 32, progress_cb, progress_ctx);
}

static esp_err_t wrap_fido_with_pin_locked(const uint8_t pin_hash16[16],
                                           vk_fido_progress_cb_t progress_cb,
                                           void *progress_ctx)
{
    static const uint8_t aad[8] = {'V', 'K', 'F', 'M', '-', 'P', 'I', 'N'};
    uint8_t pin_key[32];
    vk_crypto_random(s_meta.pin_salt, sizeof(s_meta.pin_salt));
    s_meta.pin_kdf_iters = VK_FIDO_PIN_KDF_ITERS;
    esp_err_t err = derive_pin_wrap_key(pin_hash16, s_meta.pin_salt, s_meta.pin_kdf_iters,
                                        pin_key, progress_cb, progress_ctx);
    if (err == ESP_OK) {
        vk_crypto_random(s_meta.pin_nonce, sizeof(s_meta.pin_nonce));
        err = vk_crypto_gcm_encrypt(
            pin_key, s_meta.pin_nonce,
            aad, sizeof(aad),
            s_fido_key, VK_FIDO_KEY_LEN,
            s_meta.pin_wrapped_key, s_meta.pin_tag
        );
    }
    vk_crypto_zeroize(pin_key, sizeof(pin_key));
    if (err == ESP_OK) {
        s_meta.has_pin_wrap = 1;
    }
    return err;
}

static esp_err_t unwrap_fido_with_pin_locked(const uint8_t pin_hash16[16],
                                             uint8_t out_key[VK_FIDO_KEY_LEN],
                                             vk_fido_progress_cb_t progress_cb,
                                             void *progress_ctx)
{
    static const uint8_t aad[8] = {'V', 'K', 'F', 'M', '-', 'P', 'I', 'N'};
    uint8_t pin_key[32];
    uint32_t iters = (s_meta.pin_kdf_iters > 0) ? s_meta.pin_kdf_iters : VK_FIDO_PIN_KDF_ITERS;
    if (iters < VK_FIDO_PIN_KDF_MIN || iters > VK_FIDO_PIN_KDF_MAX) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    esp_err_t err = derive_pin_wrap_key(pin_hash16, s_meta.pin_salt, iters,
                                        pin_key, progress_cb, progress_ctx);
    if (err == ESP_OK) {
        err = vk_crypto_gcm_decrypt(
            pin_key, s_meta.pin_nonce,
            aad, sizeof(aad),
            s_meta.pin_wrapped_key, VK_FIDO_KEY_LEN,
            s_meta.pin_tag,
            out_key
        );
    }
    vk_crypto_zeroize(pin_key, sizeof(pin_key));
    return err;
}

static void cjson_zeroize_tree(cJSON *node)
{
    while (node != NULL) {
        if (node->child != NULL) {
            cjson_zeroize_tree(node->child);
        }
        if ((cJSON_IsString(node) || cJSON_IsRaw(node)) &&
            node->valuestring != NULL &&
            (node->type & (cJSON_StringIsConst | cJSON_IsReference)) == 0) {
            vk_crypto_zeroize(node->valuestring, strlen(node->valuestring));
        }
        node = node->next;
    }
}

static void cjson_zeroize_and_delete(cJSON *root)
{
    if (root != NULL) {
        cjson_zeroize_tree(root);
        cJSON_Delete(root);
    }
}

static void free_records(vk_passkey_record_t *arr, size_t count)
{
    if (arr) {
        vk_crypto_zeroize(arr, count * sizeof(vk_passkey_record_t));
        free(arr);
    }
}

static esp_err_t load_passkeys_locked(vk_passkey_record_t **out_arr, size_t *out_count, uint32_t *out_next_id)
{
    if (!s_fido_key_unlocked) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!file_exists(VK_FIDO_PASSKEYS_PATH)) {
        *out_arr = NULL;
        *out_count = 0;
        *out_next_id = 1;
        s_passkey_count = 0;
        return ESP_OK;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0;
    esp_err_t err = read_file_all(VK_FIDO_PASSKEYS_PATH, &raw, &raw_len);
    if (err != ESP_OK) {
        return err;
    }
    if (raw_len < sizeof(vk_passkeys_prefix_t) + VK_GCM_TAG_LEN) {
        free(raw);
        return ESP_ERR_INVALID_SIZE;
    }

    vk_passkeys_prefix_t pfx;
    memcpy(&pfx, raw, sizeof(pfx));
    if (memcmp(pfx.magic, VK_FIDO_PK_MAGIC, 4) != 0 || pfx.version != VK_FIDO_FORMAT_VER ||
        sizeof(pfx) + (size_t)pfx.cipher_len + VK_GCM_TAG_LEN != raw_len) {
        free(raw);
        return ESP_ERR_INVALID_RESPONSE;
    }

    uint8_t *plain = vk_alloc_staging(pfx.cipher_len + 1);
    if (!plain) {
        free(raw);
        return ESP_ERR_NO_MEM;
    }

    const uint8_t *cipher = raw + sizeof(pfx);
    const uint8_t *tag = cipher + pfx.cipher_len;
    err = vk_crypto_gcm_decrypt(s_fido_key, pfx.nonce, raw, 12, cipher, pfx.cipher_len, tag, plain);
    free(raw);
    if (err != ESP_OK) {
        vk_crypto_zeroize(plain, pfx.cipher_len + 1);
        free(plain);
        return err;
    }
    plain[pfx.cipher_len] = '\0';

    cJSON *root = cJSON_ParseWithLength((const char *)plain, pfx.cipher_len);
    vk_crypto_zeroize(plain, pfx.cipher_len + 1);
    free(plain);
    if (!root || !cJSON_IsArray(root)) {
        cjson_zeroize_and_delete(root);
        return ESP_ERR_INVALID_RESPONSE;
    }

    int count = cJSON_GetArraySize(root);
    if (count < 0 || count > VK_FIDO_MAX_PASSKEYS) {
        cjson_zeroize_and_delete(root);
        return ESP_ERR_INVALID_SIZE;
    }

    vk_passkey_record_t *arr = NULL;
    if (count > 0) {
        arr = vk_alloc_staging((size_t)count * sizeof(vk_passkey_record_t));
        if (!arr) {
            cjson_zeroize_and_delete(root);
            return ESP_ERR_NO_MEM;
        }
        memset(arr, 0, (size_t)count * sizeof(vk_passkey_record_t));
    }

    size_t valid = 0;
    for (int i = 0; i < count; i++) {
        cJSON *it = cJSON_GetArrayItem(root, i);
        if (!cJSON_IsObject(it)) continue;
        vk_passkey_record_t *r = &arr[valid];
        r->is_discoverable = true;

        cJSON *jid = cJSON_GetObjectItem(it, "id");
        cJSON *jdisc = cJSON_GetObjectItem(it, "discoverable");
        cJSON *jcid = cJSON_GetObjectItem(it, "cred_id");
        cJSON *jrph = cJSON_GetObjectItem(it, "rp_id_hash");
        cJSON *jrpid = cJSON_GetObjectItem(it, "rp_id");
        cJSON *jrpname = cJSON_GetObjectItem(it, "rp_name");
        cJSON *juid = cJSON_GetObjectItem(it, "user_id");
        cJSON *juname = cJSON_GetObjectItem(it, "user_name");
        cJSON *judisp = cJSON_GetObjectItem(it, "user_display_name");
        cJSON *jpriv = cJSON_GetObjectItem(it, "priv_key");
        cJSON *jsc = cJSON_GetObjectItem(it, "sign_count");
        cJSON *jca = cJSON_GetObjectItem(it, "created_at");

        r->id = cJSON_IsNumber(jid) ? (uint32_t)jid->valuedouble : 0;
        r->is_discoverable = cJSON_IsBool(jdisc) ? cJSON_IsTrue(jdisc) : true;
        size_t tmp_len = 0;
        if (!cJSON_IsString(jcid) || !hex_to_bytes(jcid->valuestring, r->cred_id, sizeof(r->cred_id), &r->cred_id_len)) continue;
        if (!cJSON_IsString(jrph) || !hex_to_bytes(jrph->valuestring, r->rp_id_hash, 32, &tmp_len) || tmp_len != 32) continue;
        if (!cJSON_IsString(jpriv) || !hex_to_bytes(jpriv->valuestring, r->priv_key, 32, &tmp_len) || tmp_len != 32) continue;
        if (cJSON_IsString(juid)) {
            hex_to_bytes(juid->valuestring, r->user_id, sizeof(r->user_id), &r->user_id_len);
        }
        if (cJSON_IsString(jrpid)) snprintf(r->rp_id, sizeof(r->rp_id), "%s", jrpid->valuestring);
        if (cJSON_IsString(jrpname)) snprintf(r->rp_name, sizeof(r->rp_name), "%s", jrpname->valuestring);
        if (cJSON_IsString(juname)) snprintf(r->user_name, sizeof(r->user_name), "%s", juname->valuestring);
        if (cJSON_IsString(judisp)) snprintf(r->user_display_name, sizeof(r->user_display_name), "%s", judisp->valuestring);
        r->sign_count = cJSON_IsNumber(jsc) ? (uint32_t)jsc->valuedouble : 0;
        r->created_at = cJSON_IsNumber(jca) ? (int64_t)jca->valuedouble : 0;
        valid++;
    }

    cjson_zeroize_and_delete(root);
    *out_arr = arr;
    *out_count = valid;
    *out_next_id = pfx.next_id;
    s_passkey_count = (uint32_t)valid;
    return ESP_OK;
}

static esp_err_t save_passkeys_locked(const vk_passkey_record_t *arr, size_t count, uint32_t next_id)
{
    if (!s_fido_key_unlocked) {
        return ESP_ERR_INVALID_STATE;
    }

    cJSON *root = cJSON_CreateArray();
    if (!root) {
        return ESP_ERR_NO_MEM;
    }

    char hex_buf[VK_FIDO_NONDISC_CRED_LEN * 2 + 1];
    for (size_t i = 0; i < count; i++) {
        cJSON *it = cJSON_CreateObject();
        if (!it) {
            vk_crypto_zeroize(hex_buf, sizeof(hex_buf));
            cjson_zeroize_and_delete(root);
            return ESP_ERR_NO_MEM;
        }
        cJSON_AddNumberToObject(it, "id", (double)arr[i].id);
        cJSON_AddBoolToObject(it, "discoverable", arr[i].is_discoverable);
        bytes_to_hex(arr[i].cred_id, arr[i].cred_id_len, hex_buf);
        cJSON_AddStringToObject(it, "cred_id", hex_buf);
        bytes_to_hex(arr[i].rp_id_hash, 32, hex_buf);
        cJSON_AddStringToObject(it, "rp_id_hash", hex_buf);
        cJSON_AddStringToObject(it, "rp_id", arr[i].rp_id);
        cJSON_AddStringToObject(it, "rp_name", arr[i].rp_name);
        bytes_to_hex(arr[i].user_id, arr[i].user_id_len, hex_buf);
        cJSON_AddStringToObject(it, "user_id", hex_buf);
        cJSON_AddStringToObject(it, "user_name", arr[i].user_name);
        cJSON_AddStringToObject(it, "user_display_name", arr[i].user_display_name);
        bytes_to_hex(arr[i].priv_key, 32, hex_buf);
        cJSON_AddStringToObject(it, "priv_key", hex_buf);
        cJSON_AddNumberToObject(it, "sign_count", (double)arr[i].sign_count);
        cJSON_AddNumberToObject(it, "created_at", (double)arr[i].created_at);
        cJSON_AddItemToArray(root, it);
    }
    vk_crypto_zeroize(hex_buf, sizeof(hex_buf));

    char *json_str = cJSON_PrintUnformatted(root);
    cjson_zeroize_and_delete(root);
    if (!json_str) {
        return ESP_ERR_NO_MEM;
    }

    size_t plain_len = strlen(json_str);
    vk_passkeys_prefix_t pfx = {0};
    memcpy(pfx.magic, VK_FIDO_PK_MAGIC, 4);
    pfx.version = VK_FIDO_FORMAT_VER;
    pfx.next_id = next_id;
    vk_crypto_random(pfx.nonce, sizeof(pfx.nonce));
    pfx.cipher_len = (uint32_t)plain_len;

    size_t total_len = sizeof(pfx) + plain_len + VK_GCM_TAG_LEN;
    uint8_t *blob = vk_alloc_staging(total_len);
    if (!blob) {
        vk_crypto_zeroize(json_str, plain_len);
        cJSON_free(json_str);
        return ESP_ERR_NO_MEM;
    }
    memcpy(blob, &pfx, sizeof(pfx));
    uint8_t *cipher = blob + sizeof(pfx);
    uint8_t *tag = cipher + plain_len;

    esp_err_t err = vk_crypto_gcm_encrypt(s_fido_key, pfx.nonce, blob, 12,
                                          (const uint8_t *)json_str, plain_len,
                                          cipher, tag);
    vk_crypto_zeroize(json_str, plain_len);
    cJSON_free(json_str);

    if (err == ESP_OK) {
        err = write_file_atomic(VK_FIDO_PASSKEYS_TMP_PATH, VK_FIDO_PASSKEYS_PATH, blob, total_len);
    }
    free(blob);
    if (err == ESP_OK) {
        s_passkey_count = (uint32_t)count;
    }
    return err;
}

esp_err_t vk_fido_store_init(void)
{
    s_boot_time_us = esp_timer_get_time();
    if (!s_mutex) {
        s_mutex = xSemaphoreCreateMutex();
        if (!s_mutex) return ESP_ERR_NO_MEM;
    }
    if (!s_fido_idle_timer) {
        esp_timer_create_args_t args = {
            .callback = fido_idle_cb,
            .name = "vk_fido_idle",
        };
        ESP_ERROR_CHECK(esp_timer_create(&args, &s_fido_idle_timer));
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    nvs_load_u8(VK_NVS_KEY_PIN_MAX_R, VK_FIDO_PIN_MAX_RETRIES, &s_pin_max_retries);
    if (s_pin_max_retries < VK_FIDO_PIN_MIN_RETRIES || s_pin_max_retries > VK_FIDO_PIN_MAX_RETRIES) {
        s_pin_max_retries = VK_FIDO_PIN_MAX_RETRIES;
    }
    nvs_load_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_max_retries, &s_pin_retries);
    if (s_pin_retries > s_pin_max_retries) {
        s_pin_retries = s_pin_max_retries;
    }
    nvs_load_u32(VK_NVS_KEY_NONDISC_SC, 0, &s_nondisc_sc);
    load_meta_locked();
    xSemaphoreGive(s_mutex);

    ESP_LOGI(TAG, "FIDO2 store initialized (meta=%d, pin_set=%d, retries=%u/%u)",
             s_meta_loaded ? 1 : 0, (s_meta_loaded && s_meta.has_pin_wrap) ? 1 : 0,
             (unsigned)s_pin_retries, (unsigned)s_pin_max_retries);
    return ESP_OK;
}

static void fido_lock_locked(void)
{
    vk_crypto_zeroize(s_fido_key, sizeof(s_fido_key));
    s_fido_key_unlocked = false;
    s_unlocked_by_pin = false;
    vk_ctap2_on_lock();
    if (s_fido_idle_timer) {
        esp_timer_stop(s_fido_idle_timer);
    }
}

void vk_fido_store_lock(void)
{
    if (!s_mutex) return;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    fido_lock_locked();
    xSemaphoreGive(s_mutex);
}

bool vk_fido_store_try_lock(void)
{
    if (!s_mutex) return true;
    if (xSemaphoreTake(s_mutex, 0) != pdTRUE) {
        return false;
    }
    fido_lock_locked();
    xSemaphoreGive(s_mutex);
    return true;
}

void vk_fido_store_on_vault_unlocked(const uint8_t vek[VK_VEK_LEN])
{
    if (!s_mutex || !vek) return;
    xSemaphoreTake(s_mutex, portMAX_DELAY);

    if (!s_meta_loaded) {
        load_meta_locked();
    }

    if (!s_meta_loaded) {
        /* First-time FIDO_KEY creation wrapped by VEK */
        vk_crypto_random(s_fido_key, sizeof(s_fido_key));
        memset(&s_meta, 0, sizeof(s_meta));
        if (wrap_fido_with_vek_locked(vek) == ESP_OK && save_meta_locked() == ESP_OK) {
            s_fido_key_unlocked = true;
            s_unlocked_by_pin = false;
            save_passkeys_locked(NULL, 0, 1);
            reset_idle_timer_locked();
        } else {
            vk_crypto_zeroize(s_fido_key, sizeof(s_fido_key));
        }
    } else if (s_meta.has_vek_wrap) {
        uint8_t tmp[VK_FIDO_KEY_LEN];
        if (unwrap_fido_with_vek_locked(vek, tmp) == ESP_OK) {
            memcpy(s_fido_key, tmp, VK_FIDO_KEY_LEN);
            s_fido_key_unlocked = true;
            /* Refresh passkey count cache */
            vk_passkey_record_t *arr = NULL;
            size_t cnt = 0;
            uint32_t next_id = 1;
            if (load_passkeys_locked(&arr, &cnt, &next_id) == ESP_OK) {
                free_records(arr, cnt);
            }
            reset_idle_timer_locked();
        }
        vk_crypto_zeroize(tmp, sizeof(tmp));
    } else if (s_fido_key_unlocked) {
        /* Vault unlocked while standalone PIN had already created FIDO_KEY: add VEK wrap slot */
        if (wrap_fido_with_vek_locked(vek) == ESP_OK) {
            save_meta_locked();
        }
    }

    xSemaphoreGive(s_mutex);
}

void vk_fido_store_on_vault_locked(void)
{
    vk_fido_store_lock();
}

bool vk_fido_store_is_key_unlocked(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool v = s_fido_key_unlocked;
    xSemaphoreGive(s_mutex);
    return v;
}

bool vk_fido_store_is_pin_set(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool v = s_meta_loaded && (s_meta.has_pin_wrap != 0);
    xSemaphoreGive(s_mutex);
    return v;
}

uint8_t vk_fido_store_get_pin_retries(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint8_t r = s_pin_retries;
    xSemaphoreGive(s_mutex);
    return r;
}

uint8_t vk_fido_store_get_pin_max_retries(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint8_t m = s_pin_max_retries;
    xSemaphoreGive(s_mutex);
    return m;
}

esp_err_t vk_fido_store_set_pin_max_retries(uint8_t max_retries)
{
    if (max_retries < VK_FIDO_PIN_MIN_RETRIES || max_retries > VK_FIDO_PIN_MAX_RETRIES) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    esp_err_t err = nvs_save_u8(VK_NVS_KEY_PIN_MAX_R, max_retries);
    if (err == ESP_OK) {
        s_pin_max_retries = max_retries;
        if (s_pin_retries > max_retries) {
            s_pin_retries = max_retries;
            err = nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
        }
    }
    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t vk_fido_store_set_pin_max_retries_and_reset(uint8_t max_retries)
{
    if (max_retries < VK_FIDO_PIN_MIN_RETRIES || max_retries > VK_FIDO_PIN_MAX_RETRIES) {
        return ESP_ERR_INVALID_ARG;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    esp_err_t err = nvs_save_u8(VK_NVS_KEY_PIN_MAX_R, max_retries);
    if (err == ESP_OK) {
        s_pin_max_retries = max_retries;
        err = nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, max_retries);
        if (err == ESP_OK) {
            s_pin_retries = max_retries;
        }
    }
    xSemaphoreGive(s_mutex);
    return err;
}

bool vk_fido_store_has_meta(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool v = s_meta_loaded;
    xSemaphoreGive(s_mutex);
    return v;
}

uint32_t vk_fido_store_get_passkey_count(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint32_t cnt = s_fido_key_unlocked ? s_passkey_count : 0;
    xSemaphoreGive(s_mutex);
    return cnt;
}

int64_t vk_fido_store_get_boot_time_us(void)
{
    return s_boot_time_us;
}

esp_err_t vk_fido_store_set_pin(const uint8_t pin_hash16[16], const uint8_t *opt_vek)
{
    return vk_fido_store_set_pin_ex(pin_hash16, opt_vek, NULL, NULL);
}

esp_err_t vk_fido_store_set_pin_ex(const uint8_t pin_hash16[16], const uint8_t *opt_vek,
                                   vk_fido_progress_cb_t progress_cb, void *progress_ctx)
{
    if (!pin_hash16) return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_mutex, portMAX_DELAY);

    if (s_meta_loaded && s_meta.has_pin_wrap) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }

    bool prev_meta_loaded = s_meta_loaded;
    vk_fido_meta_file_t prev_meta = s_meta;
    bool created_standalone = false;
    bool unwrapped_from_vek = false;

    if (!s_fido_key_unlocked) {
        if (s_meta_loaded && s_meta.has_vek_wrap) {
            uint8_t tmp[VK_FIDO_KEY_LEN];
            if (opt_vek && unwrap_fido_with_vek_locked(opt_vek, tmp) == ESP_OK) {
                memcpy(s_fido_key, tmp, VK_FIDO_KEY_LEN);
                vk_crypto_zeroize(tmp, sizeof(tmp));
                s_fido_key_unlocked = true;
                unwrapped_from_vek = true;
            } else {
                vk_crypto_zeroize(tmp, sizeof(tmp));
                xSemaphoreGive(s_mutex);
                return ESP_ERR_INVALID_STATE; /* Unlock vault once via phone to wrap existing FIDO_KEY */
            }
        } else {
            /* Standalone initialization before vault exists or unlocked */
            vk_crypto_random(s_fido_key, sizeof(s_fido_key));
            memset(&s_meta, 0, sizeof(s_meta));
            s_meta_loaded = false;
            s_fido_key_unlocked = true;
            created_standalone = true;
        }
    }

    esp_err_t err = wrap_fido_with_pin_locked(pin_hash16, progress_cb, progress_ctx);
    if (err == ESP_OK && opt_vek && !s_meta.has_vek_wrap) {
        wrap_fido_with_vek_locked(opt_vek);
    }
    if (err == ESP_OK) {
        err = save_meta_locked();
    }
    if (err == ESP_OK) {
        s_unlocked_by_pin = true;
        s_pin_retries = s_pin_max_retries;
        nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
        if (!file_exists(VK_FIDO_PASSKEYS_PATH)) {
            save_passkeys_locked(NULL, 0, 1);
        }
        reset_idle_timer_locked();
    } else {
        s_meta = prev_meta;
        s_meta_loaded = prev_meta_loaded;
        if (created_standalone || unwrapped_from_vek) {
            vk_crypto_zeroize(s_fido_key, sizeof(s_fido_key));
            s_fido_key_unlocked = false;
        }
    }
    vk_crypto_zeroize(&prev_meta, sizeof(prev_meta));

    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t vk_fido_store_verify_pin_and_unlock(const uint8_t pin_hash16[16], const uint8_t *opt_vek)
{
    return vk_fido_store_verify_pin_and_unlock_ex(pin_hash16, opt_vek, NULL, NULL);
}

esp_err_t vk_fido_store_verify_pin_and_unlock_ex(const uint8_t pin_hash16[16], const uint8_t *opt_vek,
                                                 vk_fido_progress_cb_t progress_cb, void *progress_ctx)
{
    if (!pin_hash16) return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_mutex, portMAX_DELAY);

    if (!s_meta_loaded || !s_meta.has_pin_wrap) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    if (s_pin_retries == 0) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_ALLOWED;
    }

    /* Persist decremented retry counter BEFORE checking PIN (brute-force power-cut safety) */
    uint8_t prev_retries = s_pin_retries;
    uint8_t next_retries = (uint8_t)(prev_retries - 1);
    s_pin_retries = next_retries;
    esp_err_t save_err = nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
    if (save_err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to persist FIDO2 PIN retry decrement: %s", esp_err_to_name(save_err));
        s_pin_retries = prev_retries;
        xSemaphoreGive(s_mutex);
        return ESP_FAIL;
    }

    uint8_t candidate[VK_FIDO_KEY_LEN];
    esp_err_t err = unwrap_fido_with_pin_locked(pin_hash16, candidate, progress_cb, progress_ctx);
    if (err != ESP_OK) {
        vk_crypto_zeroize(candidate, sizeof(candidate));
        xSemaphoreGive(s_mutex);
        return (next_retries == 0) ? ESP_ERR_NOT_ALLOWED : ESP_ERR_INVALID_RESPONSE;
    }

    memcpy(s_fido_key, candidate, VK_FIDO_KEY_LEN);
    vk_crypto_zeroize(candidate, sizeof(candidate));
    s_fido_key_unlocked = true;
    s_unlocked_by_pin = true;
    s_pin_retries = s_pin_max_retries;
    nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);

    /* Opportunistically add VEK wrap slot if vault is currently unlocked too */
    if (opt_vek && !s_meta.has_vek_wrap) {
        if (wrap_fido_with_vek_locked(opt_vek) == ESP_OK) {
            save_meta_locked();
        }
    }

    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (load_passkeys_locked(&arr, &cnt, &next_id) == ESP_OK) {
        free_records(arr, cnt);
    }
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return ESP_OK;
}

esp_err_t vk_fido_store_change_pin(const uint8_t old_pin_hash16[16], const uint8_t new_pin_hash16[16], const uint8_t *opt_vek)
{
    return vk_fido_store_change_pin_ex(old_pin_hash16, new_pin_hash16, opt_vek, NULL, NULL);
}

esp_err_t vk_fido_store_change_pin_ex(const uint8_t old_pin_hash16[16], const uint8_t new_pin_hash16[16], const uint8_t *opt_vek,
                                      vk_fido_progress_cb_t progress_cb, void *progress_ctx)
{
    if (!old_pin_hash16 || !new_pin_hash16) return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_mutex, portMAX_DELAY);

    if (!s_meta_loaded || !s_meta.has_pin_wrap) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    if (s_pin_retries == 0) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_NOT_ALLOWED;
    }

    /* Persist decremented retry counter BEFORE checking old PIN (brute-force power-cut safety) */
    uint8_t prev_retries = s_pin_retries;
    uint8_t next_retries = (uint8_t)(prev_retries - 1);
    s_pin_retries = next_retries;
    esp_err_t save_err = nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
    if (save_err != ESP_OK) {
        ESP_LOGW(TAG, "Failed to persist FIDO2 PIN retry decrement: %s", esp_err_to_name(save_err));
        s_pin_retries = prev_retries;
        xSemaphoreGive(s_mutex);
        return ESP_FAIL;
    }

    uint8_t candidate[VK_FIDO_KEY_LEN];
    esp_err_t err = unwrap_fido_with_pin_locked(old_pin_hash16, candidate, progress_cb, progress_ctx);
    if (err != ESP_OK) {
        vk_crypto_zeroize(candidate, sizeof(candidate));
        xSemaphoreGive(s_mutex);
        return (next_retries == 0) ? ESP_ERR_NOT_ALLOWED : ESP_ERR_INVALID_RESPONSE;
    }

    memcpy(s_fido_key, candidate, VK_FIDO_KEY_LEN);
    vk_crypto_zeroize(candidate, sizeof(candidate));
    s_fido_key_unlocked = true;

    vk_fido_meta_file_t prev_meta = s_meta;
    err = wrap_fido_with_pin_locked(new_pin_hash16, progress_cb, progress_ctx);
    if (err == ESP_OK && opt_vek && !s_meta.has_vek_wrap) {
        wrap_fido_with_vek_locked(opt_vek);
    }
    if (err == ESP_OK) {
        err = save_meta_locked();
    }
    if (err == ESP_OK) {
        s_pin_retries = s_pin_max_retries;
        nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
        reset_idle_timer_locked();
    } else {
        s_meta = prev_meta;
        fido_lock_locked();
    }
    vk_crypto_zeroize(&prev_meta, sizeof(prev_meta));
    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t vk_fido_store_recover_pin_with_vek(const uint8_t new_pin_hash16[16], const uint8_t vek[VK_VEK_LEN])
{
    if (!new_pin_hash16 || !vek) return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_mutex, portMAX_DELAY);

    if (!s_meta_loaded) {
        load_meta_locked();
    }
    bool prev_meta_loaded = s_meta_loaded;
    vk_fido_meta_file_t prev_meta = s_meta;

    if (!s_fido_key_unlocked) {
        if (s_meta_loaded && s_meta.has_vek_wrap) {
            uint8_t tmp[VK_FIDO_KEY_LEN];
            esp_err_t uerr = unwrap_fido_with_vek_locked(vek, tmp);
            if (uerr != ESP_OK) {
                vk_crypto_zeroize(tmp, sizeof(tmp));
                vk_crypto_zeroize(&prev_meta, sizeof(prev_meta));
                xSemaphoreGive(s_mutex);
                return uerr;
            }
            memcpy(s_fido_key, tmp, VK_FIDO_KEY_LEN);
            vk_crypto_zeroize(tmp, sizeof(tmp));
            s_fido_key_unlocked = true;
        } else if (!s_meta_loaded) {
            vk_crypto_random(s_fido_key, sizeof(s_fido_key));
            memset(&s_meta, 0, sizeof(s_meta));
            s_fido_key_unlocked = true;
        } else {
            vk_crypto_zeroize(&prev_meta, sizeof(prev_meta));
            xSemaphoreGive(s_mutex);
            return ESP_ERR_INVALID_STATE;
        }
    }

    esp_err_t err = wrap_fido_with_pin_locked(new_pin_hash16, NULL, NULL);
    if (err == ESP_OK && !s_meta.has_vek_wrap) {
        err = wrap_fido_with_vek_locked(vek);
    }
    if (err == ESP_OK) {
        err = save_meta_locked();
    }
    if (err == ESP_OK) {
        /* Non-destructive recovery: passkeys.bin is preserved intact; retry counter resets to max */
        s_pin_retries = s_pin_max_retries;
        nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
        if (!file_exists(VK_FIDO_PASSKEYS_PATH)) {
            save_passkeys_locked(NULL, 0, 1);
        } else {
            vk_passkey_record_t *arr = NULL;
            size_t cnt = 0;
            uint32_t next_id = 1;
            if (load_passkeys_locked(&arr, &cnt, &next_id) == ESP_OK) {
                free_records(arr, cnt);
            }
        }
        reset_idle_timer_locked();
        ESP_LOGI(TAG, "FIDO2 PIN recovered via master password (passkeys preserved, retries=%u)",
                 (unsigned)s_pin_retries);
    } else {
        s_meta = prev_meta;
        s_meta_loaded = prev_meta_loaded;
        fido_lock_locked();
    }
    vk_crypto_zeroize(&prev_meta, sizeof(prev_meta));
    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t vk_fido_store_wrap_nondisc_with_key(const uint8_t key[VK_FIDO_KEY_LEN],
                                              const uint8_t priv32[32], const uint8_t rp_id_hash[32],
                                              uint8_t out_cred_id[VK_FIDO_NONDISC_CRED_LEN])
{
    if (!key || !priv32 || !rp_id_hash || !out_cred_id) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t plain[64];
    memcpy(plain, priv32, 32);
    memcpy(plain + 32, rp_id_hash, 32);
    uint8_t *tag = out_cred_id;
    uint8_t *nonce = out_cred_id + 16;
    uint8_t *cipher = out_cred_id + 28;
    vk_crypto_random(nonce, 12);
    esp_err_t err = vk_crypto_gcm_encrypt(
        key, nonce,
        (const uint8_t *)VK_FIDO_NONDISC_AAD, sizeof(VK_FIDO_NONDISC_AAD) - 1,
        plain, sizeof(plain),
        cipher, tag
    );
    vk_crypto_zeroize(plain, sizeof(plain));
    return err;
}

esp_err_t vk_fido_store_unwrap_nondisc_with_key(const uint8_t key[VK_FIDO_KEY_LEN],
                                                const uint8_t *cred_id, size_t cred_id_len,
                                                const uint8_t expected_rp_id_hash[32],
                                                uint8_t out_priv32[32])
{
    if (!key || !cred_id || cred_id_len != VK_FIDO_NONDISC_CRED_LEN || !expected_rp_id_hash || !out_priv32) {
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t plain[64];
    esp_err_t err = vk_crypto_gcm_decrypt(
        key, cred_id + 16,
        (const uint8_t *)VK_FIDO_NONDISC_AAD, sizeof(VK_FIDO_NONDISC_AAD) - 1,
        cred_id + 28, sizeof(plain),
        cred_id, plain
    );
    if (err == ESP_OK && vk_crypto_ct_equal(plain + 32, expected_rp_id_hash, 32)) {
        memcpy(out_priv32, plain, 32);
    } else {
        err = ESP_ERR_NOT_FOUND;
    }
    vk_crypto_zeroize(plain, sizeof(plain));
    return err;
}

esp_err_t vk_fido_store_wrap_nondisc_cred(const uint8_t priv32[32], const uint8_t rp_id_hash[32],
                                          uint8_t out_cred_id[VK_FIDO_NONDISC_CRED_LEN])
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t err = vk_fido_store_wrap_nondisc_with_key(s_fido_key, priv32, rp_id_hash, out_cred_id);
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t vk_fido_store_unwrap_nondisc_cred(const uint8_t *cred_id, size_t cred_id_len,
                                            const uint8_t expected_rp_id_hash[32],
                                            uint8_t out_priv32[32])
{
    if (!cred_id || cred_id_len != VK_FIDO_NONDISC_CRED_LEN) {
        return ESP_ERR_INVALID_SIZE;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    esp_err_t err = vk_fido_store_unwrap_nondisc_with_key(s_fido_key, cred_id, cred_id_len,
                                                          expected_rp_id_hash, out_priv32);
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t vk_fido_store_save_discoverable(const vk_passkey_record_t *rec, uint32_t *out_id)
{
    if (!rec) return ESP_ERR_INVALID_ARG;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }

    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    esp_err_t err = load_passkeys_locked(&arr, &cnt, &next_id);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return err;
    }

    /* WebAuthn spec: replace existing discoverable credential with matching (rpIdHash, userId) */
    int target = -1;
    if (rec->is_discoverable) {
        for (size_t i = 0; i < cnt; i++) {
            if (arr[i].is_discoverable &&
                memcmp(arr[i].rp_id_hash, rec->rp_id_hash, 32) == 0 &&
                arr[i].user_id_len == rec->user_id_len &&
                memcmp(arr[i].user_id, rec->user_id, rec->user_id_len) == 0) {
                target = (int)i;
                break;
            }
        }
    }

    uint32_t assigned_id = 0;
    if (target >= 0) {
        assigned_id = arr[target].id;
        arr[target] = *rec;
        arr[target].id = assigned_id;
    } else {
        if (cnt >= VK_FIDO_MAX_PASSKEYS) {
            free_records(arr, cnt);
            xSemaphoreGive(s_mutex);
            return ESP_ERR_NO_MEM;
        }
        vk_passkey_record_t *expanded = vk_alloc_staging((cnt + 1) * sizeof(vk_passkey_record_t));
        if (!expanded) {
            free_records(arr, cnt);
            xSemaphoreGive(s_mutex);
            return ESP_ERR_NO_MEM;
        }
        if (arr && cnt > 0) {
            memcpy(expanded, arr, cnt * sizeof(vk_passkey_record_t));
            free_records(arr, cnt);
        }
        arr = expanded;
        assigned_id = next_id++;
        arr[cnt] = *rec;
        arr[cnt].id = assigned_id;
        cnt++;
    }

    err = save_passkeys_locked(arr, cnt, next_id);
    free_records(arr, cnt);
    if (err == ESP_OK && out_id) {
        *out_id = assigned_id;
    }
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return err;
}

esp_err_t vk_fido_store_find_by_rp(const uint8_t rp_id_hash[32],
                                   vk_passkey_record_t *out_arr,
                                   size_t max_items,
                                   size_t *out_count)
{
    *out_count = 0;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    esp_err_t err = load_passkeys_locked(&arr, &cnt, &next_id);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return err;
    }
    size_t found = 0;
    for (size_t i = 0; i < cnt && found < max_items; i++) {
        if (memcmp(arr[i].rp_id_hash, rp_id_hash, 32) == 0) {
            out_arr[found++] = arr[i];
        }
    }
    *out_count = found;
    free_records(arr, cnt);
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return ESP_OK;
}

bool vk_fido_store_find_by_cred_id(const uint8_t rp_id_hash[32],
                                   const uint8_t *cred_id, size_t cred_id_len,
                                   vk_passkey_record_t *out_rec)
{
    if (!cred_id || cred_id_len == 0) return false;

    /* 1. Try encrypted non-discoverable credential ID first */
    if (cred_id_len == VK_FIDO_NONDISC_CRED_LEN) {
        uint8_t priv[32];
        if (vk_fido_store_unwrap_nondisc_cred(cred_id, cred_id_len, rp_id_hash, priv) == ESP_OK) {
            if (out_rec) {
                memset(out_rec, 0, sizeof(*out_rec));
                out_rec->is_discoverable = false;
                memcpy(out_rec->cred_id, cred_id, cred_id_len);
                out_rec->cred_id_len = cred_id_len;
                memcpy(out_rec->rp_id_hash, rp_id_hash, 32);
                memcpy(out_rec->priv_key, priv, 32);
            }
            vk_crypto_zeroize(priv, sizeof(priv));
            return true;
        }
    }

    /* 2. Search stored discoverable credentials */
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return false;
    }
    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    bool hit = false;
    if (load_passkeys_locked(&arr, &cnt, &next_id) == ESP_OK) {
        for (size_t i = 0; i < cnt; i++) {
            if (memcmp(arr[i].rp_id_hash, rp_id_hash, 32) == 0 &&
                arr[i].cred_id_len == cred_id_len &&
                vk_crypto_ct_equal(arr[i].cred_id, cred_id, cred_id_len)) {
                if (out_rec) {
                    *out_rec = arr[i];
                }
                hit = true;
                break;
            }
        }
        free_records(arr, cnt);
    }
    xSemaphoreGive(s_mutex);
    return hit;
}

esp_err_t vk_fido_store_bump_sign_count(uint32_t id, bool is_discoverable, uint32_t *out_new_count)
{
    (void)is_discoverable;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return ESP_ERR_INVALID_STATE;
    }
    if (id == 0u) {
        uint32_t next_sc = s_nondisc_sc + 1u;
        esp_err_t nerr = nvs_save_u32(VK_NVS_KEY_NONDISC_SC, next_sc);
        if (nerr != ESP_OK) {
            xSemaphoreGive(s_mutex);
            return nerr;
        }
        s_nondisc_sc = next_sc;
        if (out_new_count) *out_new_count = s_nondisc_sc;
        xSemaphoreGive(s_mutex);
        return ESP_OK;
    }

    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    esp_err_t err = load_passkeys_locked(&arr, &cnt, &next_id);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return err;
    }

    bool found = false;
    uint32_t new_sc = 0;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            arr[i].sign_count++;
            new_sc = arr[i].sign_count;
            found = true;
            break;
        }
    }
    if (found) {
        err = save_passkeys_locked(arr, cnt, next_id);
        if (err == ESP_OK && out_new_count) {
            *out_new_count = new_sc;
        }
    } else {
        err = ESP_ERR_NOT_FOUND;
    }
    free_records(arr, cnt);
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return err;
}

/*
 * A backup brings back old signature counters, and websites refuse a counter that is not higher than
 * the last one they saw. Any higher value will do, so use the current time: it stays ahead of
 * counters that go up by one per sign-in, also when the same backup is restored again.
 */
void vk_fido_store_raise_restored_counters(int64_t unix_time)
{
    /* An obviously wrong clock could make every later restore fall short. Wait for a better one. */
    if (unix_time < 1735689600LL /* 2025 */ || unix_time > 4102444800LL /* 2100 */) {
        return;
    }
    const uint32_t now = (uint32_t)unix_time;

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_meta_loaded || !s_meta.counters_stale || !s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return;
    }

    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    esp_err_t err = load_passkeys_locked(&arr, &cnt, &next_id);
    if (err == ESP_OK) {
        for (size_t i = 0; i < cnt; i++) {
            if (arr[i].sign_count < now) {
                arr[i].sign_count = now;
            }
        }
        if (cnt > 0) {
            err = save_passkeys_locked(arr, cnt, next_id);
        }
        free_records(arr, cnt);
    }
    if (err == ESP_OK && s_nondisc_sc < now) {
        err = nvs_save_u32(VK_NVS_KEY_NONDISC_SC, now);
        if (err == ESP_OK) {
            s_nondisc_sc = now;
        }
    }
    if (err == ESP_OK) {
        s_meta.counters_stale = 0;
        err = save_meta_locked();
    }
    if (err != ESP_OK) {
        s_meta.counters_stale = 1; /* Try again at the next unlock */
    }
    ESP_LOGI(TAG, "Signature counters raised after a restore: %s", (err == ESP_OK) ? "done" : "failed");
    xSemaphoreGive(s_mutex);
}

vk_status_t vk_fido_store_list_meta(vk_passkey_meta_t *out_list, size_t max_items, size_t *out_count)
{
    *out_count = 0;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (load_passkeys_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }
    size_t copy_cnt = (cnt < max_items) ? cnt : max_items;
    for (size_t i = 0; i < copy_cnt; i++) {
        memset(&out_list[i], 0, sizeof(out_list[i]));
        out_list[i].id = arr[i].id;
        snprintf(out_list[i].rp_id, sizeof(out_list[i].rp_id), "%s", arr[i].rp_id);
        snprintf(out_list[i].rp_name, sizeof(out_list[i].rp_name), "%s", arr[i].rp_name);
        snprintf(out_list[i].user_name, sizeof(out_list[i].user_name), "%s", arr[i].user_name);
        snprintf(out_list[i].user_display_name, sizeof(out_list[i].user_display_name), "%s", arr[i].user_display_name);
        out_list[i].sign_count = arr[i].sign_count;
        out_list[i].created_at = arr[i].created_at;
    }
    *out_count = copy_cnt;
    free_records(arr, cnt);
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_fido_store_delete_by_id(uint32_t id)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!s_fido_key_unlocked) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    vk_passkey_record_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (load_passkeys_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }
    int found = -1;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            found = (int)i;
            break;
        }
    }
    if (found < 0) {
        free_records(arr, cnt);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_NOT_FOUND;
    }
    vk_crypto_zeroize(&arr[found], sizeof(vk_passkey_record_t));
    if ((size_t)found < cnt - 1) {
        memmove(&arr[found], &arr[found + 1], (cnt - 1 - (size_t)found) * sizeof(vk_passkey_record_t));
    }
    cnt--;
    vk_crypto_zeroize(&arr[cnt], sizeof(arr[cnt]));
    esp_err_t err = save_passkeys_locked(arr, cnt, next_id);
    free_records(arr, cnt);
    reset_idle_timer_locked();
    xSemaphoreGive(s_mutex);
    return (err == ESP_OK) ? VK_STATUS_OK : VK_STATUS_ERR_STORAGE;
}

esp_err_t vk_fido_store_reset(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    unlink(VK_FIDO_PASSKEYS_PATH);
    unlink(VK_FIDO_PASSKEYS_TMP_PATH);
    unlink(VK_FIDO_META_PATH);
    unlink(VK_FIDO_META_TMP_PATH);
    vk_crypto_zeroize(s_fido_key, sizeof(s_fido_key));
    memset(&s_meta, 0, sizeof(s_meta));
    s_meta_loaded = false;
    s_fido_key_unlocked = false;
    s_unlocked_by_pin = false;
    s_passkey_count = 0;
    s_pin_retries = s_pin_max_retries;
    s_nondisc_sc = 0;
    nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
    nvs_save_u32(VK_NVS_KEY_NONDISC_SC, 0);
    if (s_fido_idle_timer) {
        esp_timer_stop(s_fido_idle_timer);
    }
    xSemaphoreGive(s_mutex);
    ESP_LOGW(TAG, "FIDO2 authenticator reset complete (password vault preserved)");
    return ESP_OK;
}

esp_err_t vk_fido_store_read_backup_blobs(uint8_t **out_meta, size_t *out_meta_len,
                                          uint8_t **out_pk, size_t *out_pk_len)
{
    *out_meta = NULL;
    *out_meta_len = 0;
    *out_pk = NULL;
    *out_pk_len = 0;
    esp_err_t err = ESP_OK;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (file_exists(VK_FIDO_META_PATH)) {
        err = read_file_all(VK_FIDO_META_PATH, out_meta, out_meta_len);
        if (err == ESP_ERR_NOT_FOUND) {
            err = ESP_OK;
        }
    }
    if (err == ESP_OK && file_exists(VK_FIDO_PASSKEYS_PATH)) {
        err = read_file_all(VK_FIDO_PASSKEYS_PATH, out_pk, out_pk_len);
        if (err == ESP_ERR_NOT_FOUND) {
            err = ESP_OK;
        }
    }
    if (err != ESP_OK) {
        if (*out_meta) {
            free(*out_meta);
            *out_meta = NULL;
            *out_meta_len = 0;
        }
        if (*out_pk) {
            free(*out_pk);
            *out_pk = NULL;
            *out_pk_len = 0;
        }
    }
    xSemaphoreGive(s_mutex);
    return err;
}

bool vk_fido_store_backup_valid(const uint8_t *meta, size_t meta_len,
                                const uint8_t *pk, size_t pk_len)
{
    bool has_meta = (meta != NULL && meta_len > 0);
    bool has_pk = (pk != NULL && pk_len > 0);
    if (!has_meta) {
        return !has_pk;
    }
    if (meta_len != sizeof(vk_fido_meta_file_t)) {
        return false;
    }
    vk_fido_meta_file_t m;
    memcpy(&m, meta, sizeof(m));
    if (memcmp(m.magic, VK_FIDO_META_MAGIC, 4) != 0 || m.version != VK_FIDO_FORMAT_VER) {
        return false;
    }
    if (m.pin_kdf_iters > VK_FIDO_PIN_KDF_MAX ||
        (m.has_pin_wrap && m.pin_kdf_iters < VK_FIDO_PIN_KDF_MIN) ||
        (m.pin_kdf_iters != 0 && m.pin_kdf_iters < VK_FIDO_PIN_KDF_MIN)) {
        return false;
    }
    if (!has_pk) {
        return true;
    }
    if (pk_len < sizeof(vk_passkeys_prefix_t) + VK_GCM_TAG_LEN) {
        return false;
    }
    vk_passkeys_prefix_t pfx;
    memcpy(&pfx, pk, sizeof(pfx));
    if (memcmp(pfx.magic, VK_FIDO_PK_MAGIC, 4) != 0 || pfx.version != VK_FIDO_FORMAT_VER) {
        return false;
    }
    return pfx.cipher_len == pk_len - sizeof(vk_passkeys_prefix_t) - VK_GCM_TAG_LEN;
}

esp_err_t vk_fido_store_restore_backup_blobs(const uint8_t *meta, size_t meta_len,
                                             const uint8_t *pk, size_t pk_len)
{
    if (!vk_fido_store_backup_valid(meta, meta_len, pk, pk_len)) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    if ((!meta || meta_len == 0) && (!pk || pk_len == 0)) {
        return ESP_OK;
    }

    vk_fido_meta_file_t new_meta;
    memcpy(&new_meta, meta, sizeof(new_meta));
    new_meta.counters_stale = 1;

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    /* Ensure on-flash metadata is loaded before checking whether the PIN slot changed */
    if (!s_meta_loaded) {
        load_meta_locked();
    }
    bool had_pin = s_meta_loaded && s_meta.has_pin_wrap;
    bool pin_changed = (new_meta.has_pin_wrap != 0) &&
                       (!had_pin ||
                        new_meta.pin_kdf_iters != s_meta.pin_kdf_iters ||
                        memcmp(new_meta.pin_salt, s_meta.pin_salt, VK_SALT_LEN) != 0 ||
                        memcmp(new_meta.pin_nonce, s_meta.pin_nonce, VK_GCM_NONCE_LEN) != 0 ||
                        memcmp(new_meta.pin_wrapped_key, s_meta.pin_wrapped_key, VK_FIDO_KEY_LEN) != 0 ||
                        memcmp(new_meta.pin_tag, s_meta.pin_tag, VK_GCM_TAG_LEN) != 0);

    if (write_file_atomic(VK_FIDO_META_TMP_PATH, VK_FIDO_META_PATH,
                          (const uint8_t *)&new_meta, sizeof(new_meta)) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return ESP_FAIL;
    }
    esp_err_t pk_err = ESP_OK;
    if (!pk || pk_len == 0) {
        unlink(VK_FIDO_PASSKEYS_PATH); /* Drop stale passkeys from any previous FIDO_KEY */
    } else if (write_file_atomic(VK_FIDO_PASSKEYS_TMP_PATH, VK_FIDO_PASSKEYS_PATH, pk, pk_len) != ESP_OK) {
        pk_err = ESP_FAIL;
    }

    if (load_meta_locked() != ESP_OK) {
        memset(&s_meta, 0, sizeof(s_meta));
        s_meta_loaded = false;
    }
    vk_crypto_zeroize(s_fido_key, sizeof(s_fido_key));
    s_fido_key_unlocked = false;
    s_unlocked_by_pin = false;
    s_passkey_count = 0;
    if (s_fido_idle_timer) {
        esp_timer_stop(s_fido_idle_timer);
    }
    vk_ctap2_on_lock();
    if (pin_changed && pk_err == ESP_OK) {
        s_pin_retries = s_pin_max_retries;
        nvs_save_u8(VK_NVS_KEY_PIN_RETRIES, s_pin_retries);
    }
    xSemaphoreGive(s_mutex);
    return pk_err;
}
