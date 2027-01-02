#include "vk_storage.h"
#include "vk_crypto.h"
#include "vk_ctap2.h"
#include "vk_fido_store.h"
#include "vk_totp.h"
#include "vk_cmd_handler.h"
#include "board_config.h"

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "esp_littlefs.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "nvs_flash.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *TAG = "vk_storage";

#define VK_LFS_MOUNT_PATH       "/vault"
#define VK_LFS_PART_LABEL       "vault"
#define VK_HDR_PATH             "/vault/header.bin"
#define VK_HDR_TMP_PATH         "/vault/header.tmp"
#define VK_ENT_PATH             "/vault/entries.bin"
#define VK_ENT_TMP_PATH         "/vault/entries.tmp"

#define VK_NVS_NS               "vk_sec"
#define VK_NVS_KEY_FAIL_CNT     "fail_cnt"

#define VK_HDR_MAGIC            "VKVH"
#define VK_ENT_MAGIC            "VKVE"
#define VK_BAK_MAGIC            "VKBK"
#define VK_FORMAT_VERSION       1u
#define VK_KDF_ITERS_MIN        (VK_KDF_ITERATIONS / 10u)
#define VK_KDF_ITERS_MAX        (VK_KDF_ITERATIONS * 2u)

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint32_t version;
    uint32_t kdf_iterations;
    uint8_t salt[VK_SALT_LEN];
    uint8_t nonce[VK_GCM_NONCE_LEN];
    uint8_t wrapped_vek[VK_VEK_LEN];
    uint8_t gcm_tag[VK_GCM_TAG_LEN];
} vk_vault_header_t;

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint32_t version;
    uint32_t next_id;
    uint8_t nonce[VK_GCM_NONCE_LEN];
    uint32_t cipher_len;
} vk_entries_prefix_t;

typedef struct {
    uint32_t id;
    char title[VK_MAX_TITLE_LEN];
    char user[VK_MAX_USER_LEN];
    char pass[VK_MAX_PASS_LEN];
    char domain[VK_MAX_DOMAIN_LEN];
    char pkg[VK_MAX_PKG_LEN];
    char tag[VK_MAX_TAG_LEN];
    bool pinned;
    char totp_secret[VK_MAX_TOTP_B32_LEN];
    uint8_t totp_digits;
    uint16_t totp_period;
} vk_entry_full_t;

/* Sensitive unlocked VEK strictly resides in internal SRAM */
static uint8_t s_vek[VK_VEK_LEN];
static vk_lock_state_t s_lock_state = VK_LOCK_STATE_UNINIT;
static bool s_session_unlocked[VK_TRANSPORT_COUNT];
static int s_export_owner = -1;
static int s_import_owner = -1;
static uint32_t s_entry_count = 0;
static uint32_t s_fail_count = 0;
static int64_t s_blocked_until_us = 0;

static SemaphoreHandle_t s_mutex = NULL;
static esp_timer_handle_t s_autolock_timer = NULL;

/* PSRAM staging buffers for encrypted vault backup export/import */
static uint8_t *s_export_buf = NULL;
static uint32_t s_export_len = 0;

static uint8_t *s_import_buf = NULL;
static uint32_t s_import_total_size = 0;
static uint32_t s_import_received = 0;
static uint8_t s_import_expected_sha256[32];
static bool s_import_complete = false;

static void *vk_alloc_staging(size_t size)
{
    void *ptr = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!ptr) {
        ptr = heap_caps_malloc(size, MALLOC_CAP_8BIT);
    }
    return ptr;
}

static bool vk_is_valid_transport(vk_transport_id_t transport)
{
    return transport >= 0 && transport < VK_TRANSPORT_COUNT;
}

static bool vk_any_session_unlocked_locked(void)
{
    for (int i = 0; i < VK_TRANSPORT_COUNT; i++) {
        if (s_session_unlocked[i]) {
            return true;
        }
    }
    return false;
}

static bool vk_session_has_access_locked(vk_transport_id_t transport)
{
    return s_lock_state == VK_LOCK_STATE_UNLOCKED
        && vk_is_valid_transport(transport)
        && s_session_unlocked[transport];
}

static void vk_free_export_buf(void)
{
    if (s_export_buf) {
        free(s_export_buf);
        s_export_buf = NULL;
    }
    s_export_len = 0;
    s_export_owner = -1;
}

static void vk_free_import_buf(void)
{
    if (s_import_buf) {
        free(s_import_buf);
        s_import_buf = NULL;
    }
    s_import_complete = false;
    s_import_total_size = 0;
    s_import_received = 0;
    s_import_owner = -1;
    vk_crypto_zeroize(s_import_expected_sha256, sizeof(s_import_expected_sha256));
}

static void vk_lock_all_locked(void)
{
    vk_crypto_zeroize(s_vek, sizeof(s_vek));
    memset(s_session_unlocked, 0, sizeof(s_session_unlocked));
    vk_fido_store_on_vault_locked();
    vk_free_export_buf();
    vk_free_import_buf();
    if (s_autolock_timer) {
        esp_timer_stop(s_autolock_timer);
    }
    if (s_lock_state == VK_LOCK_STATE_UNLOCKED) {
        s_lock_state = VK_LOCK_STATE_LOCKED;
    }
}

static bool vk_try_lock_all_locked(vk_lock_state_t *out_state)
{
    if (!vk_fido_store_try_lock()) {
        return false;
    }
    vk_crypto_zeroize(s_vek, sizeof(s_vek));
    memset(s_session_unlocked, 0, sizeof(s_session_unlocked));
    vk_free_export_buf();
    vk_free_import_buf();
    if (s_autolock_timer) {
        esp_timer_stop(s_autolock_timer);
    }
    if (s_lock_state == VK_LOCK_STATE_UNLOCKED) {
        s_lock_state = VK_LOCK_STATE_LOCKED;
    }
    if (out_state) {
        *out_state = s_lock_state;
    }
    return true;
}

static uint32_t vk_delay_sec_for_fails(uint32_t fails)
{
    if (fails <= 3) {
        return 0;
    }
    if (fails == 4) {
        return 5;
    }
    if (fails == 5) {
        return 15;
    }
    return 60;
}

static esp_err_t vk_nvs_load_fail_count(uint32_t *out_count)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    uint32_t val = 0;
    err = nvs_get_u32(h, VK_NVS_KEY_FAIL_CNT, &val);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        val = 0;
        err = ESP_OK;
    }
    nvs_close(h);
    *out_count = val;
    return err;
}

static esp_err_t vk_nvs_save_fail_count(uint32_t count)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open(VK_NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_u32(h, VK_NVS_KEY_FAIL_CNT, count);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

static bool vk_file_exists(const char *path)
{
    struct stat st;
    return (stat(path, &st) == 0);
}

static esp_err_t vk_read_file_all(const char *path, uint8_t **out_buf, size_t *out_len, bool use_psram)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        return ESP_ERR_NOT_FOUND;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return ESP_FAIL;
    }
    long fsize = ftell(f);
    if (fsize < 0 || fsize > VK_MAX_BACKUP_SIZE) {
        fclose(f);
        return ESP_ERR_INVALID_SIZE;
    }
    rewind(f);

    uint8_t *buf = use_psram ? vk_alloc_staging((size_t)fsize + 1) : malloc((size_t)fsize + 1);
    if (!buf) {
        fclose(f);
        return ESP_ERR_NO_MEM;
    }

    size_t n = (fsize > 0) ? fread(buf, 1, (size_t)fsize, f) : 0;
    fclose(f);
    if (n != (size_t)fsize) {
        free(buf);
        return ESP_FAIL;
    }
    buf[n] = '\0';
    *out_buf = buf;
    *out_len = n;
    return ESP_OK;
}

static esp_err_t vk_write_file_atomic(const char *tmp_path, const char *dst_path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(tmp_path, "wb");
    if (!f) {
        return ESP_FAIL;
    }
    size_t written = (len > 0) ? fwrite(data, 1, len, f) : 0;
    if (written != len || fflush(f) != 0 || fsync(fileno(f)) != 0) {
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

static void vk_reset_autolock_timer_locked(void)
{
    if (!s_autolock_timer) {
        return;
    }
    esp_timer_stop(s_autolock_timer);
    if (s_lock_state == VK_LOCK_STATE_UNLOCKED) {
        uint64_t us = (uint64_t)VK_AUTO_LOCK_TIMEOUT_SEC * 1000000ULL;
        esp_timer_start_once(s_autolock_timer, us);
    }
}

#define VK_AUTOLOCK_RETRY_US    (200ULL * 1000ULL)

static void vk_autolock_cb(void *arg)
{
    (void)arg;
    if (!s_mutex || xSemaphoreTake(s_mutex, 0) != pdTRUE) {
        if (s_autolock_timer && !esp_timer_is_active(s_autolock_timer)) {
            esp_timer_start_once(s_autolock_timer, VK_AUTOLOCK_RETRY_US);
        }
        return;
    }

    vk_lock_state_t state = s_lock_state;
    bool locked = vk_try_lock_all_locked(&state);
    xSemaphoreGive(s_mutex);

    if (!locked) {
        if (s_autolock_timer && !esp_timer_is_active(s_autolock_timer)) {
            esp_timer_start_once(s_autolock_timer, VK_AUTOLOCK_RETRY_US);
        }
        return;
    }

    ESP_LOGI(TAG, "Auto-lock timer expired; zeroizing VEK");
    vk_cmd_notify_lock_state(state);
}

static esp_err_t vk_load_header(vk_vault_header_t *out_hdr)
{
    FILE *f = fopen(VK_HDR_PATH, "rb");
    if (!f) {
        return ESP_ERR_NOT_FOUND;
    }
    size_t n = fread(out_hdr, 1, sizeof(*out_hdr), f);
    fclose(f);
    if (n != sizeof(*out_hdr)) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (memcmp(out_hdr->magic, VK_HDR_MAGIC, 4) != 0 || out_hdr->version != VK_FORMAT_VERSION ||
        out_hdr->kdf_iterations < VK_KDF_ITERS_MIN || out_hdr->kdf_iterations > VK_KDF_ITERS_MAX) {
        return ESP_ERR_INVALID_RESPONSE;
    }
    return ESP_OK;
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

static esp_err_t vk_load_entries_locked(vk_entry_full_t **out_arr, size_t *out_count, uint32_t *out_next_id)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    esp_err_t err = vk_read_file_all(VK_ENT_PATH, &raw, &raw_len, true);
    if (err != ESP_OK) {
        return err;
    }

    if (raw_len < sizeof(vk_entries_prefix_t) + VK_GCM_TAG_LEN) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_INVALID_SIZE;
    }

    vk_entries_prefix_t pfx;
    memcpy(&pfx, raw, sizeof(pfx));
    if (memcmp(pfx.magic, VK_ENT_MAGIC, 4) != 0 || pfx.version != VK_FORMAT_VERSION) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_INVALID_RESPONSE;
    }
    if (sizeof(pfx) + (size_t)pfx.cipher_len + VK_GCM_TAG_LEN != raw_len) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_INVALID_SIZE;
    }

    uint8_t *plain = vk_alloc_staging(pfx.cipher_len + 1);
    if (!plain) {
        vk_crypto_zeroize(raw, raw_len);
        free(raw);
        return ESP_ERR_NO_MEM;
    }

    const uint8_t *cipher = raw + sizeof(pfx);
    const uint8_t *tag = cipher + pfx.cipher_len;
    err = vk_crypto_gcm_decrypt(
        s_vek, pfx.nonce,
        raw, 12, /* AAD = magic + version + next_id */
        cipher, pfx.cipher_len,
        tag, plain
    );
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
    if (count < 0 || count > VK_MAX_ENTRIES) {
        cjson_zeroize_and_delete(root);
        return ESP_ERR_INVALID_SIZE;
    }

    vk_entry_full_t *arr = NULL;
    if (count > 0) {
        arr = vk_alloc_staging((size_t)count * sizeof(vk_entry_full_t));
        if (!arr) {
            cjson_zeroize_and_delete(root);
            return ESP_ERR_NO_MEM;
        }
        memset(arr, 0, (size_t)count * sizeof(vk_entry_full_t));
    }

    for (int i = 0; i < count; i++) {
        cJSON *item = cJSON_GetArrayItem(root, i);
        if (!cJSON_IsObject(item)) {
            continue;
        }
        cJSON *jid = cJSON_GetObjectItem(item, "id");
        cJSON *jtitle = cJSON_GetObjectItem(item, "title");
        cJSON *juser = cJSON_GetObjectItem(item, "user");
        cJSON *jpass = cJSON_GetObjectItem(item, "pass");
        cJSON *jdomain = cJSON_GetObjectItem(item, "domain");
        cJSON *jpkg = cJSON_GetObjectItem(item, "pkg");
        cJSON *jtag = cJSON_GetObjectItem(item, "tag");
        cJSON *jpinned = cJSON_GetObjectItem(item, "pinned");
        cJSON *jtotp = cJSON_GetObjectItem(item, "totp");
        cJSON *jdigits = cJSON_GetObjectItem(item, "digits");
        cJSON *jperiod = cJSON_GetObjectItem(item, "period");

        arr[i].id = cJSON_IsNumber(jid) ? (uint32_t)jid->valuedouble : 0;
        if (cJSON_IsString(jtitle))  snprintf(arr[i].title, sizeof(arr[i].title), "%s", jtitle->valuestring);
        if (cJSON_IsString(juser))   snprintf(arr[i].user, sizeof(arr[i].user), "%s", juser->valuestring);
        if (cJSON_IsString(jpass))   snprintf(arr[i].pass, sizeof(arr[i].pass), "%s", jpass->valuestring);
        if (cJSON_IsString(jdomain)) snprintf(arr[i].domain, sizeof(arr[i].domain), "%s", jdomain->valuestring);
        if (cJSON_IsString(jpkg))    snprintf(arr[i].pkg, sizeof(arr[i].pkg), "%s", jpkg->valuestring);
        if (cJSON_IsString(jtag))    snprintf(arr[i].tag, sizeof(arr[i].tag), "%s", jtag->valuestring);
        arr[i].pinned = cJSON_IsBool(jpinned) ? cJSON_IsTrue(jpinned) : false;
        if (cJSON_IsString(jtotp))   snprintf(arr[i].totp_secret, sizeof(arr[i].totp_secret), "%s", jtotp->valuestring);
        arr[i].totp_digits = cJSON_IsNumber(jdigits) ? (uint8_t)jdigits->valueint : 6;
        arr[i].totp_period = cJSON_IsNumber(jperiod) ? (uint16_t)jperiod->valueint : 30;
    }

    cjson_zeroize_and_delete(root);
    *out_arr = arr;
    *out_count = (size_t)count;
    *out_next_id = pfx.next_id;
    s_entry_count = (uint32_t)count;
    return ESP_OK;
}

static esp_err_t vk_save_entries_locked(const vk_entry_full_t *arr, size_t count, uint32_t next_id)
{
    cJSON *root = cJSON_CreateArray();
    if (!root) {
        return ESP_ERR_NO_MEM;
    }

    for (size_t i = 0; i < count; i++) {
        cJSON *item = cJSON_CreateObject();
        if (!item) {
            cjson_zeroize_and_delete(root);
            return ESP_ERR_NO_MEM;
        }
        cJSON_AddNumberToObject(item, "id", (double)arr[i].id);
        cJSON_AddStringToObject(item, "title", arr[i].title);
        cJSON_AddStringToObject(item, "user", arr[i].user);
        cJSON_AddStringToObject(item, "pass", arr[i].pass);
        cJSON_AddStringToObject(item, "domain", arr[i].domain);
        cJSON_AddStringToObject(item, "pkg", arr[i].pkg);
        cJSON_AddStringToObject(item, "tag", arr[i].tag);
        cJSON_AddBoolToObject(item, "pinned", arr[i].pinned);
        cJSON_AddStringToObject(item, "totp", arr[i].totp_secret);
        cJSON_AddNumberToObject(item, "digits", arr[i].totp_digits);
        cJSON_AddNumberToObject(item, "period", arr[i].totp_period);
        cJSON_AddItemToArray(root, item);
    }

    char *json_str = cJSON_PrintUnformatted(root);
    cjson_zeroize_and_delete(root);
    if (!json_str) {
        return ESP_ERR_NO_MEM;
    }

    size_t plain_len = strlen(json_str);
    vk_entries_prefix_t pfx = {0};
    memcpy(pfx.magic, VK_ENT_MAGIC, 4);
    pfx.version = VK_FORMAT_VERSION;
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

    esp_err_t err = vk_crypto_gcm_encrypt(
        s_vek, pfx.nonce,
        blob, 12,
        (const uint8_t *)json_str, plain_len,
        cipher, tag
    );
    vk_crypto_zeroize(json_str, plain_len);
    cJSON_free(json_str);

    if (err == ESP_OK) {
        err = vk_write_file_atomic(VK_ENT_TMP_PATH, VK_ENT_PATH, blob, total_len);
    }
    free(blob);
    if (err == ESP_OK) {
        s_entry_count = (uint32_t)count;
    }
    return err;
}

static void vk_free_entries_array(vk_entry_full_t *arr, size_t count)
{
    if (arr) {
        vk_crypto_zeroize(arr, count * sizeof(vk_entry_full_t));
        free(arr);
    }
}

esp_err_t vk_storage_init(void)
{
    s_mutex = xSemaphoreCreateMutex();
    if (!s_mutex) {
        return ESP_ERR_NO_MEM;
    }

    esp_timer_create_args_t timer_args = {
        .callback = vk_autolock_cb,
        .name = "vk_autolock",
    };
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &s_autolock_timer));

    esp_vfs_littlefs_conf_t lfs_conf = {
        .base_path = VK_LFS_MOUNT_PATH,
        .partition_label = VK_LFS_PART_LABEL,
        .format_if_mount_failed = true,
        .dont_mount = false,
    };
    ESP_ERROR_CHECK(esp_vfs_littlefs_register(&lfs_conf));

    size_t total = 0, used = 0;
    if (esp_littlefs_info(VK_LFS_PART_LABEL, &total, &used) == ESP_OK) {
        ESP_LOGI(TAG, "LittleFS mounted: total=%u bytes, used=%u bytes", (unsigned)total, (unsigned)used);
    }

    ESP_ERROR_CHECK(vk_nvs_load_fail_count(&s_fail_count));
    uint32_t boot_delay = vk_delay_sec_for_fails(s_fail_count);
    if (boot_delay > 0) {
        s_blocked_until_us = esp_timer_get_time() + (int64_t)boot_delay * 1000000LL;
        ESP_LOGW(TAG, "Persisted fail_count=%u -> enforcing %us startup cooldown",
                 (unsigned)s_fail_count, (unsigned)boot_delay);
    }

    vk_vault_header_t hdr;
    if (vk_load_header(&hdr) == ESP_OK && vk_file_exists(VK_ENT_PATH)) {
        s_lock_state = VK_LOCK_STATE_LOCKED;
    } else {
        s_lock_state = VK_LOCK_STATE_UNINIT;
    }
    vk_crypto_zeroize(&hdr, sizeof(hdr));
    ESP_LOGI(TAG, "Vault state initialized: %d", (int)s_lock_state);
    return ESP_OK;
}

vk_lock_state_t vk_storage_get_lock_state(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_lock_state_t st = s_lock_state;
    xSemaphoreGive(s_mutex);
    return st;
}

vk_lock_state_t vk_storage_get_lock_state_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_lock_state_t st = s_lock_state;
    if (st == VK_LOCK_STATE_UNLOCKED && (!vk_is_valid_transport(transport) || !s_session_unlocked[transport])) {
        st = VK_LOCK_STATE_LOCKED;
    }
    xSemaphoreGive(s_mutex);
    return st;
}

bool vk_storage_is_unlocked_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool ok = vk_session_has_access_locked(transport);
    xSemaphoreGive(s_mutex);
    return ok;
}

size_t vk_storage_free_bytes(void)
{
    size_t total = 0, used = 0;
    if (esp_littlefs_info(VK_LFS_PART_LABEL, &total, &used) != ESP_OK) {
        return SIZE_MAX;
    }
    return total > used ? total - used : 0;
}

bool vk_storage_copy_vek_if_unlocked(uint8_t out_vek[VK_VEK_LEN])
{
    if (!out_vek) return false;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    bool ok = (s_lock_state == VK_LOCK_STATE_UNLOCKED);
    if (ok) {
        memcpy(out_vek, s_vek, VK_VEK_LEN);
    }
    xSemaphoreGive(s_mutex);
    return ok;
}

uint32_t vk_storage_get_entry_count(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint32_t cnt = s_entry_count;
    xSemaphoreGive(s_mutex);
    return cnt;
}

uint32_t vk_storage_get_entry_count_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    uint32_t cnt = vk_session_has_access_locked(transport) ? s_entry_count : 0;
    xSemaphoreGive(s_mutex);
    return cnt;
}

void vk_storage_touch_activity(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
}

vk_status_t vk_storage_init_vault(vk_transport_id_t transport, const char *password)
{
    if (!vk_is_valid_transport(transport) || !password || strlen(password) == 0) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_lock_state != VK_LOCK_STATE_UNINIT) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    vk_vault_header_t hdr = {0};
    memcpy(hdr.magic, VK_HDR_MAGIC, 4);
    hdr.version = VK_FORMAT_VERSION;
    hdr.kdf_iterations = VK_KDF_ITERATIONS;
    vk_crypto_random(hdr.salt, sizeof(hdr.salt));
    vk_crypto_random(hdr.nonce, sizeof(hdr.nonce));

    uint8_t kek[32];
    int64_t kdf_start_us = esp_timer_get_time();
    esp_err_t err = vk_crypto_pbkdf2_sha256(
        password, strlen(password),
        hdr.salt, sizeof(hdr.salt),
        hdr.kdf_iterations,
        kek, sizeof(kek)
    );
    ESP_LOGI(TAG, "Init PBKDF2-HMAC-SHA256 (%u iters) completed in %lld ms",
             (unsigned)hdr.kdf_iterations,
             (long long)((esp_timer_get_time() - kdf_start_us) / 1000LL));
    if (err != ESP_OK) {
        vk_crypto_zeroize(kek, sizeof(kek));
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_crypto_random(s_vek, sizeof(s_vek));
    err = vk_crypto_gcm_encrypt(
        kek, hdr.nonce,
        (const uint8_t *)hdr.magic, 12,
        s_vek, sizeof(s_vek),
        hdr.wrapped_vek, hdr.gcm_tag
    );
    vk_crypto_zeroize(kek, sizeof(kek));

    if (err == ESP_OK) {
        err = vk_write_file_atomic(VK_HDR_TMP_PATH, VK_HDR_PATH, (const uint8_t *)&hdr, sizeof(hdr));
    }
    vk_crypto_zeroize(&hdr, sizeof(hdr));

    if (err == ESP_OK) {
        err = vk_save_entries_locked(NULL, 0, 1);
    }

    if (err != ESP_OK) {
        vk_crypto_zeroize(s_vek, sizeof(s_vek));
        s_lock_state = VK_LOCK_STATE_UNINIT;
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    s_fail_count = 0;
    s_blocked_until_us = 0;
    vk_nvs_save_fail_count(0);
    memset(s_session_unlocked, 0, sizeof(s_session_unlocked));
    s_session_unlocked[transport] = true;
    s_lock_state = VK_LOCK_STATE_UNLOCKED;
    vk_fido_store_on_vault_unlocked(s_vek);
    vk_reset_autolock_timer_locked();

    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_unlock(vk_transport_id_t transport, const char *password, uint32_t *out_retry_after_sec)
{
    if (out_retry_after_sec) {
        *out_retry_after_sec = 0;
    }
    if (!vk_is_valid_transport(transport) || !password) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    int64_t unlock_start_us = esp_timer_get_time();
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_lock_state == VK_LOCK_STATE_UNINIT) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    int64_t now_us = esp_timer_get_time();
    if (now_us < s_blocked_until_us) {
        uint32_t rem = (uint32_t)((s_blocked_until_us - now_us + 999999LL) / 1000000LL);
        if (out_retry_after_sec) {
            *out_retry_after_sec = rem;
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_RATE_LIMIT;
    }

    vk_vault_header_t hdr;
    if (vk_load_header(&hdr) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    /* Persist incremented fail counter BEFORE checking password (PROTOCOL.md Section 3.2) */
    uint32_t next_fail = (s_fail_count < UINT32_MAX) ? (s_fail_count + 1) : UINT32_MAX;
    s_fail_count = next_fail;
    if (vk_nvs_save_fail_count(next_fail) != ESP_OK) {
        vk_crypto_zeroize(&hdr, sizeof(hdr));
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t kek[32];
    uint8_t candidate_vek[VK_VEK_LEN];
    int64_t kdf_start_us = esp_timer_get_time();
    esp_err_t err = vk_crypto_pbkdf2_sha256(
        password, strlen(password),
        hdr.salt, sizeof(hdr.salt),
        hdr.kdf_iterations,
        kek, sizeof(kek)
    );
    int64_t kdf_ms = (esp_timer_get_time() - kdf_start_us) / 1000LL;
    uint32_t kdf_iters = hdr.kdf_iterations;
    if (err == ESP_OK) {
        err = vk_crypto_gcm_decrypt(
            kek, hdr.nonce,
            (const uint8_t *)hdr.magic, 12,
            hdr.wrapped_vek, sizeof(hdr.wrapped_vek),
            hdr.gcm_tag,
            candidate_vek
        );
    }
    vk_crypto_zeroize(kek, sizeof(kek));
    vk_crypto_zeroize(&hdr, sizeof(hdr));

    if (err != ESP_OK) {
        vk_crypto_zeroize(candidate_vek, sizeof(candidate_vek));
        uint32_t delay = vk_delay_sec_for_fails(s_fail_count);
        s_blocked_until_us = (delay > 0) ? (esp_timer_get_time() + (int64_t)delay * 1000000LL) : 0;
        if (out_retry_after_sec) {
            *out_retry_after_sec = delay;
        }
        ESP_LOGW(TAG, "Unlock failed (transport=%d, kdf=%lld ms, fails=%u, delay=%us)",
                 (int)transport, (long long)kdf_ms, (unsigned)s_fail_count, (unsigned)delay);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_PASS;
    }

    memcpy(s_vek, candidate_vek, VK_VEK_LEN);
    vk_crypto_zeroize(candidate_vek, sizeof(candidate_vek));

    vk_free_import_buf(); /* Drop any pending import once the owner unlocks */
    s_fail_count = 0;
    s_blocked_until_us = 0;
    vk_nvs_save_fail_count(0);
    s_session_unlocked[transport] = true;
    s_lock_state = VK_LOCK_STATE_UNLOCKED;
    vk_fido_store_on_vault_unlocked(s_vek);

    /* Populate entry count cache cleanly */
    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) == ESP_OK) {
        vk_free_entries_array(arr, cnt);
    }
    vk_reset_autolock_timer_locked();

    ESP_LOGI(TAG, "Unlock succeeded on transport=%d (PBKDF2 %u iters: %lld ms, total: %lld ms)",
             (int)transport, (unsigned)kdf_iters, (long long)kdf_ms,
             (long long)((esp_timer_get_time() - unlock_start_us) / 1000LL));
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_lock_for(vk_transport_id_t transport)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_lock_state == VK_LOCK_STATE_UNLOCKED) {
        if (!vk_session_has_access_locked(transport)) {
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_LOCKED;
        }
        vk_lock_all_locked();
    }
    /* No-op when already LOCKED/UNINIT so a PIN-unlocked USB FIDO_KEY stays intact */
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_change_master_password(vk_transport_id_t transport,
                                              const char *current_password,
                                              const char *new_password,
                                              uint32_t *out_retry_after_sec)
{
    if (out_retry_after_sec) {
        *out_retry_after_sec = 0;
    }
    if (!current_password || !new_password || strlen(new_password) < 8) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    int64_t now_us = esp_timer_get_time();
    if (now_us < s_blocked_until_us) {
        uint32_t rem = (uint32_t)((s_blocked_until_us - now_us + 999999LL) / 1000000LL);
        if (out_retry_after_sec) {
            *out_retry_after_sec = rem;
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_RATE_LIMIT;
    }

    vk_vault_header_t hdr;
    if (vk_load_header(&hdr) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    /* Persist incremented fail counter BEFORE verifying current password */
    uint32_t next_fail = (s_fail_count < UINT32_MAX) ? (s_fail_count + 1) : UINT32_MAX;
    s_fail_count = next_fail;
    if (vk_nvs_save_fail_count(next_fail) != ESP_OK) {
        vk_crypto_zeroize(&hdr, sizeof(hdr));
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t old_kek[32];
    uint8_t check_vek[VK_VEK_LEN];
    esp_err_t err = vk_crypto_pbkdf2_sha256(
        current_password, strlen(current_password),
        hdr.salt, sizeof(hdr.salt),
        hdr.kdf_iterations,
        old_kek, sizeof(old_kek)
    );
    if (err == ESP_OK) {
        err = vk_crypto_gcm_decrypt(
            old_kek, hdr.nonce,
            (const uint8_t *)hdr.magic, 12,
            hdr.wrapped_vek, sizeof(hdr.wrapped_vek),
            hdr.gcm_tag,
            check_vek
        );
    }
    vk_crypto_zeroize(old_kek, sizeof(old_kek));
    vk_crypto_zeroize(&hdr, sizeof(hdr));

    if (err != ESP_OK || !vk_crypto_ct_equal(check_vek, s_vek, VK_VEK_LEN)) {
        vk_crypto_zeroize(check_vek, sizeof(check_vek));
        uint32_t delay = vk_delay_sec_for_fails(s_fail_count);
        s_blocked_until_us = (delay > 0) ? (esp_timer_get_time() + (int64_t)delay * 1000000LL) : 0;
        if (out_retry_after_sec) {
            *out_retry_after_sec = delay;
        }
        ESP_LOGW(TAG, "Master password change denied (fails=%u, delay=%us)",
                 (unsigned)s_fail_count, (unsigned)delay);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_PASS;
    }
    vk_crypto_zeroize(check_vek, sizeof(check_vek));

    /* Re-wrap existing in-RAM VEK with a fresh random 16-byte salt & nonce (entries/passkeys untouched) */
    vk_vault_header_t new_hdr = {0};
    memcpy(new_hdr.magic, VK_HDR_MAGIC, 4);
    new_hdr.version = VK_FORMAT_VERSION;
    new_hdr.kdf_iterations = VK_KDF_ITERATIONS;
    vk_crypto_random(new_hdr.salt, sizeof(new_hdr.salt));
    vk_crypto_random(new_hdr.nonce, sizeof(new_hdr.nonce));

    uint8_t new_kek[32];
    err = vk_crypto_pbkdf2_sha256(
        new_password, strlen(new_password),
        new_hdr.salt, sizeof(new_hdr.salt),
        new_hdr.kdf_iterations,
        new_kek, sizeof(new_kek)
    );
    if (err == ESP_OK) {
        err = vk_crypto_gcm_encrypt(
            new_kek, new_hdr.nonce,
            (const uint8_t *)new_hdr.magic, 12,
            s_vek, sizeof(s_vek),
            new_hdr.wrapped_vek, new_hdr.gcm_tag
        );
    }
    vk_crypto_zeroize(new_kek, sizeof(new_kek));

    if (err == ESP_OK) {
        err = vk_write_file_atomic(VK_HDR_TMP_PATH, VK_HDR_PATH, (const uint8_t *)&new_hdr, sizeof(new_hdr));
    }
    vk_crypto_zeroize(&new_hdr, sizeof(new_hdr));

    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    s_fail_count = 0;
    s_blocked_until_us = 0;
    vk_nvs_save_fail_count(0);
    vk_reset_autolock_timer_locked();
    ESP_LOGI(TAG, "Master password updated atomically (VEK re-wrapped)");
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_verify_master_password(vk_transport_id_t transport,
                                              const char *password,
                                              uint32_t *out_retry_after_sec)
{
    if (out_retry_after_sec) {
        *out_retry_after_sec = 0;
    }
    if (!password || strlen(password) == 0) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    int64_t now_us = esp_timer_get_time();
    if (now_us < s_blocked_until_us) {
        uint32_t rem = (uint32_t)((s_blocked_until_us - now_us + 999999LL) / 1000000LL);
        if (out_retry_after_sec) {
            *out_retry_after_sec = rem;
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_RATE_LIMIT;
    }

    vk_vault_header_t hdr;
    if (vk_load_header(&hdr) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    /* Persist incremented fail counter BEFORE checking password (brute-force protection) */
    uint32_t next_fail = (s_fail_count < UINT32_MAX) ? (s_fail_count + 1) : UINT32_MAX;
    s_fail_count = next_fail;
    if (vk_nvs_save_fail_count(next_fail) != ESP_OK) {
        vk_crypto_zeroize(&hdr, sizeof(hdr));
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t kek[32];
    uint8_t check_vek[VK_VEK_LEN];
    esp_err_t err = vk_crypto_pbkdf2_sha256(
        password, strlen(password),
        hdr.salt, sizeof(hdr.salt),
        hdr.kdf_iterations,
        kek, sizeof(kek)
    );
    if (err == ESP_OK) {
        err = vk_crypto_gcm_decrypt(
            kek, hdr.nonce,
            (const uint8_t *)hdr.magic, 12,
            hdr.wrapped_vek, sizeof(hdr.wrapped_vek),
            hdr.gcm_tag,
            check_vek
        );
    }
    vk_crypto_zeroize(kek, sizeof(kek));
    vk_crypto_zeroize(&hdr, sizeof(hdr));

    if (err != ESP_OK || !vk_crypto_ct_equal(check_vek, s_vek, VK_VEK_LEN)) {
        vk_crypto_zeroize(check_vek, sizeof(check_vek));
        uint32_t delay = vk_delay_sec_for_fails(s_fail_count);
        s_blocked_until_us = (delay > 0) ? (esp_timer_get_time() + (int64_t)delay * 1000000LL) : 0;
        if (out_retry_after_sec) {
            *out_retry_after_sec = delay;
        }
        ESP_LOGW(TAG, "Master password verify denied (fails=%u, delay=%us)",
                 (unsigned)s_fail_count, (unsigned)delay);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_PASS;
    }

    vk_crypto_zeroize(check_vek, sizeof(check_vek));
    s_fail_count = 0;
    s_blocked_until_us = 0;
    vk_nvs_save_fail_count(0);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

void vk_storage_lock(void)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    vk_lock_all_locked();
    xSemaphoreGive(s_mutex);
}

void vk_storage_on_session_closed(vk_transport_id_t transport)
{
    if (!vk_is_valid_transport(transport)) {
        return;
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (s_export_owner == (int)transport) {
        vk_free_export_buf();
    }
    if (s_import_owner == (int)transport) {
        vk_free_import_buf();
    }
    bool was_owner = s_session_unlocked[transport];
    s_session_unlocked[transport] = false;
    if (was_owner && !vk_any_session_unlocked_locked()) {
        ESP_LOGI(TAG, "Owning session closed (transport=%d); locking vault and zeroizing VEK",
                 (int)transport);
        vk_lock_all_locked();
    }
    xSemaphoreGive(s_mutex);
}

vk_status_t vk_storage_list_entries(vk_transport_id_t transport, vk_entry_meta_t *out_list, size_t max_items, size_t *out_count)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    esp_err_t err = vk_load_entries_locked(&arr, &cnt, &next_id);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    size_t copy_cnt = (cnt < max_items) ? cnt : max_items;
    for (size_t i = 0; i < copy_cnt; i++) {
        out_list[i].id = arr[i].id;
        snprintf(out_list[i].title, sizeof(out_list[i].title), "%s", arr[i].title);
        snprintf(out_list[i].user, sizeof(out_list[i].user), "%s", arr[i].user);
        snprintf(out_list[i].domain, sizeof(out_list[i].domain), "%s", arr[i].domain);
        snprintf(out_list[i].pkg, sizeof(out_list[i].pkg), "%s", arr[i].pkg);
        snprintf(out_list[i].tag, sizeof(out_list[i].tag), "%s", arr[i].tag);
        out_list[i].pinned = arr[i].pinned;
        out_list[i].has_totp = (arr[i].totp_secret[0] != '\0');
        out_list[i].totp_digits = arr[i].totp_digits;
        out_list[i].totp_period = arr[i].totp_period;
    }
    *out_count = copy_cnt;

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_get_entry(vk_transport_id_t transport, uint32_t id, vk_entry_public_t *out_entry)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_status_t status = VK_STATUS_ERR_NOT_FOUND;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            memset(out_entry, 0, sizeof(*out_entry));
            out_entry->meta.id = arr[i].id;
            snprintf(out_entry->meta.title, sizeof(out_entry->meta.title), "%s", arr[i].title);
            snprintf(out_entry->meta.user, sizeof(out_entry->meta.user), "%s", arr[i].user);
            snprintf(out_entry->meta.domain, sizeof(out_entry->meta.domain), "%s", arr[i].domain);
            snprintf(out_entry->meta.pkg, sizeof(out_entry->meta.pkg), "%s", arr[i].pkg);
            snprintf(out_entry->meta.tag, sizeof(out_entry->meta.tag), "%s", arr[i].tag);
            out_entry->meta.pinned = arr[i].pinned;
            out_entry->meta.has_totp = (arr[i].totp_secret[0] != '\0');
            out_entry->meta.totp_digits = arr[i].totp_digits;
            out_entry->meta.totp_period = arr[i].totp_period;
            snprintf(out_entry->pass, sizeof(out_entry->pass), "%s", arr[i].pass);
            status = VK_STATUS_OK;
            break;
        }
    }

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return status;
}

vk_status_t vk_storage_upsert_entry(vk_transport_id_t transport, const vk_entry_upsert_t *req, uint32_t *out_id)
{
    if (!req) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (req->has_totp_field && req->totp_secret[0] != '\0' && !vk_totp_validate_base32(req->totp_secret)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint32_t assigned_id = req->id;
    int target_idx = -1;
    if (req->id != 0) {
        for (size_t i = 0; i < cnt; i++) {
            if (arr[i].id == req->id) {
                target_idx = (int)i;
                break;
            }
        }
        if (target_idx < 0) {
            vk_free_entries_array(arr, cnt);
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_NOT_FOUND;
        }
    } else {
        if (cnt >= VK_MAX_ENTRIES) {
            vk_free_entries_array(arr, cnt);
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_STORAGE;
        }
        vk_entry_full_t *expanded = vk_alloc_staging((cnt + 1) * sizeof(vk_entry_full_t));
        if (!expanded) {
            vk_free_entries_array(arr, cnt);
            xSemaphoreGive(s_mutex);
            return VK_STATUS_ERR_STORAGE;
        }
        if (arr && cnt > 0) {
            memcpy(expanded, arr, cnt * sizeof(vk_entry_full_t));
            vk_free_entries_array(arr, cnt);
        }
        arr = expanded;
        memset(&arr[cnt], 0, sizeof(vk_entry_full_t));
        assigned_id = next_id++;
        target_idx = (int)cnt;
        cnt++;
    }

    vk_entry_full_t *dst = &arr[target_idx];
    dst->id = assigned_id;
    snprintf(dst->title, sizeof(dst->title), "%s", req->title);
    snprintf(dst->user, sizeof(dst->user), "%s", req->user);
    snprintf(dst->pass, sizeof(dst->pass), "%s", req->pass);
    snprintf(dst->domain, sizeof(dst->domain), "%s", req->domain);
    snprintf(dst->pkg, sizeof(dst->pkg), "%s", req->pkg);
    if (req->has_tag_field) {
        snprintf(dst->tag, sizeof(dst->tag), "%s", req->tag);
    }
    if (req->has_pinned_field) {
        dst->pinned = req->pinned;
    }
    if (req->has_totp_field) {
        snprintf(dst->totp_secret, sizeof(dst->totp_secret), "%s", req->totp_secret);
    }
    dst->totp_digits = (req->totp_digits == 8) ? 8 : 6;
    dst->totp_period = (req->totp_period > 0) ? req->totp_period : 30;

    esp_err_t err = vk_save_entries_locked(arr, cnt, next_id);
    vk_free_entries_array(arr, cnt);
    if (err != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    if (out_id) {
        *out_id = assigned_id;
    }
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_delete_entry(vk_transport_id_t transport, uint32_t id)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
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
        vk_free_entries_array(arr, cnt);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_NOT_FOUND;
    }

    vk_crypto_zeroize(&arr[found], sizeof(vk_entry_full_t));
    if ((size_t)found < cnt - 1) {
        memmove(&arr[found], &arr[found + 1], (cnt - 1 - (size_t)found) * sizeof(vk_entry_full_t));
    }
    cnt--;
    vk_crypto_zeroize(&arr[cnt], sizeof(arr[cnt]));

    esp_err_t err = vk_save_entries_locked(arr, cnt, next_id);
    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return (err == ESP_OK) ? VK_STATUS_OK : VK_STATUS_ERR_STORAGE;
}

vk_status_t vk_storage_get_totp_code(vk_transport_id_t transport, uint32_t id, char *out_code, size_t code_buf_len, uint32_t *out_remaining_sec)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_status_t status = VK_STATUS_ERR_NOT_FOUND;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            if (arr[i].totp_secret[0] == '\0') {
                status = VK_STATUS_ERR_NOT_FOUND;
            } else {
                status = vk_totp_compute(
                    arr[i].totp_secret,
                    arr[i].totp_digits,
                    arr[i].totp_period,
                    out_code, code_buf_len,
                    out_remaining_sec
                );
            }
            break;
        }
    }

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return status;
}

vk_status_t vk_storage_get_autotype_strings(vk_transport_id_t transport, uint32_t id,
                                            char *out_user, size_t user_len,
                                            char *out_pass, size_t pass_len,
                                            bool *out_has_totp)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_entry_full_t *arr = NULL;
    size_t cnt = 0;
    uint32_t next_id = 1;
    if (vk_load_entries_locked(&arr, &cnt, &next_id) != ESP_OK) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    vk_status_t status = VK_STATUS_ERR_NOT_FOUND;
    for (size_t i = 0; i < cnt; i++) {
        if (arr[i].id == id) {
            if (out_user && user_len > 0) snprintf(out_user, user_len, "%s", arr[i].user);
            if (out_pass && pass_len > 0) snprintf(out_pass, pass_len, "%s", arr[i].pass);
            if (out_has_totp) *out_has_totp = (arr[i].totp_secret[0] != '\0');
            status = VK_STATUS_OK;
            break;
        }
    }

    vk_free_entries_array(arr, cnt);
    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return status;
}

vk_status_t vk_storage_export_begin(vk_transport_id_t transport, uint32_t *out_total_size, char out_sha256_hex[65])
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }

    vk_free_export_buf();

    uint8_t *hdr = NULL, *ent = NULL;
    size_t hdr_len = 0, ent_len = 0;
    if (vk_read_file_all(VK_HDR_PATH, &hdr, &hdr_len, true) != ESP_OK ||
        vk_read_file_all(VK_ENT_PATH, &ent, &ent_len, true) != ESP_OK) {
        if (hdr) free(hdr);
        if (ent) free(ent);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t *fmeta = NULL, *fpk = NULL;
    size_t fmeta_len = 0, fpk_len = 0;
    if (vk_fido_store_read_backup_blobs(&fmeta, &fmeta_len, &fpk, &fpk_len) != ESP_OK) {
        free(hdr);
        free(ent);
        if (fmeta) free(fmeta);
        if (fpk) free(fpk);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    /*
     * Snapshot format:
     * - v1: "VKBK"(4) + ver=1(2) + rsv(2) + hdr_len(4) + hdr + ent_len(4) + ent
     * - v2: v1 + fido_meta_len(4) + fido_meta + passkeys_len(4) + passkeys
     */
    bool use_v2 = (fmeta != NULL && fmeta_len > 0) || (fpk != NULL && fpk_len > 0);
    size_t total = 16 + hdr_len + ent_len + (use_v2 ? (8 + fmeta_len + fpk_len) : 0);
    if (total > VK_MAX_BACKUP_SIZE) {
        free(hdr);
        free(ent);
        if (fmeta) free(fmeta);
        if (fpk) free(fpk);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t *snap = vk_alloc_staging(total);
    if (!snap) {
        free(hdr);
        free(ent);
        if (fmeta) free(fmeta);
        if (fpk) free(fpk);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    memcpy(snap, VK_BAK_MAGIC, 4);
    vk_write_u16_le(snap + 4, use_v2 ? 2u : VK_FORMAT_VERSION);
    vk_write_u16_le(snap + 6, 0);
    vk_write_u32_le(snap + 8, (uint32_t)hdr_len);
    memcpy(snap + 12, hdr, hdr_len);
    vk_write_u32_le(snap + 12 + hdr_len, (uint32_t)ent_len);
    memcpy(snap + 16 + hdr_len, ent, ent_len);
    if (use_v2) {
        size_t pos = 16 + hdr_len + ent_len;
        vk_write_u32_le(snap + pos, (uint32_t)fmeta_len);
        pos += 4;
        if (fmeta && fmeta_len > 0) {
            memcpy(snap + pos, fmeta, fmeta_len);
            pos += fmeta_len;
        }
        vk_write_u32_le(snap + pos, (uint32_t)fpk_len);
        pos += 4;
        if (fpk && fpk_len > 0) {
            memcpy(snap + pos, fpk, fpk_len);
        }
    }

    free(hdr);
    free(ent);
    if (fmeta) free(fmeta);
    if (fpk) free(fpk);

    uint8_t hash[32];
    if (vk_crypto_sha256(snap, total, hash) != ESP_OK) {
        free(snap);
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    for (int i = 0; i < 32; i++) {
        snprintf(&out_sha256_hex[i * 2], 3, "%02x", hash[i]);
    }
    out_sha256_hex[64] = '\0';

    s_export_buf = snap;
    s_export_len = (uint32_t)total;
    s_export_owner = (int)transport;
    *out_total_size = s_export_len;

    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_export_chunk(vk_transport_id_t transport, uint32_t offset, uint8_t *out_buf, size_t max_len, size_t *out_len)
{
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_session_has_access_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    if (!s_export_buf || s_export_owner != (int)transport || offset >= s_export_len) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    uint32_t avail = s_export_len - offset;
    size_t copy_len = (avail < max_len) ? avail : max_len;
    if (copy_len > VK_BACKUP_CHUNK_SIZE) {
        copy_len = VK_BACKUP_CHUNK_SIZE;
    }
    memcpy(out_buf, s_export_buf + offset, copy_len);
    *out_len = copy_len;

    vk_reset_autolock_timer_locked();
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

static bool vk_parse_hex_sha256(const char *hex, uint8_t out[32])
{
    if (!hex || strlen(hex) != 64) {
        return false;
    }
    for (int i = 0; i < 32; i++) {
        unsigned int byte_val = 0;
        char hi = hex[i * 2];
        char lo = hex[i * 2 + 1];
        if (!isxdigit((unsigned char)hi) || !isxdigit((unsigned char)lo)) {
            return false;
        }
        char pair[3] = {hi, lo, '\0'};
        byte_val = (unsigned int)strtoul(pair, NULL, 16);
        out[i] = (uint8_t)byte_val;
    }
    return true;
}

typedef struct {
    uint16_t ver;
    const uint8_t *hdr;
    uint32_t hdr_len;
    const uint8_t *ent;
    uint32_t ent_len;
    const uint8_t *fmeta;
    uint32_t fmeta_len;
    const uint8_t *fpk;
    uint32_t fpk_len;
} vk_backup_t;

static bool vk_parse_backup(const uint8_t *buf, uint32_t total_size, vk_backup_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!buf || total_size < 16u + sizeof(vk_vault_header_t)) {
        return false;
    }

    uint16_t ver = vk_read_u16_le(buf + 4);
    uint32_t hdr_len = vk_read_u32_le(buf + 8);
    if (memcmp(buf, VK_BAK_MAGIC, 4) != 0 || (ver != 1u && ver != 2u) ||
        hdr_len != sizeof(vk_vault_header_t) || total_size < 16u + hdr_len) {
        return false;
    }

    const uint8_t *hdr_ptr = buf + 12;
    uint32_t ent_len = vk_read_u32_le(buf + 12 + hdr_len);
    size_t ent_avail = total_size - 16u - hdr_len;
    if (ent_len > ent_avail ||
        ent_len < sizeof(vk_entries_prefix_t) + VK_GCM_TAG_LEN) {
        return false;
    }
    size_t after_ent = 16u + hdr_len + ent_len;
    const uint8_t *ent_ptr = buf + 16 + hdr_len;

    const uint8_t *fmeta_ptr = NULL;
    uint32_t fmeta_len = 0;
    const uint8_t *fpk_ptr = NULL;
    uint32_t fpk_len = 0;
    if (ver == 1u) {
        if (after_ent != total_size) {
            return false;
        }
    } else {
        if (total_size - after_ent < 8u) {
            return false;
        }
        size_t pos = after_ent;
        fmeta_len = vk_read_u32_le(buf + pos);
        pos += 4;
        if (fmeta_len > (total_size - pos - 4u)) {
            return false;
        }
        fmeta_ptr = (fmeta_len > 0) ? (buf + pos) : NULL;
        pos += fmeta_len;
        fpk_len = vk_read_u32_le(buf + pos);
        pos += 4;
        if (fpk_len != (total_size - pos)) {
            return false;
        }
        fpk_ptr = (fpk_len > 0) ? (buf + pos) : NULL;
    }

    if (memcmp(hdr_ptr, VK_HDR_MAGIC, 4) != 0 || memcmp(ent_ptr, VK_ENT_MAGIC, 4) != 0) {
        return false;
    }

    vk_vault_header_t hdr;
    memcpy(&hdr, hdr_ptr, sizeof(hdr));
    if (hdr.version != VK_FORMAT_VERSION ||
        hdr.kdf_iterations < VK_KDF_ITERS_MIN || hdr.kdf_iterations > VK_KDF_ITERS_MAX) {
        return false;
    }
    if (ver == 2u && (fmeta_ptr || fpk_ptr) &&
        !vk_fido_store_backup_valid(fmeta_ptr, fmeta_len, fpk_ptr, fpk_len)) {
        return false;
    }

    out->ver = ver;
    out->hdr = hdr_ptr;
    out->hdr_len = hdr_len;
    out->ent = ent_ptr;
    out->ent_len = ent_len;
    out->fmeta = fmeta_ptr;
    out->fmeta_len = fmeta_len;
    out->fpk = fpk_ptr;
    out->fpk_len = fpk_len;
    return true;
}

/*
 * Locked vaults cannot be overwritten over BLE. Unlocked vaults accept import only
 * from the owning session. Uninitialized vaults allow either transport; the caller
 * enforces physical BOOT confirmation before commit.
 */
static bool vk_import_allowed_locked(vk_transport_id_t transport)
{
    switch (s_lock_state) {
    case VK_LOCK_STATE_UNLOCKED:
        return vk_session_has_access_locked(transport);
    case VK_LOCK_STATE_LOCKED:
        return transport == VK_TRANSPORT_USB;
    default:
        return true;
    }
}

vk_status_t vk_storage_import_begin(vk_transport_id_t transport, uint32_t total_size, const char *sha256_hex)
{
    uint8_t expected[32];
    if (!vk_is_valid_transport(transport) ||
        total_size < 16 + sizeof(vk_vault_header_t) || total_size > VK_MAX_BACKUP_SIZE ||
        !vk_parse_hex_sha256(sha256_hex, expected)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_import_allowed_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    if (s_import_buf && s_import_owner != (int)transport) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    vk_free_import_buf();

    s_import_buf = vk_alloc_staging(total_size);
    if (!s_import_buf) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    s_import_total_size = total_size;
    s_import_received = 0;
    s_import_owner = (int)transport;
    memcpy(s_import_expected_sha256, expected, 32);

    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_import_chunk(vk_transport_id_t transport, uint32_t offset, const uint8_t *data, size_t data_len, bool *out_completed)
{
    if (out_completed) {
        *out_completed = false;
    }
    if (!vk_is_valid_transport(transport)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_import_allowed_locked(transport)) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    if (!s_import_buf || s_import_complete || s_import_owner != (int)transport) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (!data || data_len == 0 || offset != s_import_received || data_len > s_import_total_size - offset) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    memcpy(s_import_buf + offset, data, data_len);
    s_import_received += (uint32_t)data_len;

    if (s_import_received < s_import_total_size) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_OK;
    }

    /* Final chunk received: verify SHA-256 and structure before caller waits for BOOT confirmation */
    uint8_t actual_sha[32];
    esp_err_t err = vk_crypto_sha256(s_import_buf, s_import_total_size, actual_sha);
    if (err != ESP_OK || !vk_crypto_ct_equal(actual_sha, s_import_expected_sha256, 32)) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    vk_backup_t bak;
    if (!vk_parse_backup(s_import_buf, s_import_total_size, &bak)) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    s_import_complete = true;
    if (out_completed) {
        *out_completed = true;
    }
    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}

vk_status_t vk_storage_import_confirm(vk_transport_id_t transport, bool touched)
{
    if (!vk_is_valid_transport(transport)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    if (!vk_import_allowed_locked(transport)) {
        if (s_import_owner == (int)transport) {
            vk_free_import_buf();
        }
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_LOCKED;
    }
    if (!s_import_buf || !s_import_complete || s_import_owner != (int)transport) {
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (!touched) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_TOUCH_TMO;
    }

    vk_backup_t bak;
    if (!vk_parse_backup(s_import_buf, s_import_total_size, &bak)) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    /* Require space for the largest staged .tmp file (4 KB block rounded) plus LittleFS headroom */
    size_t max_file_len = bak.hdr_len;
    if (bak.ent_len > max_file_len) max_file_len = bak.ent_len;
    if (bak.ver == 2u && bak.fmeta_len > max_file_len) max_file_len = bak.fmeta_len;
    if (bak.ver == 2u && bak.fpk_len > max_file_len) max_file_len = bak.fpk_len;
    size_t need_bytes = (((max_file_len + 4095u) / 4096u) * 4096u) + (16u * 1024u);
    if (vk_storage_free_bytes() < need_bytes) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_NO_SPACE;
    }

    vk_vault_header_t old_hdr;
    bool hdr_changed = (vk_load_header(&old_hdr) != ESP_OK ||
                        memcmp(&old_hdr, bak.hdr, sizeof(old_hdr)) != 0);
    vk_crypto_zeroize(&old_hdr, sizeof(old_hdr));

    if (vk_write_file_atomic(VK_HDR_TMP_PATH, VK_HDR_PATH, bak.hdr, bak.hdr_len) != ESP_OK) {
        vk_free_import_buf();
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    if (vk_write_file_atomic(VK_ENT_TMP_PATH, VK_ENT_PATH, bak.ent, bak.ent_len) != ESP_OK) {
        vk_lock_all_locked();
        s_lock_state = vk_file_exists(VK_HDR_PATH) ? VK_LOCK_STATE_LOCKED : VK_LOCK_STATE_UNINIT;
        xSemaphoreGive(s_mutex);
        return VK_STATUS_ERR_STORAGE;
    }

    if (bak.ver == 2u && (bak.fmeta || bak.fpk)) {
        esp_err_t ferr = vk_fido_store_restore_backup_blobs(bak.fmeta, bak.fmeta_len, bak.fpk, bak.fpk_len);
        if (ferr != ESP_OK) {
            vk_lock_all_locked();
            s_lock_state = vk_file_exists(VK_HDR_PATH) ? VK_LOCK_STATE_LOCKED : VK_LOCK_STATE_UNINIT;
            xSemaphoreGive(s_mutex);
            return (ferr == ESP_ERR_INVALID_RESPONSE) ? VK_STATUS_ERR_BAD_FORMAT : VK_STATUS_ERR_STORAGE;
        }
    } else if (hdr_changed) {
        /* Different vault without FIDO metadata: drop orphaned prior vault PIN/passkeys */
        vk_fido_store_reset();
        vk_ctap2_invalidate_pin_token();
    }

    vk_free_import_buf();
    if (hdr_changed) {
        s_fail_count = 0;
        s_blocked_until_us = 0;
        vk_nvs_save_fail_count(0);
    }
    vk_lock_all_locked();
    s_lock_state = VK_LOCK_STATE_LOCKED;

    xSemaphoreGive(s_mutex);
    return VK_STATUS_OK;
}
