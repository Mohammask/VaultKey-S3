#include "vk_cmd_handler.h"
#include "vk_ble.h"
#include "vk_crypto.h"
#include "vk_ctap2.h"
#include "vk_fido_store.h"
#include "vk_hid_keyboard.h"
#include "vk_storage.h"
#include "vk_totp.h"
#include "vk_usb.h"
#include "vk_ux.h"
#include "vk_x25519.h"
#include "board_config.h"

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *TAG = "vk_cmd";

typedef struct {
    bool connected;
    bool session_ready;
    uint8_t k_c2d[VK_SESSION_KEY_LEN];
    uint8_t k_d2c[VK_SESSION_KEY_LEN];
    uint64_t c2d_counter;
    uint64_t d2c_counter;
    uint8_t last_rx_seq;
    uint8_t *rx_buf; /* PSRAM-backed reassembly buffer (VK_MAX_FRAME_LEN) */
    size_t rx_len;
} vk_session_t;

typedef enum {
    RX_EVT_DATA = 0,
    RX_EVT_STATE = 1,
} vk_rx_evt_type_t;

typedef struct {
    vk_rx_evt_type_t type;
    vk_transport_id_t transport;
    bool connected;
    uint32_t gen;
    uint16_t len;
    uint8_t *data;
} vk_rx_msg_t;

static vk_session_t s_sessions[VK_TRANSPORT_COUNT];
static volatile uint32_t s_conn_gen[VK_TRANSPORT_COUNT];
static volatile bool s_touch_cancel[VK_TRANSPORT_COUNT];
static QueueHandle_t s_rx_queue = NULL;

/* Cap BOOT wait at 10 s so CMD_INIT_VAULT / CMD_IMPORT_CHUNK stay inside the client 15 s timeout */
#define VK_PRESENCE_TIMEOUT_CAP_MS  10000u

typedef struct {
    vk_transport_id_t transport;
    uint32_t gen;
    volatile bool *cancel;
} vk_presence_ctx_t;

static void vk_presence_check_unlocked(void *arg)
{
    vk_presence_ctx_t *ctx = (vk_presence_ctx_t *)arg;
    if (s_conn_gen[ctx->transport] != ctx->gen ||
        !vk_storage_is_unlocked_for(ctx->transport)) {
        *ctx->cancel = true;
    }
}

static bool vk_wait_for_presence_ex(vk_transport_id_t transport, uint32_t gen, bool require_unlocked)
{
    uint32_t wait_ms = (VK_TOUCH_TIMEOUT_MS < VK_PRESENCE_TIMEOUT_CAP_MS)
                       ? VK_TOUCH_TIMEOUT_MS
                       : VK_PRESENCE_TIMEOUT_CAP_MS;
    s_touch_cancel[transport] = false;
    atomic_thread_fence(memory_order_seq_cst);
    if (s_conn_gen[transport] != gen ||
        (require_unlocked && !vk_storage_is_unlocked_for(transport))) {
        return false;
    }
    vk_presence_ctx_t ctx = {
        .transport = transport,
        .gen = gen,
        .cancel = &s_touch_cancel[transport],
    };
    bool touched = vk_ux_wait_for_touch_cancellable(
        wait_ms, false, &s_touch_cancel[transport],
        require_unlocked ? vk_presence_check_unlocked : NULL,
        require_unlocked ? &ctx : NULL
    );
    atomic_thread_fence(memory_order_seq_cst);
    if (s_conn_gen[transport] != gen ||
        (require_unlocked && !vk_storage_is_unlocked_for(transport))) {
        return false;
    }
    return touched;
}

static bool vk_wait_for_presence(vk_transport_id_t transport, uint32_t gen)
{
    return vk_wait_for_presence_ex(transport, gen, false);
}

/* PSRAM-backed scratch buffers used exclusively by the single vk_cmd_task */
static uint8_t *s_plain_rx = NULL;
static uint8_t *s_plain_tx = NULL;
static uint8_t *s_frame_tx = NULL;

static void *vk_alloc_buf(size_t size)
{
    void *p = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) {
        p = heap_caps_malloc(size, MALLOC_CAP_8BIT);
    }
    return p;
}

static void vk_session_reset(vk_transport_id_t transport)
{
    vk_session_t *s = &s_sessions[transport];
    s->session_ready = false;
    vk_crypto_zeroize(s->k_c2d, sizeof(s->k_c2d));
    vk_crypto_zeroize(s->k_d2c, sizeof(s->k_d2c));
    s->c2d_counter = 0;
    s->d2c_counter = 0;
    s->rx_len = 0;
    vk_storage_on_session_closed(transport);
}

static void vk_refresh_led(void)
{
    vk_cmd_notify_lock_state(vk_storage_get_lock_state());
}

static esp_err_t vk_send_frame(vk_transport_id_t transport, bool encrypted,
                               const uint8_t *inner, size_t inner_len)
{
    vk_session_t *s = &s_sessions[transport];
    if (inner_len > VK_MAX_PAYLOAD_LEN - VK_GCM_TAG_LEN) {
        return ESP_ERR_INVALID_SIZE;
    }

    uint16_t outer_len = (uint16_t)inner_len;
    uint8_t flags = VK_FLAG_PLAINTEXT;

    if (encrypted) {
        if (!s->session_ready || s->d2c_counter == UINT64_MAX) {
            return ESP_ERR_INVALID_STATE;
        }
        uint8_t nonce[VK_GCM_NONCE_LEN];
        vk_write_u32_le(nonce, VK_GCM_DIR_D2C);
        vk_write_u64_le(nonce + 4, s->d2c_counter);

        uint8_t *cipher = s_frame_tx + VK_FRAME_HDR_LEN;
        uint8_t *tag = cipher + inner_len;
        esp_err_t err = vk_crypto_gcm_encrypt(
            s->k_d2c, nonce,
            NULL, 0,
            inner, inner_len,
            cipher, tag
        );
        if (err != ESP_OK) {
            return err;
        }
        s->d2c_counter++;
        outer_len = (uint16_t)(inner_len + VK_GCM_TAG_LEN);
        flags = VK_FLAG_ENCRYPTED;
    } else {
        memcpy(s_frame_tx + VK_FRAME_HDR_LEN, inner, inner_len);
    }

    s_frame_tx[0] = VK_FRAME_MAGIC_0;
    s_frame_tx[1] = VK_FRAME_MAGIC_1;
    s_frame_tx[2] = flags;
    s_frame_tx[3] = s->last_rx_seq;
    vk_write_u16_le(&s_frame_tx[4], outer_len);

    size_t total_frame = VK_FRAME_HDR_LEN + (size_t)outer_len;
    esp_err_t tx_err = (transport == VK_TRANSPORT_BLE)
                       ? vk_ble_send(s_frame_tx, total_frame)
                       : vk_usb_vendor_send(s_frame_tx, total_frame);
    if (tx_err != ESP_OK && encrypted) {
        ESP_LOGW(TAG, "Encrypted TX failed on transport %d (err=%d); resetting session to prevent D2C desync",
                 (int)transport, (int)tx_err);
        vk_session_reset(transport);
        vk_refresh_led();
    }
    return tx_err;
}

static void vk_send_json_rsp(vk_transport_id_t transport, bool encrypted,
                             uint8_t opcode, vk_status_t status, const char *json_body)
{
    size_t body_len = json_body ? strlen(json_body) : 0;
    if (2 + body_len > VK_MAX_PAYLOAD_LEN - VK_GCM_TAG_LEN) {
        status = VK_STATUS_ERR_STORAGE;
        body_len = 0;
    }
    s_plain_tx[0] = opcode;
    s_plain_tx[1] = (uint8_t)status;
    if (body_len > 0) {
        memcpy(s_plain_tx + 2, json_body, body_len);
    }
    vk_send_frame(transport, encrypted, s_plain_tx, 2 + body_len);
    vk_crypto_zeroize(s_plain_tx, 2 + body_len);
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

static void vk_send_cjson_rsp(vk_transport_id_t transport, bool encrypted,
                              uint8_t opcode, vk_status_t status, cJSON *obj)
{
    char *s = obj ? cJSON_PrintUnformatted(obj) : NULL;
    vk_send_json_rsp(transport, encrypted, opcode, status, s ? s : "{}");
    if (s) {
        vk_crypto_zeroize(s, strlen(s));
        cJSON_free(s);
    }
}

static uint32_t vk_built_features(void)
{
    uint32_t bits = 0;
    return bits;
}

static void vk_handle_hello(vk_transport_id_t transport, const uint8_t *inner, size_t inner_len)
{
    vk_session_t *s = &s_sessions[transport];
    vk_session_reset(transport);
    s_touch_cancel[transport] = false;
    vk_refresh_led();

    /* Expected: [Opcode=0x01 (1B)] + [Reserved (1B)] + [C_pub (32B)] + [client_nonce (16B)] = 50B */
    if (inner_len != 2 + VK_X25519_KEY_LEN + VK_HELLO_NONCE_LEN) {
        vk_send_json_rsp(transport, false, VK_CMD_HELLO, VK_STATUS_ERR_BAD_FORMAT, NULL);
        return;
    }

    const uint8_t *c_pub = inner + 2;
    const uint8_t *client_nonce = inner + 2 + VK_X25519_KEY_LEN;

    uint8_t d_pub[VK_X25519_KEY_LEN];
    uint8_t d_priv[VK_X25519_KEY_LEN];
    uint8_t shared[VK_X25519_KEY_LEN];
    vk_x25519_keypair(d_pub, d_priv);

    bool ok = vk_x25519_shared_secret(shared, d_priv, c_pub);
    vk_crypto_zeroize(d_priv, sizeof(d_priv));
    if (!ok) {
        vk_send_json_rsp(transport, false, VK_CMD_HELLO, VK_STATUS_ERR_BAD_FORMAT, NULL);
        return;
    }

    uint8_t device_nonce[VK_HELLO_NONCE_LEN];
    vk_crypto_random(device_nonce, sizeof(device_nonce));

    uint8_t salt[VK_HELLO_NONCE_LEN * 2];
    memcpy(salt, client_nonce, VK_HELLO_NONCE_LEN);
    memcpy(salt + VK_HELLO_NONCE_LEN, device_nonce, VK_HELLO_NONCE_LEN);

    uint8_t okm[VK_SESSION_KEY_LEN * 2];
    esp_err_t err = vk_crypto_hkdf_sha256(
        salt, sizeof(salt),
        shared, sizeof(shared),
        (const uint8_t *)VK_SESSION_HKDF_INFO, VK_SESSION_HKDF_INFO_LEN,
        okm, sizeof(okm)
    );
    vk_crypto_zeroize(shared, sizeof(shared));
    vk_crypto_zeroize(salt, sizeof(salt));

    if (err != ESP_OK) {
        vk_crypto_zeroize(okm, sizeof(okm));
        vk_send_json_rsp(transport, false, VK_CMD_HELLO, VK_STATUS_ERR_STORAGE, NULL);
        return;
    }

    memcpy(s->k_c2d, okm, VK_SESSION_KEY_LEN);
    memcpy(s->k_d2c, okm + VK_SESSION_KEY_LEN, VK_SESSION_KEY_LEN);
    vk_crypto_zeroize(okm, sizeof(okm));
    s->c2d_counter = 0;
    s->d2c_counter = 0;
    s->session_ready = true;

    /* RSP_HELLO: [0x01, 0x00, D_pub(32), device_nonce(16), fw_ver(3), lock_state(1), features(4 LE)] = 58B */
    uint8_t rsp[2 + VK_X25519_KEY_LEN + VK_HELLO_NONCE_LEN + 8];
    rsp[0] = VK_CMD_HELLO;
    rsp[1] = VK_STATUS_OK;
    memcpy(rsp + 2, d_pub, VK_X25519_KEY_LEN);
    memcpy(rsp + 2 + VK_X25519_KEY_LEN, device_nonce, VK_HELLO_NONCE_LEN);
    rsp[50] = VK_FW_VER_MAJOR;
    rsp[51] = VK_FW_VER_MINOR;
    rsp[52] = VK_FW_VER_PATCH;
    rsp[53] = (uint8_t)vk_storage_get_lock_state_for(transport);
    vk_write_u32_le(&rsp[54], vk_built_features());

    vk_send_frame(transport, false, rsp, sizeof(rsp));
    vk_refresh_led();
    ESP_LOGI(TAG, "X25519 session established on transport %d", (int)transport);
}

/* Cutting off a password that is too long would save one that does not work */
static bool vk_fits(const cJSON *item, size_t cap)
{
    return !cJSON_IsString(item) || strlen(item->valuestring) < cap;
}

static bool vk_opcode_works_locked(uint8_t opcode)
{
    switch (opcode) {
    case VK_CMD_INIT_VAULT:
    case VK_CMD_UNLOCK:
    case VK_CMD_LOCK:
    case VK_CMD_TIME_SYNC:
    case VK_CMD_IMPORT_BEGIN:
    case VK_CMD_GET_FIDO_STATUS:
        return true;
    default:
        return false;
    }
}

static void vk_dispatch_command(vk_transport_id_t transport, bool was_encrypted,
                                const uint8_t *inner, size_t inner_len)
{
    if (inner_len < 2) {
        return;
    }
    uint8_t opcode = inner[0];
    const uint8_t *body = inner + 2;
    size_t body_len = inner_len - 2;

    /* PROTOCOL.md Section 2: plaintext allowed ONLY for CMD_HELLO and CMD_PING */
    if (!was_encrypted && opcode != VK_CMD_HELLO && opcode != VK_CMD_PING) {
        ESP_LOGW(TAG, "Rejected plaintext opcode 0x%02x", opcode);
        return;
    }

    if (opcode == VK_CMD_HELLO) {
        vk_handle_hello(transport, inner, inner_len);
        return;
    }

    if (opcode == VK_CMD_PING) {
        cJSON *rsp = cJSON_CreateObject();
        cJSON_AddNumberToObject(rsp, "lock_state", (int)vk_storage_get_lock_state_for(transport));
        cJSON_AddBoolToObject(rsp, "time_synced", vk_totp_is_time_synced());
        cJSON_AddNumberToObject(rsp, "entry_count", (double)vk_storage_get_entry_count_for(transport));
        vk_send_cjson_rsp(transport, was_encrypted, VK_CMD_PING, VK_STATUS_OK, rsp);
        cJSON_Delete(rsp);
        return;
    }

    /* Binary raw chunk command (CMD_IMPORT_CHUNK: [offset(4B LE)] || [raw_bytes]) */
    if (opcode == VK_CMD_IMPORT_CHUNK) {
        if (body_len <= 4) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            return;
        }
        uint32_t offset = vk_read_u32_le(body);
        uint32_t gen = s_conn_gen[transport];
        bool completed = false;
        vk_status_t st = vk_storage_import_chunk(transport, offset, body + 4, body_len - 4, &completed);
        if (st == VK_STATUS_OK && completed) {
            bool touched = vk_wait_for_presence(transport, gen);
            if (s_conn_gen[transport] != gen) {
                vk_storage_import_confirm(transport, false);
                vk_refresh_led();
                return;
            }
            st = vk_storage_import_confirm(transport, touched);
            completed = (st == VK_STATUS_OK);
            vk_refresh_led();
        }
        cJSON *rsp = cJSON_CreateObject();
        cJSON_AddBoolToObject(rsp, "completed", completed);
        vk_send_cjson_rsp(transport, true, opcode, st, rsp);
        cJSON_Delete(rsp);
        return;
    }

    /* Reject locked-only and unknown opcodes before parsing untrusted JSON */
    if (!vk_opcode_works_locked(opcode) && !vk_storage_is_unlocked_for(transport)) {
        vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
        return;
    }

    /* Parse JSON body for all remaining commands (empty body treated as "{}") */
    cJSON *req = NULL;
    if (body_len > 0) {
        req = cJSON_ParseWithLength((const char *)body, body_len);
        if (!req) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            return;
        }
    } else {
        req = cJSON_CreateObject();
    }

    switch (opcode) {
    case VK_CMD_INIT_VAULT: {
        cJSON *jpass = cJSON_GetObjectItem(req, "password");
        if (!cJSON_IsString(jpass) || jpass->valuestring[0] == '\0' ||
            vk_storage_get_lock_state() != VK_LOCK_STATE_UNINIT) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        uint32_t gen = s_conn_gen[transport];
        bool touched = vk_wait_for_presence(transport, gen);
        vk_refresh_led();
        if (s_conn_gen[transport] != gen) {
            break;
        }
        if (!touched) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_TOUCH_TMO, NULL);
            break;
        }
        vk_status_t st = vk_storage_init_vault(transport, jpass->valuestring);
        if (st == VK_STATUS_OK && s_conn_gen[transport] != gen) {
            vk_storage_on_session_closed(transport);
            vk_refresh_led();
            break;
        }
        vk_refresh_led();
        vk_send_json_rsp(transport, true, opcode, st, "{}");
        break;
    }

    case VK_CMD_UNLOCK: {
        cJSON *jpass = cJSON_GetObjectItem(req, "password");
        cJSON *jtime = cJSON_GetObjectItem(req, "unix_time");
        if (!cJSON_IsString(jpass)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        uint32_t gen = s_conn_gen[transport];
        uint32_t retry_after = 0;
        vk_status_t st = vk_storage_unlock(transport, jpass->valuestring, &retry_after);
        if (st == VK_STATUS_OK && s_conn_gen[transport] != gen) {
            ESP_LOGW(TAG, "Transport %d disconnected during PBKDF2 unlock; revoking immediately",
                     (int)transport);
            vk_storage_on_session_closed(transport);
            vk_refresh_led();
            break;
        }
        if (st == VK_STATUS_OK && cJSON_IsNumber(jtime) && jtime->valuedouble > 0) {
            vk_totp_set_unix_time((int64_t)jtime->valuedouble);
            vk_fido_store_raise_restored_counters((int64_t)jtime->valuedouble);
        }
        vk_refresh_led();
        if (st == VK_STATUS_OK) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_OK, "{}");
        } else {
            cJSON *rsp = cJSON_CreateObject();
            cJSON_AddNumberToObject(rsp, "retry_after_sec", (double)retry_after);
            vk_send_cjson_rsp(transport, true, opcode, st, rsp);
            cJSON_Delete(rsp);
        }
        break;
    }

    case VK_CMD_LOCK: {
        bool close_session = cJSON_IsTrue(cJSON_GetObjectItem(req, "close_session"));
        vk_status_t st = vk_storage_lock_for(transport);
        vk_refresh_led();
        vk_send_json_rsp(transport, true, opcode, st, "{}");
        if (close_session && st == VK_STATUS_OK) {
            vk_session_reset(transport);
            vk_refresh_led();
        }
        break;
    }

    case VK_CMD_TIME_SYNC: {
        /* Reject cross-transport clock writes while another session holds the unlocked vault */
        if (vk_storage_get_lock_state() == VK_LOCK_STATE_UNLOCKED &&
            !vk_storage_is_unlocked_for(transport)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
            break;
        }
        cJSON *jtime = cJSON_GetObjectItem(req, "unix_time");
        if (!cJSON_IsNumber(jtime) || jtime->valuedouble <= 0) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        vk_totp_set_unix_time((int64_t)jtime->valuedouble);
        if (vk_storage_is_unlocked_for(transport)) {
            vk_fido_store_raise_restored_counters((int64_t)jtime->valuedouble);
        }
        vk_send_json_rsp(transport, true, opcode, VK_STATUS_OK, "{}");
        break;
    }

    case VK_CMD_CHANGE_MASTER_PASSWORD: {
        cJSON *jcur = cJSON_GetObjectItem(req, "current_password");
        cJSON *jnew = cJSON_GetObjectItem(req, "new_password");
        if (!cJSON_IsString(jcur) || !cJSON_IsString(jnew)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        uint32_t retry_after = 0;
        vk_status_t st = vk_storage_change_master_password(
            transport, jcur->valuestring, jnew->valuestring, &retry_after
        );
        if (st == VK_STATUS_OK) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_OK, "{}");
        } else {
            cJSON *rsp = cJSON_CreateObject();
            cJSON_AddNumberToObject(rsp, "retry_after_sec", (double)retry_after);
            vk_send_cjson_rsp(transport, true, opcode, st, rsp);
            cJSON_Delete(rsp);
        }
        break;
    }

    case VK_CMD_LIST_ENTRIES: {
        cJSON *joff = cJSON_GetObjectItem(req, "offset");
        cJSON *jlim = cJSON_GetObjectItem(req, "limit");
        bool paginated = (joff != NULL) || (jlim != NULL);
        size_t offset = (cJSON_IsNumber(joff) && joff->valuedouble > 0) ? (size_t)joff->valuedouble : 0u;
        size_t limit = (cJSON_IsNumber(jlim) && jlim->valuedouble > 0) ? (size_t)jlim->valuedouble : 15u;
        if (limit > 50u) limit = 50u;

        vk_entry_meta_t *list = heap_caps_calloc(VK_MAX_ENTRIES, sizeof(vk_entry_meta_t),
                                                 MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!list) {
            list = calloc(VK_MAX_ENTRIES, sizeof(vk_entry_meta_t));
        }
        if (!list) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_STORAGE, NULL);
            break;
        }
        size_t count = 0;
        vk_status_t st = vk_storage_list_entries(transport, list, VK_MAX_ENTRIES, &count);
        if (st != VK_STATUS_OK) {
            free(list);
            vk_send_json_rsp(transport, true, opcode, st, NULL);
            break;
        }

        cJSON *arr = cJSON_CreateArray();
        const size_t max_json = paginated ? (3800u - 48u) : 3800u;
        size_t running_len = 2; /* "[]" */
        int added = 0;
        for (size_t i = offset; i < count; i++) {
            if (paginated && (size_t)added >= limit) {
                break;
            }
            cJSON *item = cJSON_CreateObject();
            cJSON_AddNumberToObject(item, "id", (double)list[i].id);
            cJSON_AddStringToObject(item, "title", list[i].title);
            cJSON_AddStringToObject(item, "user", list[i].user);
            cJSON_AddStringToObject(item, "domain", list[i].domain);
            cJSON_AddStringToObject(item, "pkg", list[i].pkg);
            if (list[i].tag[0] != '\0') {
                cJSON_AddStringToObject(item, "tag", list[i].tag);
            }
            if (list[i].pinned) {
                cJSON_AddBoolToObject(item, "pinned", true);
            }
            cJSON_AddBoolToObject(item, "has_totp", list[i].has_totp);

            char *item_str = cJSON_PrintUnformatted(item);
            size_t item_len = item_str ? strlen(item_str) : (max_json + 1);
            if (item_str) {
                cJSON_free(item_str);
            }
            size_t extra = item_len + ((added > 0) ? 1u : 0u);
            if (added > 0 && running_len + extra > max_json) {
                cJSON_Delete(item);
                break;
            }
            cJSON_AddItemToArray(arr, item);
            running_len += extra;
            added++;
        }
        free(list);
        bool has_more = (offset + (size_t)added) < count;
        ESP_LOGI(TAG, "CMD_LIST_ENTRIES: off=%u added=%d total=%u more=%d (~%u B)",
                 (unsigned)offset, added, (unsigned)count, has_more ? 1 : 0, (unsigned)running_len);
        if (paginated) {
            cJSON *env = cJSON_CreateObject();
            cJSON_AddItemToObject(env, "entries", arr);
            cJSON_AddNumberToObject(env, "total", (double)count);
            cJSON_AddBoolToObject(env, "has_more", has_more);
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, env);
            cJSON_Delete(env);
        } else {
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, arr);
            cJSON_Delete(arr);
        }
        break;
    }

    case VK_CMD_GET_ENTRY: {
        cJSON *jid = cJSON_GetObjectItem(req, "id");
        if (!cJSON_IsNumber(jid)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        vk_entry_public_t entry;
        vk_status_t st = vk_storage_get_entry(transport, (uint32_t)jid->valuedouble, &entry);
        if (st != VK_STATUS_OK) {
            vk_send_json_rsp(transport, true, opcode, st, NULL);
            break;
        }
        cJSON *rsp = cJSON_CreateObject();
        cJSON_AddNumberToObject(rsp, "id", (double)entry.meta.id);
        cJSON_AddStringToObject(rsp, "title", entry.meta.title);
        cJSON_AddStringToObject(rsp, "user", entry.meta.user);
        cJSON_AddStringToObject(rsp, "pass", entry.pass);
        cJSON_AddStringToObject(rsp, "domain", entry.meta.domain);
        cJSON_AddStringToObject(rsp, "pkg", entry.meta.pkg);
        cJSON_AddStringToObject(rsp, "tag", entry.meta.tag);
        cJSON_AddBoolToObject(rsp, "pinned", entry.meta.pinned);
        cJSON_AddBoolToObject(rsp, "has_totp", entry.meta.has_totp);
        cJSON_AddNumberToObject(rsp, "totp_digits", entry.meta.totp_digits);
        cJSON_AddNumberToObject(rsp, "totp_period", entry.meta.totp_period);
        vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, rsp);
        cjson_zeroize_and_delete(rsp);
        vk_crypto_zeroize(&entry, sizeof(entry));
        break;
    }

    case VK_CMD_UPSERT_ENTRY: {
        vk_entry_upsert_t up = {0};
        cJSON *jid = cJSON_GetObjectItem(req, "id");
        cJSON *jtitle = cJSON_GetObjectItem(req, "title");
        cJSON *juser = cJSON_GetObjectItem(req, "user");
        cJSON *jpass = cJSON_GetObjectItem(req, "pass");
        cJSON *jdomain = cJSON_GetObjectItem(req, "domain");
        cJSON *jpkg = cJSON_GetObjectItem(req, "pkg");
        cJSON *jtag = cJSON_GetObjectItem(req, "tag");
        cJSON *jpinned = cJSON_GetObjectItem(req, "pinned");
        cJSON *jtotp = cJSON_GetObjectItem(req, "totp_secret");
        cJSON *jdig = cJSON_GetObjectItem(req, "totp_digits");
        cJSON *jper = cJSON_GetObjectItem(req, "totp_period");

        if (!vk_fits(jpass, sizeof(up.pass)) || !vk_fits(jtotp, sizeof(up.totp_secret)) ||
            !vk_fits(juser, sizeof(up.user))) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        up.id = cJSON_IsNumber(jid) ? (uint32_t)jid->valuedouble : 0;
        if (cJSON_IsString(jtitle))  snprintf(up.title, sizeof(up.title), "%s", jtitle->valuestring);
        if (cJSON_IsString(juser))   snprintf(up.user, sizeof(up.user), "%s", juser->valuestring);
        if (cJSON_IsString(jpass))   snprintf(up.pass, sizeof(up.pass), "%s", jpass->valuestring);
        if (cJSON_IsString(jdomain)) snprintf(up.domain, sizeof(up.domain), "%s", jdomain->valuestring);
        if (cJSON_IsString(jpkg))    snprintf(up.pkg, sizeof(up.pkg), "%s", jpkg->valuestring);
        if (cJSON_IsString(jtag)) {
            up.has_tag_field = true;
            snprintf(up.tag, sizeof(up.tag), "%s", jtag->valuestring);
        }
        if (cJSON_IsBool(jpinned)) {
            up.has_pinned_field = true;
            up.pinned = cJSON_IsTrue(jpinned);
        }
        if (cJSON_IsString(jtotp)) {
            up.has_totp_field = true;
            snprintf(up.totp_secret, sizeof(up.totp_secret), "%s", jtotp->valuestring);
        }
        up.totp_digits = cJSON_IsNumber(jdig) ? (uint8_t)jdig->valueint : 6;
        up.totp_period = cJSON_IsNumber(jper) ? (uint16_t)jper->valueint : 30;

        uint32_t out_id = 0;
        vk_status_t st = vk_storage_upsert_entry(transport, &up, &out_id);
        vk_crypto_zeroize(&up, sizeof(up));

        if (st == VK_STATUS_OK) {
            cJSON *rsp = cJSON_CreateObject();
            cJSON_AddNumberToObject(rsp, "id", (double)out_id);
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, rsp);
            cJSON_Delete(rsp);
        } else {
            vk_send_json_rsp(transport, true, opcode, st, NULL);
        }
        break;
    }

    case VK_CMD_DELETE_ENTRY: {
        cJSON *jid = cJSON_GetObjectItem(req, "id");
        if (!cJSON_IsNumber(jid)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        vk_status_t st = vk_storage_delete_entry(transport, (uint32_t)jid->valuedouble);
        vk_send_json_rsp(transport, true, opcode, st, "{}");
        break;
    }

    case VK_CMD_GET_TOTP: {
        cJSON *jid = cJSON_GetObjectItem(req, "id");
        if (!cJSON_IsNumber(jid)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        char code[12] = {0};
        uint32_t rem = 0;
        vk_status_t st = vk_storage_get_totp_code(transport, (uint32_t)jid->valuedouble, code, sizeof(code), &rem);
        if (st != VK_STATUS_OK) {
            vk_send_json_rsp(transport, true, opcode, st, NULL);
            break;
        }
        cJSON *rsp = cJSON_CreateObject();
        cJSON_AddStringToObject(rsp, "code", code);
        cJSON_AddNumberToObject(rsp, "remaining_sec", (double)rem);
        vk_crypto_zeroize(code, sizeof(code));
        vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, rsp);
        cjson_zeroize_and_delete(rsp);
        break;
    }

    case VK_CMD_AUTO_TYPE: {
        cJSON *jid = cJSON_GetObjectItem(req, "id");
        cJSON *jmode = cJSON_GetObjectItem(req, "mode");
        cJSON *jtouch = cJSON_GetObjectItem(req, "require_touch");
        cJSON *jwin_alt = cJSON_GetObjectItem(req, "win_alt_mode");
        if (!cJSON_IsNumber(jid) || !cJSON_IsString(jmode)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        uint32_t entry_id = (uint32_t)jid->valuedouble;
        const char *mode = jmode->valuestring;
        /* Instant Auto-Type by default; physical BOOT touch remains available when explicitly requested */
        bool require_touch = cJSON_IsBool(jtouch)
                             ? cJSON_IsTrue(jtouch)
                             : (VK_REQUIRE_TOUCH_AUTOTYPE_DEFAULT != 0);
        bool win_alt_mode = cJSON_IsBool(jwin_alt) ? cJSON_IsTrue(jwin_alt) : false;

        bool mode_user_pass = (strcmp(mode, "user_pass_enter") == 0);
        bool mode_user_only = (strcmp(mode, "user_only") == 0);
        bool mode_pass_only = (strcmp(mode, "pass_only") == 0);
        bool mode_totp_only = (strcmp(mode, "totp_only") == 0);
        if (!mode_user_pass && !mode_user_only && !mode_pass_only && !mode_totp_only) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }

        bool has_totp = false;
        vk_status_t st = vk_storage_get_autotype_strings(transport, entry_id, NULL, 0, NULL, 0, &has_totp);
        if (st != VK_STATUS_OK) {
            vk_send_json_rsp(transport, true, opcode, st, NULL);
            break;
        }

        if (mode_totp_only) {
            if (!has_totp) {
                vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_NOT_FOUND, NULL);
                break;
            }
            if (!vk_totp_is_time_synced()) {
                vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_NO_TIME, NULL);
                break;
            }
        }

        if (!vk_hid_keyboard_is_ready()) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_STORAGE, NULL);
            break;
        }

        uint32_t gen = s_conn_gen[transport];
        if (require_touch) {
            bool touched = vk_wait_for_presence_ex(transport, gen, true);
            vk_refresh_led();
            if (s_conn_gen[transport] != gen) {
                break;
            }
            if (!vk_storage_is_unlocked_for(transport)) {
                vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
                break;
            }
            if (!touched) {
                vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_TOUCH_TMO, NULL);
                break;
            }
        }

        if (s_conn_gen[transport] != gen) {
            break;
        }
        if (!vk_storage_is_unlocked_for(transport)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
            break;
        }

        char user[VK_MAX_USER_LEN] = {0};
        char pass[VK_MAX_PASS_LEN] = {0};
        char code[12] = {0};
        if (mode_totp_only) {
            uint32_t rem = 0;
            st = vk_storage_get_totp_code(transport, entry_id, code, sizeof(code), &rem);
        } else {
            st = vk_storage_get_autotype_strings(transport, entry_id, user, sizeof(user), pass, sizeof(pass), NULL);
        }
        if (st != VK_STATUS_OK || s_conn_gen[transport] != gen) {
            vk_crypto_zeroize(user, sizeof(user));
            vk_crypto_zeroize(pass, sizeof(pass));
            vk_crypto_zeroize(code, sizeof(code));
            if (s_conn_gen[transport] == gen) {
                vk_send_json_rsp(transport, true, opcode, st, NULL);
            }
            break;
        }

        bool typed_ok = false;
        bool toggled_numlock = false;
        if (vk_hid_keyboard_begin_typing(win_alt_mode, &toggled_numlock)) {
            if (mode_user_pass) {
                typed_ok = vk_hid_keyboard_type_ascii_mode(user, win_alt_mode)
                        && vk_hid_keyboard_press_special(VK_HID_KEY_TAB)
                        && vk_hid_keyboard_type_ascii_mode(pass, win_alt_mode)
                        && vk_hid_keyboard_press_special(VK_HID_KEY_ENTER);
            } else if (mode_user_only) {
                typed_ok = vk_hid_keyboard_type_ascii_mode(user, win_alt_mode);
            } else if (mode_pass_only) {
                typed_ok = vk_hid_keyboard_type_ascii_mode(pass, win_alt_mode);
            } else {
                typed_ok = vk_hid_keyboard_type_ascii_mode(code, win_alt_mode);
            }
            vk_hid_keyboard_end_typing(toggled_numlock);
        }

        vk_crypto_zeroize(user, sizeof(user));
        vk_crypto_zeroize(pass, sizeof(pass));
        vk_crypto_zeroize(code, sizeof(code));
        vk_storage_touch_activity();
        vk_send_json_rsp(transport, true, opcode, typed_ok ? VK_STATUS_OK : VK_STATUS_ERR_STORAGE, "{}");
        break;
    }

    case VK_CMD_EXPORT_BEGIN: {
        uint32_t total_size = 0;
        char sha_hex[65] = {0};
        vk_status_t st = vk_storage_export_begin(transport, &total_size, sha_hex);
        if (st != VK_STATUS_OK) {
            vk_send_json_rsp(transport, true, opcode, st, NULL);
            break;
        }
        cJSON *rsp = cJSON_CreateObject();
        cJSON_AddNumberToObject(rsp, "total_size", (double)total_size);
        cJSON_AddNumberToObject(rsp, "chunk_size", VK_BACKUP_CHUNK_SIZE);
        cJSON_AddStringToObject(rsp, "sha256", sha_hex);
        vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, rsp);
        cJSON_Delete(rsp);
        break;
    }

    case VK_CMD_EXPORT_CHUNK: {
        cJSON *joff = cJSON_GetObjectItem(req, "offset");
        if (!cJSON_IsNumber(joff)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        size_t chunk_len = 0;
        vk_status_t st = vk_storage_export_chunk(
            transport,
            (uint32_t)joff->valuedouble,
            s_plain_tx + 2,
            VK_BACKUP_CHUNK_SIZE,
            &chunk_len
        );
        if (st != VK_STATUS_OK) {
            vk_send_json_rsp(transport, true, opcode, st, NULL);
            break;
        }
        /* Raw binary chunk response: [Opcode=0x51, Status=0x00] || [raw_bytes] */
        s_plain_tx[0] = VK_CMD_EXPORT_CHUNK;
        s_plain_tx[1] = VK_STATUS_OK;
        vk_send_frame(transport, true, s_plain_tx, 2 + chunk_len);
        vk_crypto_zeroize(s_plain_tx, 2 + chunk_len);
        break;
    }

    case VK_CMD_IMPORT_BEGIN: {
        cJSON *jsize = cJSON_GetObjectItem(req, "total_size");
        cJSON *jsha = cJSON_GetObjectItem(req, "sha256");
        if (!cJSON_IsNumber(jsize) || !cJSON_IsString(jsha) ||
            jsize->valuedouble < 1.0 || jsize->valuedouble > (double)VK_MAX_BACKUP_SIZE) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        vk_status_t st = vk_storage_import_begin(transport, (uint32_t)jsize->valuedouble, jsha->valuestring);
        vk_send_json_rsp(transport, true, opcode, st, "{}");
        break;
    }

    case VK_CMD_LIST_PASSKEYS: {
        if (!vk_storage_is_unlocked_for(transport)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
            break;
        }
        cJSON *joff = cJSON_GetObjectItem(req, "offset");
        cJSON *jlim = cJSON_GetObjectItem(req, "limit");
        bool paginated = (joff != NULL) || (jlim != NULL);
        size_t offset = (cJSON_IsNumber(joff) && joff->valuedouble > 0) ? (size_t)joff->valuedouble : 0u;
        size_t limit = (cJSON_IsNumber(jlim) && jlim->valuedouble > 0) ? (size_t)jlim->valuedouble : 15u;
        if (limit > 50u) limit = 50u;

        vk_passkey_meta_t *list = heap_caps_calloc(VK_FIDO_MAX_PASSKEYS, sizeof(vk_passkey_meta_t),
                                                   MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!list) {
            list = calloc(VK_FIDO_MAX_PASSKEYS, sizeof(vk_passkey_meta_t));
        }
        if (!list) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_STORAGE, NULL);
            break;
        }
        size_t count = 0;
        vk_status_t st = vk_fido_store_list_meta(list, VK_FIDO_MAX_PASSKEYS, &count);
        if (st != VK_STATUS_OK) {
            free(list);
            vk_send_json_rsp(transport, true, opcode, st, NULL);
            break;
        }
        cJSON *arr = cJSON_CreateArray();
        const size_t max_json = paginated ? (3800u - 48u) : 3800u;
        size_t running_len = 2;
        int added = 0;
        for (size_t i = offset; i < count; i++) {
            if (paginated && (size_t)added >= limit) {
                break;
            }
            cJSON *item = cJSON_CreateObject();
            cJSON_AddNumberToObject(item, "id", (double)list[i].id);
            cJSON_AddStringToObject(item, "rp_id", list[i].rp_id);
            cJSON_AddStringToObject(item, "rp_name", list[i].rp_name);
            cJSON_AddStringToObject(item, "user_name", list[i].user_name);
            cJSON_AddStringToObject(item, "user_display_name", list[i].user_display_name);
            cJSON_AddNumberToObject(item, "sign_count", (double)list[i].sign_count);
            cJSON_AddNumberToObject(item, "created_at", (double)list[i].created_at);

            char *item_str = cJSON_PrintUnformatted(item);
            size_t item_len = item_str ? strlen(item_str) : (max_json + 1);
            if (item_str) cJSON_free(item_str);
            size_t extra = item_len + ((added > 0) ? 1u : 0u);
            if (added > 0 && running_len + extra > max_json) {
                cJSON_Delete(item);
                break;
            }
            cJSON_AddItemToArray(arr, item);
            running_len += extra;
            added++;
        }
        free(list);
        bool has_more = (offset + (size_t)added) < count;
        ESP_LOGI(TAG, "CMD_LIST_PASSKEYS: off=%u added=%d total=%u more=%d",
                 (unsigned)offset, added, (unsigned)count, has_more ? 1 : 0);
        if (paginated) {
            cJSON *env = cJSON_CreateObject();
            cJSON_AddItemToObject(env, "passkeys", arr);
            cJSON_AddNumberToObject(env, "total", (double)count);
            cJSON_AddBoolToObject(env, "has_more", has_more);
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, env);
            cJSON_Delete(env);
        } else {
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, arr);
            cJSON_Delete(arr);
        }
        break;
    }

    case VK_CMD_DELETE_PASSKEY: {
        if (!vk_storage_is_unlocked_for(transport)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
            break;
        }
        cJSON *jid = cJSON_GetObjectItem(req, "id");
        if (!cJSON_IsNumber(jid)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        vk_status_t st = vk_fido_store_delete_by_id((uint32_t)jid->valuedouble);
        vk_send_json_rsp(transport, true, opcode, st, "{}");
        break;
    }

    case VK_CMD_GET_FIDO_STATUS: {
        uint8_t retries = vk_fido_store_get_pin_retries();
        uint8_t max_retries = vk_fido_store_get_pin_max_retries();
        cJSON *rsp = cJSON_CreateObject();
        cJSON_AddBoolToObject(rsp, "pin_set", vk_fido_store_is_pin_set());
        cJSON_AddNumberToObject(rsp, "retries_remaining", (double)retries);
        cJSON_AddNumberToObject(rsp, "max_retries", (double)max_retries);
        cJSON_AddBoolToObject(rsp, "blocked", retries == 0u);
        uint32_t pk_count = vk_storage_is_unlocked_for(transport) ? vk_fido_store_get_passkey_count() : 0u;
        cJSON_AddNumberToObject(rsp, "passkey_count", (double)pk_count);
        cJSON *trace_arr = cJSON_CreateArray();
        char lines[VK_FIDO_TRACE_CAP][VK_FIDO_TRACE_LINE_LEN];
        size_t tcnt = vk_ctap2_trace_snapshot(lines, VK_FIDO_TRACE_CAP);
        for (size_t i = 0; i < tcnt; i++) {
            cJSON_AddItemToArray(trace_arr, cJSON_CreateString(lines[i]));
        }
        cJSON_AddItemToObject(rsp, "last_trace", trace_arr);
        vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, rsp);
        cJSON_Delete(rsp);
        break;
    }

    case VK_CMD_SET_FIDO_PIN: {
        if (!vk_storage_is_unlocked_for(transport)) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
            break;
        }
        cJSON *jcur = cJSON_GetObjectItem(req, "current_pin");
        cJSON *jnew = cJSON_GetObjectItem(req, "new_pin");
        cJSON *jmaster = cJSON_GetObjectItem(req, "master_password");
        cJSON *jmax = cJSON_GetObjectItem(req, "max_retries");

        bool has_max = (jmax != NULL && !cJSON_IsNull(jmax));
        uint8_t new_max = vk_fido_store_get_pin_max_retries();
        if (has_max) {
            if (!cJSON_IsNumber(jmax) || jmax->valueint < (int)VK_FIDO_PIN_MIN_RETRIES ||
                jmax->valueint > (int)VK_FIDO_PIN_MAX_RETRIES) {
                vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
                break;
            }
            new_max = (uint8_t)jmax->valueint;
        }

        /* Allow updating max_retries alone (accepting omitted or JSON null PIN/password fields) */
        bool has_new_pin = (jnew != NULL && cJSON_IsString(jnew) && strlen(jnew->valuestring) > 0);
        bool has_cur_pin = (jcur != NULL && cJSON_IsString(jcur) && strlen(jcur->valuestring) > 0);
        bool has_master_pw = (jmaster != NULL && cJSON_IsString(jmaster) && strlen(jmaster->valuestring) > 0);
        if (!has_new_pin && has_max && !has_master_pw && !has_cur_pin) {
            esp_err_t merr = vk_fido_store_set_pin_max_retries(new_max);
            vk_storage_touch_activity();
            cJSON *rsp = cJSON_CreateObject();
            if (merr == ESP_OK) {
                uint8_t rem = vk_fido_store_get_pin_retries();
                cJSON_AddBoolToObject(rsp, "pin_set", vk_fido_store_is_pin_set());
                cJSON_AddNumberToObject(rsp, "retries_remaining", (double)rem);
                cJSON_AddNumberToObject(rsp, "max_retries", (double)vk_fido_store_get_pin_max_retries());
                cJSON_AddBoolToObject(rsp, "blocked", rem == 0u);
                cJSON_AddNumberToObject(rsp, "passkey_count", (double)vk_fido_store_get_passkey_count());
                vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, rsp);
            } else {
                vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_ERR_STORAGE, rsp);
            }
            cJSON_Delete(rsp);
            break;
        }

        if (!has_new_pin) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }
        size_t new_len = strlen(jnew->valuestring);
        if (new_len < 4 || new_len > 63) {
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
            break;
        }

        uint8_t opt_vek[VK_VEK_LEN];
        if (!vk_storage_copy_vek_if_unlocked(opt_vek)) {
            vk_crypto_zeroize(opt_vek, sizeof(opt_vek));
            vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_LOCKED, NULL);
            break;
        }
        const uint8_t *vek_ptr = opt_vek;
        uint8_t new_digest[32];
        vk_crypto_sha256((const uint8_t *)jnew->valuestring, new_len, new_digest);

        esp_err_t ferr = ESP_OK;
        bool use_master_recovery = cJSON_IsString(jmaster) && strlen(jmaster->valuestring) > 0;
        if (use_master_recovery) {
            uint32_t retry_after = 0;
            vk_status_t vst = vk_storage_verify_master_password(transport, jmaster->valuestring, &retry_after);
            if (vst != VK_STATUS_OK) {
                vk_crypto_zeroize(new_digest, sizeof(new_digest));
                vk_crypto_zeroize(opt_vek, sizeof(opt_vek));
                cJSON *rsp = cJSON_CreateObject();
                cJSON_AddNumberToObject(rsp, "retry_after_sec", (double)retry_after);
                cJSON_AddNumberToObject(rsp, "retries_remaining", (double)vk_fido_store_get_pin_retries());
                cJSON_AddNumberToObject(rsp, "max_retries", (double)vk_fido_store_get_pin_max_retries());
                cJSON_AddBoolToObject(rsp, "blocked", vk_fido_store_get_pin_retries() == 0u);
                vk_send_cjson_rsp(transport, true, opcode, vst, rsp);
                cJSON_Delete(rsp);
                break;
            }
            ferr = vk_fido_store_recover_pin_with_vek(new_digest, vek_ptr);
        } else if (vk_fido_store_is_pin_set()) {
            if (vk_fido_store_get_pin_retries() == 0u) {
                ferr = ESP_ERR_NOT_ALLOWED;
            } else if (!cJSON_IsString(jcur) || strlen(jcur->valuestring) == 0) {
                vk_crypto_zeroize(new_digest, sizeof(new_digest));
                vk_crypto_zeroize(opt_vek, sizeof(opt_vek));
                vk_send_json_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
                break;
            } else {
                uint8_t old_digest[32];
                vk_crypto_sha256((const uint8_t *)jcur->valuestring, strlen(jcur->valuestring), old_digest);
                ferr = vk_fido_store_change_pin(old_digest, new_digest, vek_ptr);
                vk_crypto_zeroize(old_digest, sizeof(old_digest));
            }
        } else {
            ferr = vk_fido_store_set_pin(new_digest, vek_ptr);
        }
        vk_crypto_zeroize(new_digest, sizeof(new_digest));
        vk_crypto_zeroize(opt_vek, sizeof(opt_vek));

        if (ferr == ESP_OK) {
            vk_ctap2_invalidate_pin_token();
            if (has_max && vk_fido_store_set_pin_max_retries_and_reset(new_max) != ESP_OK) {
                ferr = ESP_FAIL;
            }
        }

        vk_storage_touch_activity();
        cJSON *rsp = cJSON_CreateObject();
        uint8_t rem_after = vk_fido_store_get_pin_retries();
        uint8_t max_after = vk_fido_store_get_pin_max_retries();
        if (ferr == ESP_OK) {
            cJSON_AddBoolToObject(rsp, "pin_set", true);
            cJSON_AddNumberToObject(rsp, "retries_remaining", (double)rem_after);
            cJSON_AddNumberToObject(rsp, "max_retries", (double)max_after);
            cJSON_AddBoolToObject(rsp, "blocked", rem_after == 0u);
            cJSON_AddNumberToObject(rsp, "passkey_count", (double)vk_fido_store_get_passkey_count());
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_OK, rsp);
        } else if (ferr == ESP_ERR_NOT_ALLOWED) {
            cJSON_AddNumberToObject(rsp, "retries_remaining", 0);
            cJSON_AddNumberToObject(rsp, "max_retries", (double)max_after);
            cJSON_AddBoolToObject(rsp, "blocked", true);
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_ERR_RATE_LIMIT, rsp);
        } else if (ferr == ESP_ERR_INVALID_RESPONSE) {
            cJSON_AddNumberToObject(rsp, "retries_remaining", (double)rem_after);
            cJSON_AddNumberToObject(rsp, "max_retries", (double)max_after);
            cJSON_AddBoolToObject(rsp, "blocked", rem_after == 0u);
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_ERR_BAD_PASS, rsp);
        } else {
            vk_send_cjson_rsp(transport, true, opcode, VK_STATUS_ERR_STORAGE, rsp);
        }
        cJSON_Delete(rsp);
        break;
    }

    default:
        ESP_LOGW(TAG, "Unknown opcode 0x%02x", opcode);
        vk_send_json_rsp(transport, was_encrypted, opcode, VK_STATUS_ERR_BAD_FORMAT, NULL);
        break;
    }

    cjson_zeroize_and_delete(req);
}

static void vk_process_complete_frame(vk_transport_id_t transport, const uint8_t *frame, size_t frame_len)
{
    (void)frame_len;
    vk_session_t *s = &s_sessions[transport];
    uint8_t flags = frame[2];
    s->last_rx_seq = frame[3];
    uint16_t payload_len = vk_read_u16_le(&frame[4]);
    const uint8_t *payload = &frame[VK_FRAME_HDR_LEN];

    if (flags == VK_FLAG_PLAINTEXT) {
        vk_dispatch_command(transport, false, payload, payload_len);
    } else if (flags == VK_FLAG_ENCRYPTED) {
        if (!s->session_ready || s->c2d_counter == UINT64_MAX || payload_len < 2 + VK_GCM_TAG_LEN) {
            ESP_LOGW(TAG, "Encrypted frame rejected (session not ready, counter exhausted, or truncated)");
            vk_session_reset(transport);
            vk_refresh_led();
            return;
        }

        size_t inner_len = payload_len - VK_GCM_TAG_LEN;
        const uint8_t *tag = payload + inner_len;

        uint8_t nonce[VK_GCM_NONCE_LEN];
        vk_write_u32_le(nonce, VK_GCM_DIR_C2D);
        vk_write_u64_le(nonce + 4, s->c2d_counter);

        esp_err_t err = vk_crypto_gcm_decrypt(
            s->k_c2d, nonce,
            NULL, 0,
            payload, inner_len,
            tag,
            s_plain_rx
        );
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Session AEAD verification failed on transport %d; resetting session", (int)transport);
            vk_crypto_zeroize(s_plain_rx, inner_len);
            vk_session_reset(transport);
            vk_refresh_led();
            return;
        }

        s->c2d_counter++;
        vk_dispatch_command(transport, true, s_plain_rx, inner_len);
        vk_crypto_zeroize(s_plain_rx, inner_len);
    }
}

static void vk_ingest_bytes(vk_transport_id_t transport, const uint8_t *data, size_t len)
{
    vk_session_t *s = &s_sessions[transport];

    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];

        if (s->rx_len == 0) {
            if (b == VK_FRAME_MAGIC_0) {
                s->rx_buf[s->rx_len++] = b;
            }
            continue;
        }
        if (s->rx_len == 1) {
            if (b == VK_FRAME_MAGIC_1) {
                s->rx_buf[s->rx_len++] = b;
            } else if (b != VK_FRAME_MAGIC_0) {
                s->rx_len = 0;
            }
            continue;
        }

        s->rx_buf[s->rx_len++] = b;
        if (s->rx_len >= VK_FRAME_HDR_LEN) {
            uint16_t payload_len = vk_read_u16_le(&s->rx_buf[4]);
            if (payload_len > VK_MAX_PAYLOAD_LEN) {
                ESP_LOGW(TAG, "Frame length %u exceeds max %u; resyncing",
                         (unsigned)payload_len, VK_MAX_PAYLOAD_LEN);
                s->rx_len = 0;
                continue;
            }
            if (s->rx_len == VK_FRAME_HDR_LEN + (size_t)payload_len) {
                vk_process_complete_frame(transport, s->rx_buf, s->rx_len);
                vk_crypto_zeroize(s->rx_buf, s->rx_len);
                s->rx_len = 0;
            }
        }
    }
}

static void vk_sync_conn_generations(uint32_t last_conn_gen[VK_TRANSPORT_COUNT])
{
    bool reset_any = false;
    for (int t = 0; t < VK_TRANSPORT_COUNT; t++) {
        uint32_t cur = s_conn_gen[t];
        if (cur != last_conn_gen[t]) {
            last_conn_gen[t] = cur;
            s_sessions[t].connected = false;
            vk_session_reset((vk_transport_id_t)t);
            reset_any = true;
        }
    }
    if (reset_any) {
        vk_refresh_led();
    }
}

static void vk_cmd_task(void *arg)
{
    (void)arg;
    vk_rx_msg_t msg;
    uint32_t last_conn_gen[VK_TRANSPORT_COUNT] = {0};

    for (int t = 0; t < VK_TRANSPORT_COUNT; t++) {
        last_conn_gen[t] = s_conn_gen[t];
    }

    while (1) {
        vk_sync_conn_generations(last_conn_gen);
        if (xQueueReceive(s_rx_queue, &msg, portMAX_DELAY) == pdTRUE) {
            vk_sync_conn_generations(last_conn_gen);
            if (msg.type == RX_EVT_STATE) {
                if (msg.connected) {
                    if (msg.gen == s_conn_gen[msg.transport]) {
                        s_sessions[msg.transport].connected = true;
                        s_touch_cancel[msg.transport] = false;
                        vk_refresh_led();
                    }
                } else if (s_sessions[msg.transport].connected || s_sessions[msg.transport].session_ready) {
                    s_sessions[msg.transport].connected = false;
                    vk_session_reset(msg.transport);
                    vk_refresh_led();
                }
            } else if (msg.type == RX_EVT_DATA && msg.data) {
                if (msg.gen == s_conn_gen[msg.transport]) {
                    vk_ingest_bytes(msg.transport, msg.data, msg.len);
                }
                vk_crypto_zeroize(msg.data, msg.len);
                free(msg.data);
            }
        }
    }
}

esp_err_t vk_cmd_handler_init(void)
{
    s_plain_rx = vk_alloc_buf(VK_MAX_PAYLOAD_LEN + 4);
    s_plain_tx = vk_alloc_buf(VK_MAX_PAYLOAD_LEN + 4);
    s_frame_tx = vk_alloc_buf(VK_MAX_FRAME_LEN + 4);

    for (int i = 0; i < VK_TRANSPORT_COUNT; i++) {
        memset(&s_sessions[i], 0, sizeof(vk_session_t));
        s_sessions[i].rx_buf = vk_alloc_buf(VK_MAX_FRAME_LEN);
        if (!s_sessions[i].rx_buf) {
            return ESP_ERR_NO_MEM;
        }
    }

    if (!s_plain_rx || !s_plain_tx || !s_frame_tx) {
        return ESP_ERR_NO_MEM;
    }

    s_rx_queue = xQueueCreate(32, sizeof(vk_rx_msg_t));
    if (!s_rx_queue) {
        return ESP_ERR_NO_MEM;
    }

    /* 10 KB stack handles PBKDF2, mbedTLS GCM, and cJSON with stack protection enabled */
    BaseType_t ok = xTaskCreate(vk_cmd_task, "vk_cmd", 10240, NULL, 5, NULL);
    vk_refresh_led();
    return (ok == pdPASS) ? ESP_OK : ESP_ERR_NO_MEM;
}

void vk_cmd_on_transport_rx(vk_transport_id_t transport, const uint8_t *data, size_t len)
{
    if (!s_rx_queue || transport < 0 || transport >= VK_TRANSPORT_COUNT || !data || len == 0) {
        return;
    }
    uint32_t gen = s_conn_gen[transport];
    uint8_t *copy = malloc(len);
    if (!copy) {
        ESP_LOGE(TAG, "OOM queuing %u RX bytes", (unsigned)len);
        return;
    }
    memcpy(copy, data, len);

    vk_rx_msg_t msg = {
        .type = RX_EVT_DATA,
        .transport = transport,
        .connected = true,
        .gen = gen,
        .len = (uint16_t)len,
        .data = copy,
    };
    if (xQueueSend(s_rx_queue, &msg, pdMS_TO_TICKS(50)) != pdTRUE) {
        vk_crypto_zeroize(copy, len);
        free(copy);
        ESP_LOGW(TAG, "RX queue full; dropped %u bytes", (unsigned)len);
    }
}

void vk_cmd_on_transport_state(vk_transport_id_t transport, bool connected)
{
    if (transport < 0 || transport >= VK_TRANSPORT_COUNT) {
        return;
    }
    if (!connected) {
        /* Increment disconnect epoch and cancel any active BOOT prompt immediately */
        s_conn_gen[transport]++;
        atomic_thread_fence(memory_order_seq_cst);
        s_touch_cancel[transport] = true;
    }
    uint32_t gen = s_conn_gen[transport];
    if (!s_rx_queue) {
        return;
    }
    vk_rx_msg_t msg = {
        .type = RX_EVT_STATE,
        .transport = transport,
        .connected = connected,
        .gen = gen,
        .len = 0,
        .data = NULL,
    };
    xQueueSend(s_rx_queue, &msg, pdMS_TO_TICKS(50));
}

void vk_cmd_notify_lock_state(vk_lock_state_t lock_state)
{
    /* Treat BLE link or active USB companion session as connected; PC-only HID power shows Red when locked */
    bool any_conn = s_sessions[VK_TRANSPORT_BLE].connected || s_sessions[VK_TRANSPORT_USB].session_ready;
    vk_ux_refresh_status_led(any_conn, (int)lock_state);
}

void vk_cmd_notify_lock_changed(void)
{
    vk_refresh_led();
}
