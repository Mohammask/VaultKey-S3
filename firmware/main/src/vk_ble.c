#include "vk_ble.h"
#include "vk_protocol.h"
#include "board_config.h"

#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "host/ble_uuid.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

#include <stdio.h>
#include <string.h>

static const char *TAG = "vk_ble";

static vk_ble_rx_cb_t s_rx_cb = NULL;
static vk_ble_conn_cb_t s_conn_cb = NULL;

static uint8_t s_own_addr_type = 0;
static uint16_t s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static uint16_t s_tx_val_handle = 0;
static uint16_t s_att_mtu = 23;
static volatile bool s_notify_enabled = false;
static char s_device_name[24] = "VaultKey-S3";

/* Service UUID: 6e400001-b5a3-f393-e0a9-e50e24dcca9e (Little-Endian) */
static const ble_uuid128_t s_svc_uuid = BLE_UUID128_INIT(
    0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
    0x93, 0xf3, 0xa3, 0xb5, 0x01, 0x00, 0x40, 0x6e
);

/* RX Characteristic (Phone -> ESP32): 6e400002-b5a3-f393-e0a9-e50e24dcca9e */
static const ble_uuid128_t s_chr_rx_uuid = BLE_UUID128_INIT(
    0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
    0x93, 0xf3, 0xa3, 0xb5, 0x02, 0x00, 0x40, 0x6e
);

/* TX Characteristic (ESP32 -> Phone): 6e400003-b5a3-f393-e0a9-e50e24dcca9e */
static const ble_uuid128_t s_chr_tx_uuid = BLE_UUID128_INIT(
    0x9e, 0xca, 0xdc, 0x24, 0x0e, 0xe5, 0xa9, 0xe0,
    0x93, 0xf3, 0xa3, 0xb5, 0x03, 0x00, 0x40, 0x6e
);

static void vk_ble_advertise(void);

static int vk_gatt_chr_access(uint16_t conn_handle, uint16_t attr_handle,
                              struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle;
    (void)attr_handle;
    (void)arg;

    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint16_t total = OS_MBUF_PKTLEN(ctxt->om);
        if (total == 0 || total > 1024) {
            return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        }
        uint8_t buf[1024];
        uint16_t copied = 0;
        int rc = ble_hs_mbuf_to_flat(ctxt->om, buf, sizeof(buf), &copied);
        if (rc != 0) {
            return BLE_ATT_ERR_UNLIKELY;
        }
        if (s_rx_cb && copied > 0) {
            s_rx_cb(buf, copied);
        }
        return 0;
    }

    return BLE_ATT_ERR_UNLIKELY;
}

static const struct ble_gatt_svc_def s_gatt_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_svc_uuid.u,
        .characteristics = (struct ble_gatt_chr_def[]) {
            {
                .uuid = &s_chr_rx_uuid.u,
                .access_cb = vk_gatt_chr_access,
                .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP,
            },
            {
                .uuid = &s_chr_tx_uuid.u,
                .access_cb = vk_gatt_chr_access,
                .flags = BLE_GATT_CHR_F_NOTIFY,
                .val_handle = &s_tx_val_handle,
            },
            {0}
        },
    },
    {0}
};

static int vk_ble_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            s_conn_handle = event->connect.conn_handle;
            s_att_mtu = 23;
            s_notify_enabled = false;
            ESP_LOGI(TAG, "BLE client connected (handle=%u)", (unsigned)s_conn_handle);
            if (s_conn_cb) {
                s_conn_cb(true);
            }
        } else {
            s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            vk_ble_advertise();
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT:
        ESP_LOGI(TAG, "BLE disconnected (reason=%d)", event->disconnect.reason);
        s_conn_handle = BLE_HS_CONN_HANDLE_NONE;
        s_notify_enabled = false;
        s_att_mtu = 23;
        if (s_conn_cb) {
            s_conn_cb(false);
        }
        vk_ble_advertise();
        return 0;

    case BLE_GAP_EVENT_MTU:
        s_att_mtu = event->mtu.value;
        ESP_LOGI(TAG, "BLE MTU updated: %u", (unsigned)s_att_mtu);
        return 0;

    case BLE_GAP_EVENT_SUBSCRIBE:
        if (event->subscribe.attr_handle == s_tx_val_handle) {
            s_notify_enabled = (event->subscribe.cur_notify != 0);
            ESP_LOGI(TAG, "TX notify subscription: %s", s_notify_enabled ? "ON" : "OFF");
        }
        return 0;

    case BLE_GAP_EVENT_ADV_COMPLETE:
        vk_ble_advertise();
        return 0;

    default:
        return 0;
    }
}

static void vk_ble_advertise(void)
{
    struct ble_hs_adv_fields fields;
    struct ble_hs_adv_fields rsp_fields;
    struct ble_gap_adv_params adv_params;

    /* Primary Adv: Flags + 128-bit Service UUID (fits inside 31B legacy PDU) */
    memset(&fields, 0, sizeof(fields));
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.uuids128 = &s_svc_uuid;
    fields.num_uuids128 = 1;
    fields.uuids128_is_complete = 1;

    int rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gap_adv_set_fields failed: rc=%d", rc);
        return;
    }

    /* Scan Response: Complete Local Name + TX Power */
    memset(&rsp_fields, 0, sizeof(rsp_fields));
    rsp_fields.name = (uint8_t *)s_device_name;
    rsp_fields.name_len = (uint8_t)strlen(s_device_name);
    rsp_fields.name_is_complete = 1;
    rsp_fields.tx_pwr_lvl_is_present = 1;
    rsp_fields.tx_pwr_lvl = BLE_HS_ADV_TX_PWR_LVL_AUTO;

    rc = ble_gap_adv_rsp_set_fields(&rsp_fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gap_adv_rsp_set_fields failed: rc=%d", rc);
        return;
    }

    memset(&adv_params, 0, sizeof(adv_params));
    adv_params.conn_mode = BLE_GAP_CONN_MODE_UND;
    adv_params.disc_mode = BLE_GAP_DISC_MODE_GEN;

    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER,
                           &adv_params, vk_ble_gap_event, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "ble_gap_adv_start failed: rc=%d", rc);
    }
}

static void vk_ble_on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_hs_util_ensure_addr failed: rc=%d", rc);
        return;
    }
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_hs_id_infer_auto failed: rc=%d", rc);
        return;
    }

    ble_att_set_preferred_mtu(VK_BLE_PREFERRED_MTU);
    vk_ble_advertise();
}

static void vk_ble_on_reset(int reason)
{
    ESP_LOGW(TAG, "NimBLE host reset: reason=%d", reason);
}

static void vk_nimble_host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

esp_err_t vk_ble_init(vk_ble_rx_cb_t rx_cb, vk_ble_conn_cb_t conn_cb)
{
    s_rx_cb = rx_cb;
    s_conn_cb = conn_cb;

    uint8_t mac[6] = {0};
    if (esp_read_mac(mac, ESP_MAC_BT) == ESP_OK) {
        snprintf(s_device_name, sizeof(s_device_name), "%s-%02X%02X",
                 VK_BLE_NAME_PREFIX, mac[4], mac[5]);
    } else {
        snprintf(s_device_name, sizeof(s_device_name), "%s-S3", VK_BLE_NAME_PREFIX);
    }

    esp_err_t err = nimble_port_init();
    if (err != ESP_OK) {
        return err;
    }

    ble_hs_cfg.sync_cb = vk_ble_on_sync;
    ble_hs_cfg.reset_cb = vk_ble_on_reset;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    ble_svc_gap_device_name_set(s_device_name);

    int rc = ble_gatts_count_cfg(s_gatt_svcs);
    if (rc != 0) {
        return ESP_FAIL;
    }
    rc = ble_gatts_add_svcs(s_gatt_svcs);
    if (rc != 0) {
        return ESP_FAIL;
    }

    nimble_port_freertos_init(vk_nimble_host_task);
    ESP_LOGI(TAG, "NimBLE initialized as '%s'", s_device_name);
    return ESP_OK;
}

esp_err_t vk_ble_send(const uint8_t *data, size_t len)
{
    if (!data || len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (s_conn_handle == BLE_HS_CONN_HANDLE_NONE) {
        return ESP_ERR_INVALID_STATE;
    }
    if (s_tx_val_handle == 0) {
        ESP_LOGE(TAG, "BLE TX handle is 0; GATT service not initialized");
        return ESP_ERR_INVALID_STATE;
    }

    /* Wait briefly for CCCD notification subscription if send fires immediately post-connect */
    int sub_wait = 0;
    while (!s_notify_enabled && sub_wait < 30 && s_conn_handle != BLE_HS_CONN_HANDLE_NONE) {
        vTaskDelay(pdMS_TO_TICKS(10));
        sub_wait++;
    }
    if (!s_notify_enabled) {
        ESP_LOGW(TAG, "TX notify CCCD not marked enabled; proceeding with notify (handle=%u)",
                 (unsigned)s_tx_val_handle);
    }

    /*
     * Query authoritative negotiated ATT MTU from NimBLE and cap notifications to 180 bytes:
     * Android 14+ negotiates MTU 517, which otherwise produces 514-byte notifications that exceed
     * CONFIG_BT_NIMBLE_ACL_BUF_SIZE (255) and MSYS_1 block size (256), stalling/dropping chunks.
     */
    uint16_t live_mtu = ble_att_mtu(s_conn_handle);
    uint16_t actual_mtu = (live_mtu >= 23) ? live_mtu : ((s_att_mtu >= 23) ? s_att_mtu : 23);
    uint16_t max_chunk = (uint16_t)(actual_mtu - 3);
    if (max_chunk > 180) {
        max_chunk = 180;
    }
    if (max_chunk < 20) {
        max_chunk = 20;
    }

    size_t num_chunks = (len + max_chunk - 1u) / max_chunk;
    if (num_chunks > 1) {
        ESP_LOGI(TAG, "BLE multi-chunk TX start: %u bytes, mtu=%u, chunk_cap=%u, chunks=%u, notify=%d",
                 (unsigned)len, (unsigned)actual_mtu, (unsigned)max_chunk,
                 (unsigned)num_chunks, (int)s_notify_enabled);
    }

    size_t offset = 0;
    size_t chunk_idx = 0;
    while (offset < len) {
        if (s_conn_handle == BLE_HS_CONN_HANDLE_NONE) {
            return ESP_ERR_INVALID_STATE;
        }
        size_t chunk = len - offset;
        if (chunk > max_chunk) {
            chunk = max_chunk;
        }

        int attempts = 0;
        int last_rc = 0;
        while (attempts < 40) {
            struct os_mbuf *om = ble_hs_mbuf_from_flat(data + offset, (uint16_t)chunk);
            if (!om) {
                last_rc = BLE_HS_ENOMEM;
                vTaskDelay(pdMS_TO_TICKS(15));
                attempts++;
                continue;
            }
            last_rc = ble_gatts_notify_custom(s_conn_handle, s_tx_val_handle, om);
            if (last_rc == 0) {
                break;
            }
            bool retryable = (last_rc == BLE_HS_ENOMEM)
#ifdef BLE_HS_EBUSY
                          || (last_rc == BLE_HS_EBUSY)
#endif
                          ;
            if (retryable) {
                vTaskDelay(pdMS_TO_TICKS(18));
                attempts++;
                continue;
            }
            ESP_LOGW(TAG, "BLE TX chunk %u/%u failed: rc=%d (offset=%u/%u)",
                     (unsigned)(chunk_idx + 1), (unsigned)num_chunks,
                     last_rc, (unsigned)offset, (unsigned)len);
            return ESP_FAIL;
        }
        if (attempts >= 40) {
            ESP_LOGW(TAG, "BLE TX chunk %u/%u exhausted retries: rc=%d (offset=%u/%u)",
                     (unsigned)(chunk_idx + 1), (unsigned)num_chunks,
                     last_rc, (unsigned)offset, (unsigned)len);
            return ESP_ERR_TIMEOUT;
        }
        if (num_chunks > 1) {
            ESP_LOGI(TAG, "BLE TX chunk %u/%u OK: %u bytes (retries=%d)",
                     (unsigned)(chunk_idx + 1), (unsigned)num_chunks,
                     (unsigned)chunk, attempts);
        }
        offset += chunk;
        chunk_idx++;
        if (offset < len) {
            /* 18 ms cooperative pacing keeps single-mbuf BLE notifications draining cleanly */
            vTaskDelay(pdMS_TO_TICKS(18));
        }
    }
    return ESP_OK;
}

bool vk_ble_is_connected(void)
{
    return s_conn_handle != BLE_HS_CONN_HANDLE_NONE;
}
