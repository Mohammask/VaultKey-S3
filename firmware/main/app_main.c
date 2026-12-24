#include "board_config.h"
#include "vk_ble.h"
#include "vk_cmd_handler.h"
#include "vk_crypto.h"
#include "vk_ctaphid.h"
#include "vk_fido_store.h"
#include "vk_storage.h"
#include "vk_usb.h"
#include "vk_ux.h"

#include "esp_log.h"
#include "esp_psram.h"
#include "nvs_flash.h"

static const char *TAG = "vaultkey_main";

static void on_usb_rx(const uint8_t *data, size_t len)
{
    vk_cmd_on_transport_rx(VK_TRANSPORT_USB, data, len);
}

static void on_usb_conn(bool mounted)
{
    vk_cmd_on_transport_state(VK_TRANSPORT_USB, mounted);
}

static void on_ble_rx(const uint8_t *data, size_t len)
{
    vk_cmd_on_transport_rx(VK_TRANSPORT_BLE, data, len);
}

static void on_ble_conn(bool connected)
{
    vk_cmd_on_transport_state(VK_TRANSPORT_BLE, connected);
}

static void on_boot_long_press_lock(void)
{
    vk_storage_lock();
    vk_cmd_notify_lock_changed();
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    ESP_ERROR_CHECK(vk_crypto_init());

    if (esp_psram_is_initialized()) {
        ESP_LOGI(TAG, "PSRAM detected: %u KB", (unsigned)(esp_psram_get_size() / 1024u));
    } else {
        ESP_LOGW(TAG, "PSRAM not initialized; staging buffers will fall back to internal heap");
    }

    ESP_ERROR_CHECK(vk_ux_init(on_boot_long_press_lock));
    ESP_ERROR_CHECK(vk_storage_init());
    ESP_ERROR_CHECK(vk_fido_store_init());
    ESP_ERROR_CHECK(vk_cmd_handler_init());
    ESP_ERROR_CHECK(vk_ctaphid_init());
    ESP_ERROR_CHECK(vk_usb_init(on_usb_rx, on_usb_conn));
    ESP_ERROR_CHECK(vk_ble_init(on_ble_rx, on_ble_conn));

    ESP_LOGI(TAG, "VaultKey-S3 v%u.%u.%u firmware ready (HID Kbd + Vendor Bulk + FIDO2 CTAP2, lock_state=%d)",
             (unsigned)VK_FW_VER_MAJOR, (unsigned)VK_FW_VER_MINOR, (unsigned)VK_FW_VER_PATCH,
             (int)vk_storage_get_lock_state());
}
