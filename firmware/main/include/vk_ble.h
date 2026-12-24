#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*vk_ble_rx_cb_t)(const uint8_t *data, size_t len);
typedef void (*vk_ble_conn_cb_t)(bool connected);

esp_err_t vk_ble_init(vk_ble_rx_cb_t rx_cb, vk_ble_conn_cb_t conn_cb);
esp_err_t vk_ble_send(const uint8_t *data, size_t len);
bool vk_ble_is_connected(void);

#ifdef __cplusplus
}
#endif
