#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*vk_usb_rx_cb_t)(const uint8_t *data, size_t len);
typedef void (*vk_usb_conn_cb_t)(bool mounted);

esp_err_t vk_usb_init(vk_usb_rx_cb_t rx_cb, vk_usb_conn_cb_t conn_cb);
esp_err_t vk_usb_vendor_send(const uint8_t *data, size_t len);
esp_err_t vk_usb_fido_send(const uint8_t *report, size_t len);
bool vk_usb_is_mounted(void);

#ifdef __cplusplus
}
#endif
