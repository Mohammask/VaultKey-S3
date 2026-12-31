#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t vk_cmd_handler_init(void);
void vk_cmd_on_transport_rx(vk_transport_id_t transport, const uint8_t *data, size_t len);
void vk_cmd_on_transport_state(vk_transport_id_t transport, bool connected);
void vk_cmd_notify_lock_state(vk_lock_state_t lock_state);
void vk_cmd_notify_lock_changed(void);

#ifdef __cplusplus
}
#endif
