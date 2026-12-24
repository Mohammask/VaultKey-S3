#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    VK_LED_STATE_LOCKED = 0,          /* Slow Red Blink */
    VK_LED_STATE_CONNECTED_LOCKED,    /* Solid Blue */
    VK_LED_STATE_UNLOCKED,            /* Solid Green */
    VK_LED_STATE_WAIT_TOUCH,          /* Fast Yellow Blink (Auto-Type) */
    VK_LED_STATE_WAIT_FIDO_TOUCH,     /* Pulsing Cyan (FIDO2 User Presence) */
    VK_LED_STATE_WINK,                /* Brief White/Cyan Wink (CTAPHID_WINK) */
} vk_led_state_t;

typedef void (*vk_ux_long_press_cb_t)(void);
typedef void (*vk_ux_keepalive_cb_t)(void *ctx);

esp_err_t vk_ux_init(vk_ux_long_press_cb_t on_long_press_lock);
void vk_ux_set_led_state(vk_led_state_t state);
void vk_ux_refresh_status_led(bool transport_connected, int lock_state);
void vk_ux_wink(void);
bool vk_ux_wait_for_touch(uint32_t timeout_ms);
bool vk_ux_wait_for_touch_cancellable(uint32_t timeout_ms,
                                      bool fido_cyan_led,
                                      volatile bool *cancel_flag,
                                      vk_ux_keepalive_cb_t keepalive_cb,
                                      void *keepalive_ctx);

#ifdef __cplusplus
}
#endif
