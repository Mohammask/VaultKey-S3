#include "vk_ux.h"
#include "vk_protocol.h"
#include "vk_touch_pad.h"
#include "board_config.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"

#ifdef CONFIG_VAULTKEY_LED_TYPE_WS2812
#include "led_strip.h"
#endif

#include <stdatomic.h>

static const char *TAG = "vk_ux";

#define TOUCH_EVT_BIT               BIT0
#define LONG_PRESS_LOCK_MS          3000u
#define POLL_INTERVAL_MS            20u
#define PAD_RELEASED_MS             100u
#define PAD_TOUCHED_MS              100u
#define WINK_DURATION_US            600000LL

static volatile vk_led_state_t s_led_state = VK_LED_STATE_LOCKED;
static volatile bool s_touch_pending = false;
static volatile bool s_touch_fido_style = false;
#ifdef CONFIG_VAULTKEY_TOUCH_PAD
static volatile uint32_t s_touch_request = 0; /* Changes for every new request */
#endif
static volatile int64_t s_wink_until_us = 0;
static EventGroupHandle_t s_touch_eg = NULL;
static vk_ux_long_press_cb_t s_long_press_cb = NULL;
static atomic_flag s_touch_busy = ATOMIC_FLAG_INIT;

#ifdef CONFIG_VAULTKEY_LED_TYPE_WS2812
static led_strip_handle_t s_strip = NULL;

static void led_hw_set_rgb(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_strip) {
        return;
    }
    uint32_t scale = VK_BOARD_LED_BRIGHTNESS;
    uint8_t sr = (uint8_t)(((uint32_t)r * scale) / 255u);
    uint8_t sg = (uint8_t)(((uint32_t)g * scale) / 255u);
    uint8_t sb = (uint8_t)(((uint32_t)b * scale) / 255u);
    led_strip_set_pixel(s_strip, 0, sr, sg, sb);
    led_strip_refresh(s_strip);
}
#else
static void led_hw_set_gpio(bool on)
{
#ifdef CONFIG_VAULTKEY_LED_GPIO_ACTIVE_LOW
    gpio_set_level((gpio_num_t)VK_BOARD_LED_GPIO, on ? 0 : 1);
#else
    gpio_set_level((gpio_num_t)VK_BOARD_LED_GPIO, on ? 1 : 0);
#endif
}
#endif

static void vk_ux_task(void *arg)
{
    (void)arg;
    uint32_t tick_ms = 0;
    uint32_t pressed_ms = 0;
    bool was_pressed = false;
    bool long_fired = false;
#ifdef CONFIG_VAULTKEY_TOUCH_PAD
    uint32_t pad_released_ms = 0;
    uint32_t pad_touched_ms = 0;
    uint32_t pad_request = 0;
#endif

    while (1) {
        /* 1. Poll BOOT button (active-low) */
        bool is_pressed = (gpio_get_level((gpio_num_t)VK_BOARD_BOOT_BTN_GPIO) == 0);
        if (is_pressed) {
            if (!was_pressed) {
                was_pressed = true;
                pressed_ms = 0;
                long_fired = false;
            } else {
                pressed_ms += POLL_INTERVAL_MS;
            }

            /* Debounced tap (~40ms) confirms pending Auto-Type/FIDO2 User Presence */
            if (s_touch_pending && pressed_ms >= 40 && !long_fired) {
                s_touch_pending = false;
                long_fired = true; /* Prevent this touch from also triggering lock */
                xEventGroupSetBits(s_touch_eg, TOUCH_EVT_BIT);
            } else if (!long_fired && pressed_ms >= LONG_PRESS_LOCK_MS) {
                long_fired = true;
                ESP_LOGI(TAG, "BOOT held 3s -> immediate lock");
                if (s_long_press_cb) {
                    s_long_press_cb();
                }
            }
        } else {
            was_pressed = false;
            pressed_ms = 0;
            long_fired = false;
        }

#ifdef CONFIG_VAULTKEY_TOUCH_PAD
        /* Touch pad: after a request arrives the pad must first read untouched, then be
         * held. A resting finger or a stuck pad therefore never approves anything. */
        bool pad_touched = vk_touch_pad_is_touched();
        if (!s_touch_pending || pad_request != s_touch_request) {
            pad_request = s_touch_request;
            pad_released_ms = 0;
            pad_touched_ms = 0;
        } else if (!pad_touched) {
            pad_released_ms += POLL_INTERVAL_MS;
            pad_touched_ms = 0;
        } else if (pad_released_ms >= PAD_RELEASED_MS) {
            pad_touched_ms += POLL_INTERVAL_MS;
            if (pad_touched_ms >= PAD_TOUCHED_MS) {
                s_touch_pending = false;
                xEventGroupSetBits(s_touch_eg, TOUCH_EVT_BIT);
            }
        } else {
            pad_released_ms = 0;
        }
#endif

        /* 2. Update Status LED per PROTOCOL.md Section 5 */
        int64_t now_us = esp_timer_get_time();
        vk_led_state_t st = (now_us < s_wink_until_us && !s_touch_pending)
                            ? VK_LED_STATE_WINK
                            : s_led_state;
#ifdef CONFIG_VAULTKEY_LED_TYPE_WS2812
        switch (st) {
        case VK_LED_STATE_LOCKED:
            if ((tick_ms % 1000u) < 500u) {
                led_hw_set_rgb(255, 0, 0);
            } else {
                led_hw_set_rgb(0, 0, 0);
            }
            break;
        case VK_LED_STATE_CONNECTED_LOCKED:
            led_hw_set_rgb(0, 0, 255); /* Solid Blue */
            break;
        case VK_LED_STATE_UNLOCKED:
            led_hw_set_rgb(0, 255, 0); /* Solid Green */
            break;
        case VK_LED_STATE_WAIT_TOUCH:
            if ((tick_ms % 160u) < 80u) {
                led_hw_set_rgb(255, 200, 0);
            } else {
                led_hw_set_rgb(0, 0, 0);
            }
            break;
        case VK_LED_STATE_WAIT_FIDO_TOUCH: {
            /* Smooth pulsing Cyan (640ms triangle wave) */
            uint32_t phase = tick_ms % 640u;
            uint32_t level = (phase < 320u) ? phase : (640u - phase);
            uint32_t duty = 40u + (level * 215u) / 320u;
            led_hw_set_rgb(0, (uint8_t)((duty * 220u) / 255u), (uint8_t)duty);
            break;
        }
        case VK_LED_STATE_WINK:
            if ((tick_ms % 120u) < 60u) {
                led_hw_set_rgb(180, 255, 255);
            } else {
                led_hw_set_rgb(0, 0, 0);
            }
            break;
        }
#else
        switch (st) {
        case VK_LED_STATE_LOCKED:
            led_hw_set_gpio((tick_ms % 1200u) < 200u);
            break;
        case VK_LED_STATE_CONNECTED_LOCKED: {
            uint32_t p = tick_ms % 1200u;
            led_hw_set_gpio((p < 120u) || (p >= 240u && p < 360u));
            break;
        }
        case VK_LED_STATE_UNLOCKED:
            led_hw_set_gpio(true);
            break;
        case VK_LED_STATE_WAIT_TOUCH:
        case VK_LED_STATE_WAIT_FIDO_TOUCH:
            led_hw_set_gpio((tick_ms % 140u) < 70u);
            break;
        case VK_LED_STATE_WINK:
            led_hw_set_gpio((tick_ms % 100u) < 50u);
            break;
        }
#endif

        vTaskDelay(pdMS_TO_TICKS(POLL_INTERVAL_MS));
        tick_ms += POLL_INTERVAL_MS;
    }
}

esp_err_t vk_ux_init(vk_ux_long_press_cb_t on_long_press_lock)
{
    s_long_press_cb = on_long_press_lock;
    s_touch_eg = xEventGroupCreate();
    if (!s_touch_eg) {
        return ESP_ERR_NO_MEM;
    }

    gpio_config_t btn_cfg = {
        .pin_bit_mask = (1ULL << VK_BOARD_BOOT_BTN_GPIO),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&btn_cfg));

#ifdef CONFIG_VAULTKEY_LED_TYPE_WS2812
    led_strip_config_t strip_cfg = {
        .strip_gpio_num = VK_BOARD_LED_GPIO,
        .max_leds = 1,
        .led_model = LED_MODEL_WS2812,
        .color_component_format = LED_STRIP_COLOR_COMPONENT_FMT_GRB,
    };
    led_strip_rmt_config_t rmt_cfg = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10 * 1000 * 1000,
        .flags.with_dma = false,
    };
    ESP_ERROR_CHECK(led_strip_new_rmt_device(&strip_cfg, &rmt_cfg, &s_strip));
#else
    gpio_config_t led_cfg = {
        .pin_bit_mask = (1ULL << VK_BOARD_LED_GPIO),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&led_cfg));
    led_hw_set_gpio(false);
#endif

#ifdef CONFIG_VAULTKEY_TOUCH_PAD
    esp_err_t pad_err = vk_touch_pad_init();
    if (pad_err != ESP_OK) {
        ESP_LOGE(TAG, "Touch pad unavailable (%s); use BOOT", esp_err_to_name(pad_err));
    }
#endif

    BaseType_t ok = xTaskCreate(vk_ux_task, "vk_ux", 3072, NULL, 4, NULL);
    return (ok == pdPASS) ? ESP_OK : ESP_ERR_NO_MEM;
}

void vk_ux_set_led_state(vk_led_state_t state)
{
    s_led_state = state;
}

void vk_ux_refresh_status_led(bool transport_connected, int lock_state)
{
    if (s_touch_pending) {
        s_led_state = s_touch_fido_style ? VK_LED_STATE_WAIT_FIDO_TOUCH : VK_LED_STATE_WAIT_TOUCH;
    } else if (lock_state == VK_LOCK_STATE_UNLOCKED) {
        s_led_state = VK_LED_STATE_UNLOCKED;
    } else if (transport_connected) {
        s_led_state = VK_LED_STATE_CONNECTED_LOCKED;
    } else {
        s_led_state = VK_LED_STATE_LOCKED;
    }
}

void vk_ux_wink(void)
{
    s_wink_until_us = esp_timer_get_time() + WINK_DURATION_US;
}

bool vk_ux_wait_for_touch(uint32_t timeout_ms)
{
    return vk_ux_wait_for_touch_cancellable(timeout_ms, false, NULL, NULL, NULL);
}

bool vk_ux_wait_for_touch_cancellable(uint32_t timeout_ms,
                                      bool fido_cyan_led,
                                      volatile bool *cancel_flag,
                                      vk_ux_keepalive_cb_t keepalive_cb,
                                      void *keepalive_ctx)
{
    if (atomic_flag_test_and_set(&s_touch_busy)) {
        ESP_LOGW(TAG, "Touch request rejected: another wait is active");
        return false;
    }
    xEventGroupClearBits(s_touch_eg, TOUCH_EVT_BIT);
    s_touch_fido_style = fido_cyan_led;
#ifdef CONFIG_VAULTKEY_TOUCH_PAD
    s_touch_request++;
#endif
    s_touch_pending = true;
    s_led_state = fido_cyan_led ? VK_LED_STATE_WAIT_FIDO_TOUCH : VK_LED_STATE_WAIT_TOUCH;

    const int64_t deadline_us = esp_timer_get_time() + (int64_t)timeout_ms * 1000LL;
    bool touched = false;

    while (1) {
        if (cancel_flag && *cancel_flag) {
            break;
        }
        int64_t now_us = esp_timer_get_time();
        if (now_us >= deadline_us) {
            break;
        }
        int64_t rem_ms = (deadline_us - now_us) / 1000LL;
        uint32_t slice_ms = (rem_ms > 100LL) ? 100u : (uint32_t)((rem_ms > 0) ? rem_ms : 1);

        if (keepalive_cb) {
            keepalive_cb(keepalive_ctx);
        }

        EventBits_t bits = xEventGroupWaitBits(
            s_touch_eg,
            TOUCH_EVT_BIT,
            pdTRUE,
            pdFALSE,
            pdMS_TO_TICKS(slice_ms)
        );
        if ((bits & TOUCH_EVT_BIT) != 0) {
            touched = true;
            break;
        }
    }

    s_touch_pending = false;
    s_touch_fido_style = false;
    atomic_flag_clear(&s_touch_busy);
    return touched;
}
