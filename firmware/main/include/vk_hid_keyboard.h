#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    VK_HID_KEY_TAB = 0x2B,
    VK_HID_KEY_ENTER = 0x28,
} vk_hid_special_key_t;

bool vk_hid_keyboard_is_ready(void);
void vk_hid_keyboard_set_led_state(uint8_t led_bitmap);
uint8_t vk_hid_keyboard_get_led_state(void);
bool vk_hid_keyboard_begin_typing(bool win_alt_mode, bool *out_toggled_numlock);
void vk_hid_keyboard_end_typing(bool toggled_numlock);
bool vk_hid_keyboard_type_ascii_mode(const char *str, bool win_alt_mode);
bool vk_hid_keyboard_type_ascii(const char *str);
bool vk_hid_keyboard_press_special(uint8_t hid_keycode);

#ifdef __cplusplus
}
#endif
