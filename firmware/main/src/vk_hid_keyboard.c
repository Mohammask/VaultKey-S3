#include "vk_hid_keyboard.h"
#include "class/hid/hid_device.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tusb.h"

static const char *TAG = "vk_hid_kbd";

typedef struct {
    uint8_t mod;
    uint8_t keycode;
} vk_hid_map_t;

#define MOD_SHIFT   KEYBOARD_MODIFIER_LEFTSHIFT

/* Full printable US QWERTY ASCII lookup table (0x20 .. 0x7E) */
static const vk_hid_map_t s_ascii_map[95] = {
    {0,         HID_KEY_SPACE},         /* 0x20 ' ' */
    {MOD_SHIFT, HID_KEY_1},             /* 0x21 '!' */
    {MOD_SHIFT, HID_KEY_APOSTROPHE},    /* 0x22 '"' */
    {MOD_SHIFT, HID_KEY_3},             /* 0x23 '#' */
    {MOD_SHIFT, HID_KEY_4},             /* 0x24 '$' */
    {MOD_SHIFT, HID_KEY_5},             /* 0x25 '%' */
    {MOD_SHIFT, HID_KEY_7},             /* 0x26 '&' */
    {0,         HID_KEY_APOSTROPHE},    /* 0x27 '\'' */
    {MOD_SHIFT, HID_KEY_9},             /* 0x28 '(' */
    {MOD_SHIFT, HID_KEY_0},             /* 0x29 ')' */
    {MOD_SHIFT, HID_KEY_8},             /* 0x2A '*' */
    {MOD_SHIFT, HID_KEY_EQUAL},         /* 0x2B '+' */
    {0,         HID_KEY_COMMA},         /* 0x2C ',' */
    {0,         HID_KEY_MINUS},         /* 0x2D '-' */
    {0,         HID_KEY_PERIOD},        /* 0x2E '.' */
    {0,         HID_KEY_SLASH},         /* 0x2F '/' */
    {0,         HID_KEY_0},             /* 0x30 '0' */
    {0,         HID_KEY_1},             /* 0x31 '1' */
    {0,         HID_KEY_2},             /* 0x32 '2' */
    {0,         HID_KEY_3},             /* 0x33 '3' */
    {0,         HID_KEY_4},             /* 0x34 '4' */
    {0,         HID_KEY_5},             /* 0x35 '5' */
    {0,         HID_KEY_6},             /* 0x36 '6' */
    {0,         HID_KEY_7},             /* 0x37 '7' */
    {0,         HID_KEY_8},             /* 0x38 '8' */
    {0,         HID_KEY_9},             /* 0x39 '9' */
    {MOD_SHIFT, HID_KEY_SEMICOLON},     /* 0x3A ':' */
    {0,         HID_KEY_SEMICOLON},     /* 0x3B ';' */
    {MOD_SHIFT, HID_KEY_COMMA},         /* 0x3C '<' */
    {0,         HID_KEY_EQUAL},         /* 0x3D '=' */
    {MOD_SHIFT, HID_KEY_PERIOD},        /* 0x3E '>' */
    {MOD_SHIFT, HID_KEY_SLASH},         /* 0x3F '?' */
    {MOD_SHIFT, HID_KEY_2},             /* 0x40 '@' */
    {MOD_SHIFT, HID_KEY_A},             /* 0x41 'A' */
    {MOD_SHIFT, HID_KEY_B},             /* 0x42 'B' */
    {MOD_SHIFT, HID_KEY_C},             /* 0x43 'C' */
    {MOD_SHIFT, HID_KEY_D},             /* 0x44 'D' */
    {MOD_SHIFT, HID_KEY_E},             /* 0x45 'E' */
    {MOD_SHIFT, HID_KEY_F},             /* 0x46 'F' */
    {MOD_SHIFT, HID_KEY_G},             /* 0x47 'G' */
    {MOD_SHIFT, HID_KEY_H},             /* 0x48 'H' */
    {MOD_SHIFT, HID_KEY_I},             /* 0x49 'I' */
    {MOD_SHIFT, HID_KEY_J},             /* 0x4A 'J' */
    {MOD_SHIFT, HID_KEY_K},             /* 0x4B 'K' */
    {MOD_SHIFT, HID_KEY_L},             /* 0x4C 'L' */
    {MOD_SHIFT, HID_KEY_M},             /* 0x4D 'M' */
    {MOD_SHIFT, HID_KEY_N},             /* 0x4E 'N' */
    {MOD_SHIFT, HID_KEY_O},             /* 0x4F 'O' */
    {MOD_SHIFT, HID_KEY_P},             /* 0x50 'P' */
    {MOD_SHIFT, HID_KEY_Q},             /* 0x51 'Q' */
    {MOD_SHIFT, HID_KEY_R},             /* 0x52 'R' */
    {MOD_SHIFT, HID_KEY_S},             /* 0x53 'S' */
    {MOD_SHIFT, HID_KEY_T},             /* 0x54 'T' */
    {MOD_SHIFT, HID_KEY_U},             /* 0x55 'U' */
    {MOD_SHIFT, HID_KEY_V},             /* 0x56 'V' */
    {MOD_SHIFT, HID_KEY_W},             /* 0x57 'W' */
    {MOD_SHIFT, HID_KEY_X},             /* 0x58 'X' */
    {MOD_SHIFT, HID_KEY_Y},             /* 0x59 'Y' */
    {MOD_SHIFT, HID_KEY_Z},             /* 0x5A 'Z' */
    {0,         HID_KEY_BRACKET_LEFT},  /* 0x5B '[' */
    {0,         HID_KEY_BACKSLASH},     /* 0x5C '\\' */
    {0,         HID_KEY_BRACKET_RIGHT}, /* 0x5D ']' */
    {MOD_SHIFT, HID_KEY_6},             /* 0x5E '^' */
    {MOD_SHIFT, HID_KEY_MINUS},         /* 0x5F '_' */
    {0,         HID_KEY_GRAVE},         /* 0x60 '`' */
    {0,         HID_KEY_A},             /* 0x61 'a' */
    {0,         HID_KEY_B},             /* 0x62 'b' */
    {0,         HID_KEY_C},             /* 0x63 'c' */
    {0,         HID_KEY_D},             /* 0x64 'd' */
    {0,         HID_KEY_E},             /* 0x65 'e' */
    {0,         HID_KEY_F},             /* 0x66 'f' */
    {0,         HID_KEY_G},             /* 0x67 'g' */
    {0,         HID_KEY_H},             /* 0x68 'h' */
    {0,         HID_KEY_I},             /* 0x69 'i' */
    {0,         HID_KEY_J},             /* 0x6A 'j' */
    {0,         HID_KEY_K},             /* 0x6B 'k' */
    {0,         HID_KEY_L},             /* 0x6C 'l' */
    {0,         HID_KEY_M},             /* 0x6D 'm' */
    {0,         HID_KEY_N},             /* 0x6E 'n' */
    {0,         HID_KEY_O},             /* 0x6F 'o' */
    {0,         HID_KEY_P},             /* 0x70 'p' */
    {0,         HID_KEY_Q},             /* 0x71 'q' */
    {0,         HID_KEY_R},             /* 0x72 'r' */
    {0,         HID_KEY_S},             /* 0x73 's' */
    {0,         HID_KEY_T},             /* 0x74 't' */
    {0,         HID_KEY_U},             /* 0x75 'u' */
    {0,         HID_KEY_V},             /* 0x76 'v' */
    {0,         HID_KEY_W},             /* 0x77 'w' */
    {0,         HID_KEY_X},             /* 0x78 'x' */
    {0,         HID_KEY_Y},             /* 0x79 'y' */
    {0,         HID_KEY_Z},             /* 0x7A 'z' */
    {MOD_SHIFT, HID_KEY_BRACKET_LEFT},  /* 0x7B '{' */
    {MOD_SHIFT, HID_KEY_BACKSLASH},     /* 0x7C '|' */
    {MOD_SHIFT, HID_KEY_BRACKET_RIGHT}, /* 0x7D '}' */
    {MOD_SHIFT, HID_KEY_GRAVE},         /* 0x7E '~' */
};

#define VK_HID_LED_NUMLOCK   0x01u
#define VK_HID_LED_CAPSLOCK  0x02u
#define VK_HID_KEY_NUMLOCK   0x53u

static volatile uint8_t s_host_led_state = 0;

static uint8_t numpad_keycode_for_digit(int digit)
{
    /* USB HID keypad usage IDs: 1..9 = 0x59..0x61, 0 = 0x62 */
    return (digit == 0) ? 0x62u : (uint8_t)(0x59u + (digit - 1));
}

static bool wait_hid_ready(uint32_t timeout_ms)
{
    uint32_t waited = 0;
    while (!tud_mounted() || !tud_hid_ready()) {
        if (waited >= timeout_ms) {
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(2));
        waited += 2;
    }
    return true;
}

static bool send_key(uint8_t mod, uint8_t keycode)
{
    if (!wait_hid_ready(500)) {
        ESP_LOGW(TAG, "USB HID not ready for typing");
        return false;
    }

    uint8_t keys[6] = {keycode, 0, 0, 0, 0, 0};
    if (!tud_hid_keyboard_report(0, mod, keys)) {
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(8));

    if (!wait_hid_ready(500)) {
        return false;
    }
    if (!tud_hid_keyboard_report(0, 0, NULL)) {
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(8));
    return true;
}

static bool send_alt_numpad_ascii(unsigned char c)
{
    int digits[4] = {
        0,
        (int)(c / 100u),
        (int)((c / 10u) % 10u),
        (int)(c % 10u),
    };

    if (!wait_hid_ready(500)) {
        return false;
    }
    /* Hold Left Alt */
    if (!tud_hid_keyboard_report(0, KEYBOARD_MODIFIER_LEFTALT, NULL)) {
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(7));

    for (int i = 0; i < 4; i++) {
        uint8_t keys[6] = {numpad_keycode_for_digit(digits[i]), 0, 0, 0, 0, 0};
        if (!wait_hid_ready(500) ||
            !tud_hid_keyboard_report(0, KEYBOARD_MODIFIER_LEFTALT, keys)) {
            if (wait_hid_ready(200)) {
                tud_hid_keyboard_report(0, 0, NULL);
            }
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(7));

        /* Release digit key while keeping Left Alt held */
        if (!wait_hid_ready(500) ||
            !tud_hid_keyboard_report(0, KEYBOARD_MODIFIER_LEFTALT, NULL)) {
            if (wait_hid_ready(200)) {
                tud_hid_keyboard_report(0, 0, NULL);
            }
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(7));
    }

    /* Release Left Alt so Windows commits the ASCII character */
    if (!wait_hid_ready(500) || !tud_hid_keyboard_report(0, 0, NULL)) {
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(8));
    return true;
}

bool vk_hid_keyboard_is_ready(void)
{
    return tud_mounted() && tud_hid_ready();
}

void vk_hid_keyboard_set_led_state(uint8_t led_bitmap)
{
    s_host_led_state = led_bitmap;
}

uint8_t vk_hid_keyboard_get_led_state(void)
{
    return s_host_led_state;
}

bool vk_hid_keyboard_begin_typing(bool win_alt_mode, bool *out_toggled_numlock)
{
    if (out_toggled_numlock) {
        *out_toggled_numlock = false;
    }
    if (win_alt_mode && !(s_host_led_state & VK_HID_LED_NUMLOCK)) {
        if (!send_key(0, VK_HID_KEY_NUMLOCK)) {
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(30));
        if (out_toggled_numlock) {
            *out_toggled_numlock = true;
        }
    }
    return true;
}

void vk_hid_keyboard_end_typing(bool toggled_numlock)
{
    if (toggled_numlock) {
        vTaskDelay(pdMS_TO_TICKS(20));
        send_key(0, VK_HID_KEY_NUMLOCK);
    }
}

bool vk_hid_keyboard_press_special(uint8_t hid_keycode)
{
    return send_key(0, hid_keycode);
}

bool vk_hid_keyboard_type_ascii_mode(const char *str, bool win_alt_mode)
{
    if (!str) {
        return false;
    }
    bool caps_on = (s_host_led_state & VK_HID_LED_CAPSLOCK) != 0;

    for (size_t i = 0; str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c == '\t') {
            if (!send_key(0, VK_HID_KEY_TAB)) return false;
        } else if (c == '\n' || c == '\r') {
            if (!send_key(0, VK_HID_KEY_ENTER)) return false;
        } else if (c >= 0x20 && c <= 0x7E) {
            if (win_alt_mode) {
                if (!send_alt_numpad_ascii(c)) return false;
            } else {
                vk_hid_map_t m = s_ascii_map[c - 0x20];
                if (caps_on && ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                    m.mod ^= MOD_SHIFT;
                }
                if (!send_key(m.mod, m.keycode)) return false;
            }
        }
    }
    return true;
}

bool vk_hid_keyboard_type_ascii(const char *str)
{
    return vk_hid_keyboard_type_ascii_mode(str, false);
}
