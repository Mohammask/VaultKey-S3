#include "vk_totp.h"
#include "vk_crypto.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

static volatile bool s_time_synced = false;

void vk_totp_set_unix_time(int64_t unix_time_sec)
{
    if (unix_time_sec <= 0) {
        return;
    }
    struct timeval tv = {
        .tv_sec = (time_t)unix_time_sec,
        .tv_usec = 0,
    };
    settimeofday(&tv, NULL);
    s_time_synced = true;
}

bool vk_totp_is_time_synced(void)
{
    return s_time_synced;
}

static int base32_char_val(char c)
{
    unsigned char uc = (unsigned char)toupper((unsigned char)c);
    if (uc >= 'A' && uc <= 'Z') {
        return (int)(uc - 'A');
    }
    if (uc >= '2' && uc <= '7') {
        return (int)(uc - '2' + 26);
    }
    return -1;
}

static int base32_decode(const char *in, uint8_t *out, size_t max_out, size_t *out_len)
{
    if (!in || !out || !out_len) {
        return -1;
    }

    uint32_t buffer = 0;
    int bits_left = 0;
    size_t count = 0;

    for (size_t i = 0; in[i] != '\0'; i++) {
        char c = in[i];
        if (c == ' ' || c == '-' || c == '=') {
            continue;
        }
        int val = base32_char_val(c);
        if (val < 0) {
            return -1;
        }
        buffer = (buffer << 5) | (uint32_t)val;
        bits_left += 5;
        if (bits_left >= 8) {
            if (count >= max_out) {
                return -1;
            }
            out[count++] = (uint8_t)((buffer >> (bits_left - 8)) & 0xFFu);
            bits_left -= 8;
        }
    }

    if (count == 0) {
        return -1;
    }
    *out_len = count;
    return 0;
}

bool vk_totp_validate_base32(const char *b32)
{
    uint8_t tmp[64];
    size_t len = 0;
    bool ok = (base32_decode(b32, tmp, sizeof(tmp), &len) == 0);
    vk_crypto_zeroize(tmp, sizeof(tmp));
    return ok;
}

vk_status_t vk_totp_compute(const char *base32_secret,
                            uint8_t digits,
                            uint16_t period,
                            char *out_code,
                            size_t out_code_len,
                            uint32_t *out_remaining_sec)
{
    if (!s_time_synced) {
        return VK_STATUS_ERR_NO_TIME;
    }
    if (!base32_secret || !out_code || out_code_len < 9) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    if (period == 0) {
        period = 30;
    }
    if (digits != 6 && digits != 8) {
        digits = 6;
    }

    uint8_t raw_secret[64];
    size_t secret_len = 0;
    if (base32_decode(base32_secret, raw_secret, sizeof(raw_secret), &secret_len) != 0) {
        vk_crypto_zeroize(raw_secret, sizeof(raw_secret));
        return VK_STATUS_ERR_BAD_FORMAT;
    }

    time_t now = time(NULL);
    if (now <= 0) {
        vk_crypto_zeroize(raw_secret, sizeof(raw_secret));
        return VK_STATUS_ERR_NO_TIME;
    }

    uint64_t counter = (uint64_t)now / period;
    uint8_t msg[8];
    for (int i = 7; i >= 0; i--) {
        msg[i] = (uint8_t)(counter & 0xFFu);
        counter >>= 8;
    }

    uint8_t hmac[20];
    esp_err_t rc = vk_crypto_hmac_sha1(raw_secret, secret_len, msg, sizeof(msg), hmac);
    vk_crypto_zeroize(raw_secret, sizeof(raw_secret));
    if (rc != ESP_OK) {
        vk_crypto_zeroize(hmac, sizeof(hmac));
        return VK_STATUS_ERR_STORAGE;
    }

    uint8_t offset = hmac[19] & 0x0Fu;
    uint32_t bin_code = ((uint32_t)(hmac[offset] & 0x7Fu) << 24)
                      | ((uint32_t)hmac[offset + 1] << 16)
                      | ((uint32_t)hmac[offset + 2] << 8)
                      | ((uint32_t)hmac[offset + 3]);
    vk_crypto_zeroize(hmac, sizeof(hmac));

    uint32_t mod = (digits == 8) ? 100000000u : 1000000u;
    uint32_t otp = bin_code % mod;
    snprintf(out_code, out_code_len, "%0*u", (int)digits, (unsigned)otp);

    if (out_remaining_sec) {
        *out_remaining_sec = (uint32_t)(period - ((uint64_t)now % period));
    }

    return VK_STATUS_OK;
}
