#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

void vk_totp_set_unix_time(int64_t unix_time_sec);
bool vk_totp_is_time_synced(void);

bool vk_totp_validate_base32(const char *b32);

vk_status_t vk_totp_compute(const char *base32_secret,
                            uint8_t digits,
                            uint16_t period,
                            char *out_code,
                            size_t out_code_len,
                            uint32_t *out_remaining_sec);

#ifdef __cplusplus
}
#endif
