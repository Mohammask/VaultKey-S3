#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VK_CTAPHID_PKT_SIZE     64

esp_err_t vk_ctaphid_init(void);
void vk_ctaphid_on_rx(const uint8_t *pkt, size_t len);
void vk_ctaphid_on_tx_complete(void);

#ifdef __cplusplus
}
#endif
