#pragma once

#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Optional capacitive pad used only to confirm a pending request (never to lock). */
esp_err_t vk_touch_pad_init(void);

/* True while a finger is on the pad; false if the pad is unavailable. Call it regularly
 * from one task, so it can also recover from a lasting shift of the untouched level. */
bool vk_touch_pad_is_touched(void);

#ifdef __cplusplus
}
#endif
