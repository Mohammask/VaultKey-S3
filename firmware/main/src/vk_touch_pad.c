#include "vk_touch_pad.h"
#include "sdkconfig.h"

#ifdef CONFIG_VAULTKEY_TOUCH_PAD
#include "driver/touch_sens.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_timer.h"

static const char *TAG = "vk_touch_pad";

/* On ESP32-S3 touch channel N is GPIO N (1-14). */
#define PAD_CHANNEL         CONFIG_VAULTKEY_TOUCH_PAD_GPIO
#define INIT_SCANS          5
#define INIT_SCAN_TIMEOUT   200
#define RELEARN_AFTER_US    10000000LL

static touch_sensor_handle_t s_sens = NULL;
static touch_channel_handle_t s_chan = NULL;
static bool s_ready = false;
static uint32_t s_threshold = 0;
static int64_t s_touched_since_us = 0;

esp_err_t vk_touch_pad_init(void)
{
    touch_sensor_sample_config_t sample_cfg[1] = {
        TOUCH_SENSOR_V2_DEFAULT_SAMPLE_CONFIG(500, TOUCH_VOLT_LIM_L_0V5, TOUCH_VOLT_LIM_H_2V2),
    };
    touch_sensor_config_t sens_cfg = TOUCH_SENSOR_DEFAULT_BASIC_CONFIG(1, sample_cfg);
    ESP_RETURN_ON_ERROR(touch_sensor_new_controller(&sens_cfg, &s_sens), TAG, "controller");

    touch_channel_config_t chan_cfg = {
        .active_thresh = {2000},
        .charge_speed = TOUCH_CHARGE_SPEED_7,
        .init_charge_volt = TOUCH_INIT_CHARGE_VOLT_DEFAULT,
    };
    ESP_RETURN_ON_ERROR(touch_sensor_new_channel(s_sens, PAD_CHANNEL, &chan_cfg, &s_chan), TAG, "channel");

    touch_sensor_filter_config_t filter_cfg = TOUCH_SENSOR_DEFAULT_FILTER_CONFIG();
    ESP_RETURN_ON_ERROR(touch_sensor_config_filter(s_sens, &filter_cfg), TAG, "filter");

    /* Measure the untouched level, then derive the hardware threshold from it. The hardware
     * stops adjusting its benchmark while the pad is active, so a long touch is not "learned". */
    ESP_RETURN_ON_ERROR(touch_sensor_enable(s_sens), TAG, "enable");
    for (int i = 0; i < INIT_SCANS; i++) {
        ESP_RETURN_ON_ERROR(touch_sensor_trigger_oneshot_scanning(s_sens, INIT_SCAN_TIMEOUT), TAG, "scan");
    }
    ESP_RETURN_ON_ERROR(touch_sensor_disable(s_sens), TAG, "disable");
    uint32_t benchmark[1] = {0};
    ESP_RETURN_ON_ERROR(touch_channel_read_data(s_chan, TOUCH_CHAN_DATA_TYPE_BENCHMARK, benchmark), TAG, "read");
    ESP_RETURN_ON_FALSE(benchmark[0] > 0, ESP_ERR_INVALID_STATE, TAG, "no reading");
    s_threshold = (uint32_t)(((uint64_t)benchmark[0] * CONFIG_VAULTKEY_TOUCH_PAD_THRESHOLD_PERCENT) / 100u);
    chan_cfg.active_thresh[0] = s_threshold;
    ESP_RETURN_ON_ERROR(touch_sensor_reconfig_channel(s_chan, &chan_cfg), TAG, "threshold");

    ESP_RETURN_ON_ERROR(touch_sensor_enable(s_sens), TAG, "enable");
    ESP_RETURN_ON_ERROR(touch_sensor_start_continuous_scanning(s_sens), TAG, "start");
    s_ready = true;
    ESP_LOGI(TAG, "Touch pad on GPIO %d: benchmark=%u threshold=+%u", PAD_CHANNEL,
             (unsigned)benchmark[0], (unsigned)s_threshold);
    return ESP_OK;
}

bool vk_touch_pad_is_touched(void)
{
    uint32_t smooth[1] = {0};
    uint32_t benchmark[1] = {0};
    if (!s_ready ||
        touch_channel_read_data(s_chan, TOUCH_CHAN_DATA_TYPE_SMOOTH, smooth) != ESP_OK ||
        touch_channel_read_data(s_chan, TOUCH_CHAN_DATA_TYPE_BENCHMARK, benchmark) != ESP_OK) {
        return false;
    }

    int64_t now_us = esp_timer_get_time();
    if (smooth[0] <= benchmark[0] + s_threshold) {
        s_touched_since_us = 0;
        return false;
    }
    if (s_touched_since_us == 0) {
        s_touched_since_us = now_us;
    } else if (now_us - s_touched_since_us >= RELEARN_AFTER_US) {
        /* The hardware freezes the benchmark while the pad reads active, so a lasting shift
         * (moved wire, squeezed case) would look like an endless touch. Relearn the level. */
        const touch_chan_benchmark_config_t reset = { .do_reset = true };
        touch_channel_config_benchmark(s_chan, &reset);
        s_touched_since_us = 0;
    }
    return true;
}
#endif
