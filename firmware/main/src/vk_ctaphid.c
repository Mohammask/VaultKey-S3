#include "vk_ctaphid.h"
#include "vk_ctap2.h"
#include "vk_usb.h"
#include "vk_ux.h"

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <stdio.h>
#include <string.h>

static const char *TAG = "vk_ctaphid";

#define CTAPHID_BROADCAST_CID   0xFFFFFFFFu
#define CTAPHID_CMD_PING        0x01
#define CTAPHID_CMD_MSG         0x03
#define CTAPHID_CMD_LOCK        0x04
#define CTAPHID_CMD_INIT        0x06
#define CTAPHID_CMD_WINK        0x08
#define CTAPHID_CMD_CBOR        0x10
#define CTAPHID_CMD_CANCEL      0x11
#define CTAPHID_CMD_KEEPALIVE   0x3B
#define CTAPHID_CMD_ERROR       0x3F

#define CTAPHID_CAP_WINK        0x01
#define CTAPHID_CAP_CBOR        0x04
#define CTAPHID_CAP_NMSG        0x08 /* Pure CTAP2 (no legacy U2F CTAPHID_MSG) */

#define CTAPHID_MAX_MSG_LEN     2048u
#define CTAPHID_INIT_DATA_LEN   57u
#define CTAPHID_CONT_DATA_LEN   59u
#define CTAPHID_CONT_TMO_US     500000LL

typedef struct {
    uint8_t pkt[VK_CTAPHID_PKT_SIZE];
} ctaphid_rx_item_t;

static QueueHandle_t s_rx_queue = NULL;
static SemaphoreHandle_t s_tx_done = NULL;
static uint32_t s_next_cid = 1;
static volatile bool s_cancel_flag = false;
static volatile bool s_busy = false;
static volatile uint32_t s_active_cid = 0;

/* Reassembly state (accessed solely by vk_fido task) */
static bool s_rx_active = false;
static uint32_t s_rx_cid = 0;
static uint8_t s_rx_cmd = 0;
static uint16_t s_rx_total = 0;
static uint16_t s_rx_got = 0;
static uint8_t s_rx_seq = 0;
static int64_t s_rx_last_us = 0;
static uint8_t *s_rx_buf = NULL;
static uint8_t *s_tx_buf = NULL;

static void send_packet(const uint8_t pkt[VK_CTAPHID_PKT_SIZE])
{
    if (!vk_usb_is_mounted()) {
        return;
    }
    xSemaphoreTake(s_tx_done, 0); /* Drain stale signal */
    if (vk_usb_fido_send(pkt, VK_CTAPHID_PKT_SIZE) == ESP_OK) {
        xSemaphoreTake(s_tx_done, pdMS_TO_TICKS(250));
    }
}

static void send_msg(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len)
{
    uint8_t pkt[VK_CTAPHID_PKT_SIZE];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = (uint8_t)((cid >> 24) & 0xFFu);
    pkt[1] = (uint8_t)((cid >> 16) & 0xFFu);
    pkt[2] = (uint8_t)((cid >> 8) & 0xFFu);
    pkt[3] = (uint8_t)(cid & 0xFFu);
    pkt[4] = (uint8_t)(cmd | 0x80u);
    pkt[5] = (uint8_t)((len >> 8) & 0xFFu);
    pkt[6] = (uint8_t)(len & 0xFFu);

    size_t first = (len > CTAPHID_INIT_DATA_LEN) ? CTAPHID_INIT_DATA_LEN : len;
    if (first > 0) {
        memcpy(pkt + 7, data, first);
    }
    send_packet(pkt);

    size_t off = first;
    uint8_t seq = 0;
    while (off < len && seq < 128u) {
        memset(pkt + 4, 0, VK_CTAPHID_PKT_SIZE - 4);
        pkt[4] = seq++;
        size_t chunk = len - off;
        if (chunk > CTAPHID_CONT_DATA_LEN) {
            chunk = CTAPHID_CONT_DATA_LEN;
        }
        memcpy(pkt + 5, data + off, chunk);
        send_packet(pkt);
        off += chunk;
    }
}

static void send_error(uint32_t cid, uint8_t err_code)
{
    vk_ctap2_trace_record("TXERR", err_code, NULL);
    send_msg(cid, CTAPHID_CMD_ERROR, &err_code, 1);
}

static void keepalive_sender(void *ctx, uint8_t status)
{
    uint32_t cid = *(const uint32_t *)ctx;
    send_msg(cid, CTAPHID_CMD_KEEPALIVE, &status, 1);
}

static void dispatch_message(uint32_t cid, uint8_t cmd, const uint8_t *payload, size_t len)
{
    switch (cmd) {
    case CTAPHID_CMD_INIT: {
        if (len != 8) {
            send_error(cid, CTAP1_ERR_INVALID_LENGTH);
            return;
        }
        uint32_t assigned = (cid == CTAPHID_BROADCAST_CID) ? s_next_cid++ : cid;
        if (s_next_cid == 0 || s_next_cid == CTAPHID_BROADCAST_CID) {
            s_next_cid = 1;
        }
        uint8_t rsp[17];
        memcpy(rsp, payload, 8); /* Echo nonce */
        rsp[8]  = (uint8_t)((assigned >> 24) & 0xFFu);
        rsp[9]  = (uint8_t)((assigned >> 16) & 0xFFu);
        rsp[10] = (uint8_t)((assigned >> 8) & 0xFFu);
        rsp[11] = (uint8_t)(assigned & 0xFFu);
        rsp[12] = 2; /* CTAPHID protocol version */
        rsp[13] = 1; /* Device major */
        rsp[14] = 2; /* Device minor */
        rsp[15] = 3; /* Device build */
        rsp[16] = CTAPHID_CAP_WINK | CTAPHID_CAP_CBOR | CTAPHID_CAP_NMSG;
        vk_ctap2_trace_record("INIT", 0x00, "ok");
        send_msg(cid, CTAPHID_CMD_INIT, rsp, sizeof(rsp));
        break;
    }

    case CTAPHID_CMD_PING:
        send_msg(cid, CTAPHID_CMD_PING, payload, len);
        break;

    case CTAPHID_CMD_WINK:
        vk_ux_wink();
        send_msg(cid, CTAPHID_CMD_WINK, NULL, 0);
        break;

    case CTAPHID_CMD_LOCK:
        send_msg(cid, CTAPHID_CMD_LOCK, NULL, 0);
        break;

    case CTAPHID_CMD_CANCEL:
        s_cancel_flag = true;
        break;

    case CTAPHID_CMD_CBOR: {
        s_cancel_flag = false;
        s_busy = true;
        s_active_cid = cid;
        uint32_t cid_copy = cid;
        size_t rsp_len = vk_ctap2_handle_cbor(
            payload, len,
            s_tx_buf, CTAPHID_MAX_MSG_LEN,
            &s_cancel_flag,
            keepalive_sender, &cid_copy
        );
        s_busy = false;
        s_active_cid = 0;
        send_msg(cid, CTAPHID_CMD_CBOR, s_tx_buf, rsp_len);
        break;
    }

    case CTAPHID_CMD_MSG:
        /* CTAP2-only authenticator: answer legacy U2F/CTAP1 probes immediately */
        ESP_LOGI(TAG, "CTAPHID_MSG probe -> CTAP1_ERR_INVALID_COMMAND");
        vk_ctap2_trace_record("MSG", CTAP1_ERR_INVALID_COMMAND, "inv_cmd");
        send_error(cid, CTAP1_ERR_INVALID_COMMAND);
        break;

    default:
        vk_ctap2_trace_record("HID", CTAP1_ERR_INVALID_COMMAND, "unk");
        send_error(cid, CTAP1_ERR_INVALID_COMMAND);
        break;
    }
}

static void vk_fido_task(void *arg)
{
    (void)arg;
    ctaphid_rx_item_t item;
    vk_ctap2_self_test();

    while (1) {
        if (xQueueReceive(s_rx_queue, &item, pdMS_TO_TICKS(100)) != pdTRUE) {
            if (s_rx_active && (esp_timer_get_time() - s_rx_last_us) > CTAPHID_CONT_TMO_US) {
                send_error(s_rx_cid, CTAP1_ERR_TIMEOUT);
                s_rx_active = false;
            }
            continue;
        }

        const uint8_t *p = item.pkt;
        uint32_t cid = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
        if (cid == 0) {
            send_error(0, CTAP1_ERR_INVALID_CHANNEL);
            continue;
        }

        bool is_init = (p[4] & 0x80u) != 0;
        if (is_init) {
            uint8_t cmd = p[4] & 0x7Fu;
            uint16_t bcnt = (uint16_t)(((uint16_t)p[5] << 8) | p[6]);

            /* Trace incoming CTAPHID_CBOR header before any busy/len check or reassembly */
            if (cmd == CTAPHID_CMD_CBOR) {
                uint8_t cbor_cmd = (bcnt > 0u) ? p[7] : 0xFFu;
                char len_detail[16];
                snprintf(len_detail, sizeof(len_detail), "len=%u", (unsigned)bcnt);
                vk_ctap2_trace_record("RX", cbor_cmd, len_detail);
            }

            /* Clear stale continuation buffer on timeout even if another CID arrives */
            if (s_rx_active && (esp_timer_get_time() - s_rx_last_us) > CTAPHID_CONT_TMO_US) {
                send_error(s_rx_cid, CTAP1_ERR_TIMEOUT);
                s_rx_active = false;
            }

            /* Broadcast CTAPHID_INIT (0xFFFFFFFF) always allocates cleanly (Android GmsCore) */
            if (cmd == CTAPHID_CMD_INIT && (cid == CTAPHID_BROADCAST_CID || (s_rx_active && s_rx_cid == cid))) {
                s_rx_active = false;
            }
            if (s_rx_active && s_rx_cid != cid) {
                send_error(cid, CTAP1_ERR_CHANNEL_BUSY);
                continue;
            }
            if (bcnt > CTAPHID_MAX_MSG_LEN) {
                send_error(cid, CTAP1_ERR_INVALID_LENGTH);
                continue;
            }
            if (bcnt <= CTAPHID_INIT_DATA_LEN) {
                memcpy(s_rx_buf, p + 7, bcnt);
                s_rx_active = false;
                dispatch_message(cid, cmd, s_rx_buf, bcnt);
            } else {
                memcpy(s_rx_buf, p + 7, CTAPHID_INIT_DATA_LEN);
                s_rx_active = true;
                s_rx_cid = cid;
                s_rx_cmd = cmd;
                s_rx_total = bcnt;
                s_rx_got = CTAPHID_INIT_DATA_LEN;
                s_rx_seq = 0;
                s_rx_last_us = esp_timer_get_time();
            }
        } else {
            uint8_t seq = p[4];
            if (!s_rx_active || cid != s_rx_cid) {
                continue; /* Spurious continuation packet ignored per spec */
            }
            if (seq != s_rx_seq) {
                send_error(cid, CTAP1_ERR_INVALID_SEQ);
                s_rx_active = false;
                continue;
            }
            size_t rem = (size_t)(s_rx_total - s_rx_got);
            size_t take = (rem > CTAPHID_CONT_DATA_LEN) ? CTAPHID_CONT_DATA_LEN : rem;
            memcpy(s_rx_buf + s_rx_got, p + 5, take);
            s_rx_got += (uint16_t)take;
            s_rx_seq++;
            s_rx_last_us = esp_timer_get_time();

            if (s_rx_got >= s_rx_total) {
                uint8_t done_cmd = s_rx_cmd;
                uint16_t done_len = s_rx_total;
                s_rx_active = false;
                dispatch_message(cid, done_cmd, s_rx_buf, done_len);
            }
        }
    }
}

esp_err_t vk_ctaphid_init(void)
{
    s_rx_buf = heap_caps_malloc(CTAPHID_MAX_MSG_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_tx_buf = heap_caps_malloc(CTAPHID_MAX_MSG_LEN, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_rx_buf) s_rx_buf = malloc(CTAPHID_MAX_MSG_LEN);
    if (!s_tx_buf) s_tx_buf = malloc(CTAPHID_MAX_MSG_LEN);
    if (!s_rx_buf || !s_tx_buf) {
        return ESP_ERR_NO_MEM;
    }

    s_rx_queue = xQueueCreate(40, sizeof(ctaphid_rx_item_t));
    s_tx_done = xSemaphoreCreateBinary();
    if (!s_rx_queue || !s_tx_done) {
        return ESP_ERR_NO_MEM;
    }

    ESP_ERROR_CHECK(vk_ctap2_init());
    /* 10 KB stack for P-256 ECDSA/ECDH/CBOR/JSON/LittleFS operations */
    BaseType_t ok = xTaskCreate(vk_fido_task, "vk_fido", 10240, NULL, 5, NULL);
    if (ok != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "CTAPHID + CTAP2.0 engine ready (EP3 IN/OUT 64B)");
    return ESP_OK;
}

void vk_ctaphid_on_rx(const uint8_t *pkt, size_t len)
{
    if (!pkt || len < VK_CTAPHID_PKT_SIZE || !s_rx_queue) {
        return;
    }
    /* Intercept CTAPHID_CANCEL immediately so blocking touch wait unwinds right away */
    if ((pkt[4] & 0x80u) != 0 && (pkt[4] & 0x7Fu) == CTAPHID_CMD_CANCEL) {
        s_cancel_flag = true;
        vk_ctap2_trace_record("CAN", 0x00, "rx");
        return;
    }
    ctaphid_rx_item_t item;
    memcpy(item.pkt, pkt, VK_CTAPHID_PKT_SIZE);
    xQueueSend(s_rx_queue, &item, 0);
}

void vk_ctaphid_on_tx_complete(void)
{
    if (s_tx_done) {
        xSemaphoreGive(s_tx_done);
    }
}
