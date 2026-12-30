#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "esp_err.h"
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VK_MAX_TITLE_LEN        64
#define VK_MAX_USER_LEN         96
#define VK_MAX_PASS_LEN         128
#define VK_MAX_DOMAIN_LEN       96
#define VK_MAX_PKG_LEN          96
#define VK_MAX_TOTP_B32_LEN     96
#define VK_MAX_TAG_LEN          25
#define VK_MAX_ENTRIES          256
#define VK_MAX_BACKUP_SIZE      (512 * 1024)

typedef struct {
    uint32_t id;
    char title[VK_MAX_TITLE_LEN];
    char user[VK_MAX_USER_LEN];
    char domain[VK_MAX_DOMAIN_LEN];
    char pkg[VK_MAX_PKG_LEN];
    char tag[VK_MAX_TAG_LEN];
    bool pinned;
    bool has_totp;
    uint8_t totp_digits;
    uint16_t totp_period;
} vk_entry_meta_t;

typedef struct {
    vk_entry_meta_t meta;
    char pass[VK_MAX_PASS_LEN];
} vk_entry_public_t;

typedef struct {
    uint32_t id;
    char title[VK_MAX_TITLE_LEN];
    char user[VK_MAX_USER_LEN];
    char pass[VK_MAX_PASS_LEN];
    char domain[VK_MAX_DOMAIN_LEN];
    char pkg[VK_MAX_PKG_LEN];
    bool has_tag_field;
    char tag[VK_MAX_TAG_LEN];
    bool has_pinned_field;
    bool pinned;
    bool has_totp_field;
    char totp_secret[VK_MAX_TOTP_B32_LEN];
    uint8_t totp_digits;
    uint16_t totp_period;
} vk_entry_upsert_t;

esp_err_t vk_storage_init(void);

vk_lock_state_t vk_storage_get_lock_state(void);
vk_lock_state_t vk_storage_get_lock_state_for(vk_transport_id_t transport);
bool vk_storage_is_unlocked_for(vk_transport_id_t transport);
bool vk_storage_copy_vek_if_unlocked(uint8_t out_vek[VK_VEK_LEN]);

/* Free space for vault files. SIZE_MAX when it cannot be read: the write itself then decides. Takes no vault lock. */
size_t vk_storage_free_bytes(void);
uint32_t vk_storage_get_entry_count(void);
uint32_t vk_storage_get_entry_count_for(vk_transport_id_t transport);
void vk_storage_touch_activity(void);

vk_status_t vk_storage_init_vault(vk_transport_id_t transport, const char *password);
vk_status_t vk_storage_unlock(vk_transport_id_t transport, const char *password, uint32_t *out_retry_after_sec);
vk_status_t vk_storage_change_master_password(vk_transport_id_t transport,
                                              const char *current_password,
                                              const char *new_password,
                                              uint32_t *out_retry_after_sec);
vk_status_t vk_storage_verify_master_password(vk_transport_id_t transport,
                                              const char *password,
                                              uint32_t *out_retry_after_sec);
vk_status_t vk_storage_lock_for(vk_transport_id_t transport);
void vk_storage_lock(void);
void vk_storage_on_session_closed(vk_transport_id_t transport);

vk_status_t vk_storage_list_entries(vk_transport_id_t transport, vk_entry_meta_t *out_list, size_t max_items, size_t *out_count);
vk_status_t vk_storage_get_entry(vk_transport_id_t transport, uint32_t id, vk_entry_public_t *out_entry);
vk_status_t vk_storage_upsert_entry(vk_transport_id_t transport, const vk_entry_upsert_t *req, uint32_t *out_id);
vk_status_t vk_storage_delete_entry(vk_transport_id_t transport, uint32_t id);

vk_status_t vk_storage_get_totp_code(vk_transport_id_t transport, uint32_t id, char *out_code, size_t code_buf_len, uint32_t *out_remaining_sec);
vk_status_t vk_storage_get_autotype_strings(vk_transport_id_t transport, uint32_t id,
                                            char *out_user, size_t user_len,
                                            char *out_pass, size_t pass_len,
                                            bool *out_has_totp);

vk_status_t vk_storage_export_begin(vk_transport_id_t transport, uint32_t *out_total_size, char out_sha256_hex[65]);
vk_status_t vk_storage_export_chunk(vk_transport_id_t transport, uint32_t offset, uint8_t *out_buf, size_t max_len, size_t *out_len);
vk_status_t vk_storage_import_begin(vk_transport_id_t transport, uint32_t total_size, const char *sha256_hex);
vk_status_t vk_storage_import_chunk(vk_transport_id_t transport, uint32_t offset, const uint8_t *data, size_t data_len, bool *out_completed);
vk_status_t vk_storage_import_confirm(vk_transport_id_t transport, bool touched);

#ifdef __cplusplus
}
#endif
