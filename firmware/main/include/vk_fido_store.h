#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VK_FIDO_AAGUID_LEN          16
#define VK_FIDO_KEY_LEN             32
#define VK_FIDO_CRED_ID_LEN         32
#define VK_FIDO_NONDISC_CRED_LEN    (16 + 12 + 32 + 32) /* tag + nonce + priv32 + rpIdHash32 */
#define VK_FIDO_MAX_PASSKEYS        64
#define VK_FIDO_PIN_MIN_RETRIES     3u
#define VK_FIDO_PIN_MAX_RETRIES     8u

#define VK_FIDO_RP_ID_MAX           96
#define VK_FIDO_RP_NAME_MAX         64
#define VK_FIDO_USER_ID_MAX         64
#define VK_FIDO_USER_NAME_MAX       96
#define VK_FIDO_USER_DISP_MAX       96

#define VK_FIDO_META_PATH           "/vault/fido_meta.bin"
#define VK_FIDO_META_TMP_PATH       "/vault/fido_meta.tmp"
#define VK_FIDO_PASSKEYS_PATH       "/vault/passkeys.bin"
#define VK_FIDO_PASSKEYS_TMP_PATH   "/vault/passkeys.tmp"

typedef struct {
    uint32_t id;
    char rp_id[VK_FIDO_RP_ID_MAX];
    char rp_name[VK_FIDO_RP_NAME_MAX];
    char user_name[VK_FIDO_USER_NAME_MAX];
    char user_display_name[VK_FIDO_USER_DISP_MAX];
    uint32_t sign_count;
    int64_t created_at;
} vk_passkey_meta_t;

typedef struct {
    uint32_t id;
    bool is_discoverable;
    uint8_t cred_id[VK_FIDO_NONDISC_CRED_LEN];
    size_t cred_id_len;
    uint8_t rp_id_hash[32];
    char rp_id[VK_FIDO_RP_ID_MAX];
    char rp_name[VK_FIDO_RP_NAME_MAX];
    uint8_t user_id[VK_FIDO_USER_ID_MAX];
    size_t user_id_len;
    char user_name[VK_FIDO_USER_NAME_MAX];
    char user_display_name[VK_FIDO_USER_DISP_MAX];
    uint8_t priv_key[32];
    uint32_t sign_count;
    int64_t created_at;
} vk_passkey_record_t;

extern const uint8_t VK_FIDO_AAGUID[VK_FIDO_AAGUID_LEN];

esp_err_t vk_fido_store_init(void);
void vk_fido_store_lock(void);
bool vk_fido_store_try_lock(void);
void vk_fido_store_on_vault_unlocked(const uint8_t vek[VK_VEK_LEN]);
void vk_fido_store_on_vault_locked(void);
bool vk_fido_store_is_key_unlocked(void);

bool vk_fido_store_is_pin_set(void);
uint8_t vk_fido_store_get_pin_retries(void);
uint8_t vk_fido_store_get_pin_max_retries(void);
esp_err_t vk_fido_store_set_pin_max_retries(uint8_t max_retries);
esp_err_t vk_fido_store_set_pin_max_retries_and_reset(uint8_t max_retries);
bool vk_fido_store_has_meta(void);
uint32_t vk_fido_store_get_passkey_count(void);
int64_t vk_fido_store_get_boot_time_us(void);

/* PIN management (CTAP2 PIN Protocol v1) */
typedef void (*vk_fido_progress_cb_t)(void *ctx);

esp_err_t vk_fido_store_set_pin(const uint8_t pin_hash16[16], const uint8_t *opt_vek);
esp_err_t vk_fido_store_set_pin_ex(const uint8_t pin_hash16[16], const uint8_t *opt_vek,
                                   vk_fido_progress_cb_t progress_cb, void *progress_ctx);
/* Returns ESP_OK, ESP_ERR_INVALID_RESPONSE (bad PIN), ESP_ERR_NOT_ALLOWED (blocked), or ESP_ERR_INVALID_STATE */
esp_err_t vk_fido_store_verify_pin_and_unlock(const uint8_t pin_hash16[16], const uint8_t *opt_vek);
esp_err_t vk_fido_store_verify_pin_and_unlock_ex(const uint8_t pin_hash16[16], const uint8_t *opt_vek,
                                                 vk_fido_progress_cb_t progress_cb, void *progress_ctx);
esp_err_t vk_fido_store_change_pin(const uint8_t old_pin_hash16[16], const uint8_t new_pin_hash16[16], const uint8_t *opt_vek);
esp_err_t vk_fido_store_change_pin_ex(const uint8_t old_pin_hash16[16], const uint8_t new_pin_hash16[16], const uint8_t *opt_vek,
                                      vk_fido_progress_cb_t progress_cb, void *progress_ctx);
/* Non-destructive recovery using authenticated VEK: re-wraps FIDO_KEY with new PIN, resets retries, keeps passkeys.bin intact */
esp_err_t vk_fido_store_recover_pin_with_vek(const uint8_t new_pin_hash16[16], const uint8_t vek[VK_VEK_LEN]);

/* Credential operations (require FIDO_KEY unlocked in SRAM) */
esp_err_t vk_fido_store_save_discoverable(const vk_passkey_record_t *rec, uint32_t *out_id);
esp_err_t vk_fido_store_wrap_nondisc_with_key(const uint8_t key[VK_FIDO_KEY_LEN],
                                              const uint8_t priv32[32], const uint8_t rp_id_hash[32],
                                              uint8_t out_cred_id[VK_FIDO_NONDISC_CRED_LEN]);
esp_err_t vk_fido_store_unwrap_nondisc_with_key(const uint8_t key[VK_FIDO_KEY_LEN],
                                                const uint8_t *cred_id, size_t cred_id_len,
                                                const uint8_t expected_rp_id_hash[32],
                                                uint8_t out_priv32[32]);
esp_err_t vk_fido_store_wrap_nondisc_cred(const uint8_t priv32[32], const uint8_t rp_id_hash[32],
                                          uint8_t out_cred_id[VK_FIDO_NONDISC_CRED_LEN]);
esp_err_t vk_fido_store_unwrap_nondisc_cred(const uint8_t *cred_id, size_t cred_id_len,
                                            const uint8_t expected_rp_id_hash[32],
                                            uint8_t out_priv32[32]);

esp_err_t vk_fido_store_find_by_rp(const uint8_t rp_id_hash[32],
                                   vk_passkey_record_t *out_arr,
                                   size_t max_items,
                                   size_t *out_count);
bool vk_fido_store_find_by_cred_id(const uint8_t rp_id_hash[32],
                                   const uint8_t *cred_id, size_t cred_id_len,
                                   vk_passkey_record_t *out_rec);
esp_err_t vk_fido_store_bump_sign_count(uint32_t id, bool is_discoverable, uint32_t *out_new_count);

/* Companion app management (when vault unlocked) */
vk_status_t vk_fido_store_list_meta(vk_passkey_meta_t *out_list, size_t max_items, size_t *out_count);
vk_status_t vk_fido_store_delete_by_id(uint32_t id);

/* Factory reset of FIDO2 credentials & PIN only (does not touch password vault) */
esp_err_t vk_fido_store_reset(void);

/* Encrypted backup helpers (reads/writes raw encrypted blobs verbatim) */
bool vk_fido_store_backup_valid(const uint8_t *meta, size_t meta_len,
                                const uint8_t *pk, size_t pk_len);
esp_err_t vk_fido_store_read_backup_blobs(uint8_t **out_meta, size_t *out_meta_len,
                                          uint8_t **out_pk, size_t *out_pk_len);
esp_err_t vk_fido_store_restore_backup_blobs(const uint8_t *meta, size_t meta_len,
                                             const uint8_t *pk, size_t pk_len);
/* Call when the time is known and the vault is unlocked. Does nothing unless a restore is waiting. */
void vk_fido_store_raise_restored_counters(int64_t unix_time);

#ifdef __cplusplus
}
#endif
