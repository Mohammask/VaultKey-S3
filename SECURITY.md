# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.2.4` | Yes |
| `< 1.2.4` | No (upgrade to `1.2.4`) |

## Security Architecture Overview

VaultKey-S3 is designed so secrets stay encrypted on the ESP32-S3 dongle and are never persisted in plaintext on the phone or flash:

- **Ephemeral Encrypted Transport:** Every companion session starts with a constant-time RFC 7748 `X25519` handshake (rejecting all-zero shared secrets), `HKDF-SHA256` (`"VaultKey-Session-v1"`), and directional `AES-256-GCM` keys (`K_c2d`, `K_d2c`) with monotonic 64-bit counters and wrap-around session teardown.
- **Session-Bound Unlock & Zeroization:** Unlocking on one transport (BLE or USB) does not grant access to another. Disconnecting the owning session, hitting the inactivity timeout, pressing `BOOT` for 3 seconds, or losing power immediately zeroizes `VEK` and sensitive buffers using `mbedtls_platform_zeroize()`.
- **Vault & Passkeys at Rest:**
  - Master password derives a 256-bit `KEK` via hardware-midstate `PBKDF2-HMAC-SHA256` (100,000 iterations, random 16-byte salt).
  - Entries, TOTP seeds, tags, and pins are encrypted inside LittleFS with `AES-256-GCM` and unique random 12-byte nonces under a random 256-bit `VEK`.
  - Discoverable FIDO2 Passkeys use a separate 256-bit `FIDO_KEY` wrapped both by `VEK` and (when a PIN is configured) by `PBKDF2-HMAC-SHA256(LEFT(SHA-256(pin), 16), salt, 100000)`. Private keys and TOTP seeds never leave the ESP32-S3.
- **Brute-Force Protection & Non-Destructive Lockout:**
  - Failed Master Password unlock attempts are persisted to NVS before verification with progressive delays (`0 / 0 / 0 / 5 / 15 / 60 s`).
  - FIDO2 PIN retry counts are persisted to NVS before verification (`3`, `5`, or `8` max attempts, default `8`). Reaching `0` retries blocks USB FIDO2 operations with `CTAP2_ERR_PIN_BLOCKED (0x32)` without wiping `/vault/passkeys.bin`; recovery requires unlocking the vault and verifying the Master Password in the companion app.
- **Physical Presence & Import Gating:**
  - `CMD_INIT_VAULT` (when uninitialized) and `CMD_IMPORT_CHUNK` (before committing) require a physical `BOOT` tap (10 s cap, single-wait guard, cancelled on transport disconnect).
  - Locked vault imports are rejected over BLE (`ERR_LOCKED`); locked restore is allowed over USB-OTG with a physical `BOOT` tap. Unlocked imports require the owning session. Pending import buffers are cleared on lock, unlock, and disconnect, and cross-session overwrites/aborts are rejected.
- **Parser, Stack & Reset Hardening:**
  - Locked-only and unknown opcodes are rejected with `ERR_LOCKED` before JSON parsing; only `CMD_HELLO`, `CMD_PING`, `CMD_INIT_VAULT`, `CMD_UNLOCK`, `CMD_LOCK`, `CMD_TIME_SYNC`, `CMD_IMPORT_BEGIN`/`CHUNK`, and `CMD_GET_FIDO_STATUS` are accepted while locked.
  - Firmware builds with `CONFIG_CJSON_NESTING_LIMIT=8`, `CONFIG_COMPILER_STACK_CHECK_MODE_STRONG=y`, `CONFIG_FREERTOS_WATCHPOINT_END_OF_STACK=y`, and a 10 KB `vk_cmd` task stack.
  - The 10 s CTAP2 `authenticatorReset` boot window requires `ESP_RST_POWERON`; non-power-on resets keep the per-boot consecutive PIN fail limit. CTAP2 assertions fail with `CTAP2_ERR_PROCESSING` if sign counter persistence fails, and `CMD_LOCK` is a no-op when already locked or uninitialized so a PIN-unlocked USB `FIDO_KEY` stays intact.
- **Constant-Time Verification & Bounds Checking:** Secrets, PIN hashes, `pinAuth` HMACs, and credential IDs use volatile constant-time comparison (`vk_crypto_ct_equal`) or `psa_aead_verify()`. `.vkbk` v1/v2 backup imports verify SHA-256, use overflow-safe subtraction checks, enforce `10,000–200,000` PBKDF2 iterations (also checked on vault header and FIDO metadata load/unwrap), reject v2 backups with passkeys and no FIDO metadata, and unlink stale `/vault/passkeys.bin` when restoring metadata without passkeys. Vault unlock and FIDO2 PIN fail counters reset on restore only when the vault header or PIN wrap slot actually changes.
- **Android Hardening:** Release builds enable `FLAG_SECURE`, strip debug mock/trace code via `src/debug/` isolation + R8, set `allowBackup="false"` with explicit `<cloud-backup>` and `<device-transfer>` exclusions in `backup_rules.xml` and `data_extraction_rules.xml`, mark clipboard copies with `EXTRA_IS_SENSITIVE`, and clear the clipboard after 15 seconds using SHA-256 digest matching (still clearing when Android 10+ background reads return `null`, with a foreground retry if clearing fails). Autofill verifies known browser SHA-256 signing certificates (rejecting multi-signer APKs), scopes web domains to the password node's ancestor chain, blocks subdomain-to-parent matching, and removes automatic unmatched credential fallbacks. Optional Biometric Quick Unlock uses a hardware-backed `AES-256-GCM` Android Keystore key invalidated on biometric enrollment changes.

## Known Limitations

- **BLE Pairing & Device Identity Pinning:** BLE pairing/bonding and permanent device identity pinning are not yet implemented in `v1.2.4` and remain planned for a future release. Initial `X25519` session handshakes over BLE are therefore not cryptographically authenticated against an active man-in-the-middle; use USB-OTG in untrusted RF environments.

## Physical Threat Model (Important)

By default, **`CONFIG_SECURE_BOOT` and `CONFIG_SECURE_FLASH_ENC_ENABLED` are intentionally disabled** in the published firmware and pre-built binaries:

- Makers and auditors can freely reflash, inspect, and recover ESP32-S3 SuperMini boards without burning irreversible eFuses.
- **Trade-off:** If an attacker gains physical possession of the unlocked-bootloader dongle, they can dump the external/internal flash contents (including `/vault/header.bin`, `/vault/entries.bin`, `/vault/fido_meta.bin`, and `/vault/passkeys.bin`) or reflash malicious firmware to capture future unlocks.
- **Mitigation:** Offline flash dumps remain protected by `AES-256-GCM` and 100,000-iteration `PBKDF2-HMAC-SHA256`, so strength depends directly on using a strong, unique Master Password (and FIDO2 PIN). For high-security personal deployments, advanced users can fork the repository and enable ESP-IDF Secure Boot v2 and Flash Encryption manually after testing—note that eFuse burning is permanent and irreversible.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.

Use **GitHub Private Vulnerability Reporting** (`Security` tab -> `Report a vulnerability` on [Mohammask/VaultKey-S3](https://github.com/Mohammask/VaultKey-S3/security/advisories/new)) and include:

1. Affected component (`firmware`, `android`, or `PROTOCOL.md`) and version.
2. Clear reproduction steps or proof of concept.
3. Expected vs. actual security impact.

We will acknowledge reports and work on a fix before coordinating public disclosure.
