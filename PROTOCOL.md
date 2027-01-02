# Shared Communication Protocol (`PROTOCOL.md`)
**Project:** ESP32-S3 Hardware Password Manager, 2FA & FIDO2 Dongle + Android Companion  
**Version:** `1.2.4`  
**Target Firmware:** ESP-IDF (C/C++), NimBLE, TinyUSB Composite (`ESP32-S3FH4R2` — 4 MB Flash, 2 MB PSRAM)  
**Target Client:** Android (Kotlin, Jetpack Compose, Material 3)

> **Contract Rule:** Both the ESP32-S3 firmware and the Android companion app MUST implement this exact specification byte-for-byte. All multi-byte integers are **Little-Endian** unless explicitly stated otherwise.

---

## 1. Unified Transport Layer

The protocol runs identically over **BLE GATT** and **USB-OTG Vendor Bulk**. Both transports deliver framed binary packets.

### 1.1 BLE GATT Specification (NimBLE Peripheral)
- **Device Name:** `VaultKey-S3` (or `VaultKey-XXXX` using last 2 MAC bytes)
- **Advertising:** Connectable undirected advertising with Primary Service UUID.
- **Preferred MTU:** Request `517` bytes (fallback to negotiated `ATT_MTU - 3`).
- **Custom Service UUID:** `6e400001-b5a3-f393-e0a9-e50e24dcca9e`
- **Characteristics:**
  - **RX Characteristic (Phone → ESP32):** `6e400002-b5a3-f393-e0a9-e50e24dcca9e` (`WRITE` / `WRITE_NR`)
  - **TX Characteristic (ESP32 → Phone):** `6e400003-b5a3-f393-e0a9-e50e24dcca9e` (`NOTIFY`)

### 1.2 USB-OTG Composite Device (TinyUSB)
To stay safely within the ESP32-S3 DWC2 limit (**5 active IN endpoints / 5 TX FIFOs**, including EP0), the firmware exposes **4 IN endpoints total**:
1. **Interface 0 — USB HID Keyboard (PC Auto-Type):** `1 IN` endpoint (EP1 IN, 8-byte boot keyboard report).
2. **Interface 1 — USB Vendor Bulk (Phone Companion):** `1 IN + 1 OUT` endpoints (EP2 IN, EP2 OUT, 64-byte Full-Speed Bulk).
   - `bInterfaceClass = 0xFF` (Vendor Specific)
   - `bInterfaceSubClass = 0x56` (`'V'`)
   - `bInterfaceProtocol = 0x01`
   - Android connects natively via `UsbManager` + `UsbDeviceConnection.bulkTransfer()` (no `usb-serial-for-android` required).
3. **Interface 2 — USB FIDO2 CTAPHID:** `1 IN + 1 OUT` endpoints (`EP3 IN 0x83`, `EP3 OUT 0x03`, 64-byte Interrupt, `HID Usage Page 0xF1D0`, `Usage 0x01`, `CONFIG_TINYUSB_HID_COUNT=2`).
   - Supports CTAPHID (`INIT`, `PING`, `CBOR`, `CANCEL`, `WINK`, `LOCK`, `ERROR`, `KEEPALIVE` with `PROCESSING=1` / `UPNEEDED=2` every 100 ms).
   - Supports CTAP2.0 Discoverable Credentials (Passkeys, `ES256` / COSE `-7`, `fmt: "none"`), `authenticatorGetInfo (0x04)`, `authenticatorClientPIN (0x06)` PIN Protocol v1 (16-byte `pinToken`, NVS retry counter, max 8), `authenticatorMakeCredential (0x01)`, `authenticatorGetAssertion (0x02)`, `authenticatorGetNextAssertion (0x08)`, and boot-window `authenticatorReset (0x07)` (10 s after `ESP_RST_POWERON` power-on + physical `BOOT` press, preserves password vault; non-power-on resets keep the per-boot consecutive PIN fail limit). Assertions fail with `CTAP2_ERR_PROCESSING` if sign counter persistence fails.
   - Private keys are stored encrypted at rest in LittleFS `/vault/passkeys.bin` using 256-bit `FIDO_KEY` (`AES-256-GCM`). `/vault/fido_meta.bin` wraps `FIDO_KEY` with `VEK` and (when `clientPin` is set) with `PBKDF2-HMAC-SHA256(LEFT(SHA-256(pin), 16), salt, 100000)` for standalone PC Passkey logins without the phone. Both discoverable (`rk: true`) and non-discoverable (`rk: false` / omitted) credentials are persisted encrypted in `/vault/passkeys.bin` with a `"discoverable"` flag so desktop security keys remain visible, manageable, and backed up (`allowList` and empty-`allowList` Passkey logins both match stored credentials for that `rp_id_hash`, emitting `0x04: user` for empty-`allowList` or discoverable assertions). Legacy 92-byte AES-256-GCM wrapped non-discoverable credential IDs remain accepted on lookup/exclude.

- **USB VID / PID (Development):** VID `0x303A` (Espressif), PID `0x4005` (Custom Dev PID).

---

## 2. Packet Framing & Chunking

Because BLE MTU and USB Bulk packets (64 bytes) may split larger messages, every logical message is wrapped in a simple framing header and reassembled by the receiver:

```text
+------------+------------+------------+------------------+------------------+
| Magic (2B) | Flags (1B) | Seq (1B)   | Length (2B LE)   | Payload (N B)    |
+------------+------------+------------+------------------+------------------+
| 0x56, 0x4B | bitmask    | 0..255     | 0..4096          | Plain or AEAD    |
+------------+------------+------------+------------------+------------------+
```

- **Magic:** `0x56 0x4B` (`"VK"`).
- **Flags:**
  - `0x00`: Plaintext control frame (allowed **ONLY** for `CMD_HELLO` handshake & `CMD_PING`).
  - `0x01`: Encrypted AEAD frame (`AES-256-GCM`).
- **Seq:** Rolling frame sequence number (`0..255`).
- **Length:** Byte length of `Payload` (max `4096` bytes per message; vault backups use chunked transfer commands).
- **Transport Chunking:** If a framed packet exceeds `MTU - 3` (BLE) or `64` bytes (USB Bulk), the sender writes it sequentially in chunks; the receiver buffers until `6 + Length` bytes are collected.

---

## 3. Session Cryptography & Vault Security

### 3.1 Ephemeral Session Handshake (`X25519` + `AES-256-GCM`)
Before sending the master password or any sensitive command, the client and dongle establish an encrypted session:
1. Client generates ephemeral `X25519` keypair `(C_priv, C_pub)` and sends `CMD_HELLO (0x01)` with `C_pub` (32 bytes) + `client_nonce` (16 bytes).
2. ESP32 generates ephemeral `X25519` keypair `(D_priv, D_pub)` and computes `shared_secret = X25519(D_priv, C_pub)`.
3. Both sides derive two 32-byte session keys using `HKDF-SHA256`:
   - `salt = client_nonce || device_nonce` (32 bytes)
   - `info = "VaultKey-Session-v1"`
   - `K_c2d` (32 bytes, Client → Device) and `K_d2c` (32 bytes, Device → Client).
4. ESP32 replies with `RSP_HELLO` containing `D_pub` (32 bytes), `device_nonce` (16 bytes), `fw_version` (3 bytes), `lock_state` (1 byte: `0=Locked`, `1=Unlocked`, `2=Uninitialized`), and `features` (4 bytes LE).
   - **Features:** One bit for each optional part the firmware was built with; none is assigned yet. Ignore unknown bits; an assigned bit is never reused. Older firmware ends after `lock_state`, which means no features, and later versions may append more bytes. Like `fw_version`, this field is neither encrypted nor authenticated: it can be changed in transit without breaking the session. Use it only to decide what to offer, never for a security decision; the firmware checks every command itself.
   - **Session-Bound Lock Visibility:** If another transport has unlocked the vault, `RSP_HELLO` and `CMD_PING` report `lock_state=0` (`Locked`) and `entry_count=0` until the current transport session authenticates with `CMD_UNLOCK`.
5. **All subsequent frames** MUST set `Flags = 0x01` and encrypt the inner command payload with `AES-256-GCM`:
   - **Nonce (12 bytes):** `direction_prefix (4B: 0x00000001 for C->D, 0x00000002 for D->C) || msg_counter (8B LE)` (strictly incremented per message; resets on disconnect).
   - **Payload format:** `[Ciphertext (N B)] || [GCM Tag (16 B)]`.

### 3.2 Vault Encryption at Rest (No eFuse Required)
- **Master KDF:** Hardware-accelerated `PBKDF2-HMAC-SHA256` (`100,000` iterations) with a random 16-byte `vault_salt` stored in NVS/LittleFS.
- **Key Hierarchy:**
  - `KEK = PBKDF2(master_password, vault_salt, 100000)` (32 bytes).
  - `VEK` (Vault Encryption Key, 32 bytes random) is wrapped with `KEK` via `AES-256-GCM` and stored in `/vault/header.bin`.
  - All vault entries and TOTP secrets are encrypted with `VEK` using `AES-256-GCM` with unique random 12-byte nonces.
  - `VEK` lives **ONLY in internal SRAM** while unlocked and is securely zeroized (`mbedtls_platform_zeroize`) on `CMD_LOCK`, owning-session disconnect / re-handshake / AEAD failure, auto-lock timeout (default 5 min), 3-second `BOOT` press, or power loss.
  - **Session-Bound Unlock:** Unlock state is bound strictly to the transport session handle that performed `CMD_UNLOCK` (or `CMD_INIT_VAULT`). Any vault command from another transport is rejected with `ERR_LOCKED` (`0x01`) unless authenticated on its own session. When the last owning session disconnects (or BLE drops while connected to a PC via USB), the vault locks immediately, `VEK` is zeroized in SRAM, and the LED returns to Red (Locked).
- **Brute-Force Rate Limiting:** Failed unlock counter is persisted in NVS **before** verifying the password:
  - Attempts 1–3: immediate.
  - Attempt 4: 5 s delay.
  - Attempt 5: 15 s delay.
  - Attempt 6+: 60 s delay (capped).
  - Counter resets to `0` upon successful unlock.

---

## 4. Inner Command Protocol

Inside the decrypted payload (or plaintext for `HELLO`/`PING`), every message has a 2-byte header:
`[Opcode (1B)] + [Status/Reserved (1B)] + [Body (JSON or Binary)]`

> **Encoding:** Command bodies use compact **JSON (UTF-8)** (max 4 KB per message, `CONFIG_CJSON_NESTING_LIMIT=8`), except binary backup chunks which use raw bytes. While locked or uninitialized, only `CMD_HELLO`, `CMD_PING`, `CMD_INIT_VAULT`, `CMD_UNLOCK`, `CMD_LOCK`, `CMD_TIME_SYNC`, `CMD_IMPORT_BEGIN`/`CHUNK`, and `CMD_GET_FIDO_STATUS` are accepted; all other opcodes return `ERR_LOCKED` before JSON parsing.

### 4.1 Opcode Table

| Opcode | Name | Direction | Encrypted? | Description & Body |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `CMD_HELLO` | Both | No | `X25519` handshake (`C_pub`, `client_nonce` → `D_pub`, `device_nonce`, `fw_ver`, `lock_state`, `features`). |
| `0x02` | `CMD_PING` | Both | Optional | Keep-alive & battery/state check. Returns `lock_state`, `time_synced` (bool), `entry_count`. |
| `0x10` | `CMD_INIT_VAULT` | C → D | Yes | First-time setup (`UNINIT` only): `{"password": "..."}` (non-empty). Requires physical `BOOT` tap (10 s cap, `ERR_TOUCH_TIMEOUT`) before generating `vault_salt` & `VEK`. |
| `0x11` | `CMD_UNLOCK` | C → D | Yes | `{"password": "...", "unix_time": 1735689600}`. Verifies KEK, loads VEK to RAM, syncs RTC. |
| `0x12` | `CMD_LOCK` | C → D | Yes | Immediately zeroizes VEK from RAM and locks vault. No-op when already `LOCKED`/`UNINIT` (preserves PIN-unlocked USB `FIDO_KEY`). Optional body `{"close_session": true}` resets the caller's transport session after sending the reply (used on USB-OTG disconnect so the LED returns to blinking Red without affecting USB enumeration or BLE); omitted/`false` keeps the session open. |
| `0x13` | `CMD_TIME_SYNC` | C → D | Yes | `{"unix_time": 1735689600}`. Updates ESP32 system clock (`settimeofday`) for TOTP. |
| `0x15` | `CMD_CHANGE_MASTER_PASSWORD` | C → D | Yes | Unlocked session only. `{"current_password":"...","new_password":"..."}` (`new_password` >= 8 chars). Verifies current password with NVS failed-attempt rate limit (`ERR_BAD_PASSWORD` / `ERR_RATE_LIMITED` + `retry_after_sec`), re-wraps existing in-RAM `VEK` with a fresh 16-byte salt + 100k PBKDF2, and atomically replaces `/vault/header.bin` without touching entries or Passkeys. |
| `0x20` | `CMD_LIST_ENTRIES` | C → D | Yes | Returns lightweight metadata ONLY (no passwords/seeds), up to **256** stored entries. Supports optional pagination request `{"offset": 0, "limit": 15}` (`limit` clamped `1..50`, auto-capped under `3800 B` JSON). When `offset` or `limit` is provided, responds with `{"entries": [...], "total": N, "has_more": bool}`; when omitted (legacy clients), responds directly with the JSON array `[...]`. Each entry: `{"id":1,"title":"GitHub","user":"...","domain":"github.com","pkg":"com.github.android","tag":"Dev","pinned":true,"has_totp":true}` (`tag` and `pinned` omitted when empty/false and default cleanly for legacy vaults). |
| `0x21` | `CMD_GET_ENTRY` | C → D | Yes | `{"id": 1}`. Returns decrypted password + metadata including `tag` and `pinned` (NEVER returns raw TOTP seed). |
| `0x22` | `CMD_UPSERT_ENTRY` | C → D | Yes | Create (`id=0`) or update entry: `{"id":0,"title":"...","user":"...","pass":"...","domain":"...","pkg":"...","tag":"...","pinned":false,"totp_secret":"BASE32...","totp_digits":6,"totp_period":30}`. Optional `tag` (max 24 chars) and `pinned` preserve existing values when omitted. |
| `0x23` | `CMD_DELETE_ENTRY` | C → D | Yes | `{"id": 1}`. Permanently deletes entry from LittleFS. |
| `0x30` | `CMD_GET_TOTP` | C → D | Yes | `{"id": 1}`. Computes RFC 6238 TOTP inside ESP32; returns `{"code": "482910", "remaining_sec": 18}`. |
| `0x40` | `CMD_AUTO_TYPE` | C → D | Yes | `{"id": 1, "mode": "user_pass_enter" \| "user_only" \| "pass_only" \| "totp_only", "require_touch": false, "win_alt_mode": false}`. Types immediately via USB HID Keyboard (`"user_only"`, `"pass_only"`, and `"totp_only"` do not press `Tab` or `Enter`). `require_touch` defaults to `false`. When `win_alt_mode` is `true`, printable ASCII (`0x20`–`0x7E`) is sent via Windows `Left Alt + Numpad 0xxx` (auto-toggling/restoring `NumLock` if OFF) so typing works on non-English layouts; `Tab`/`Enter` stay standard keys. When `false`, US QWERTY scancodes are used with `CapsLock` compensation for letters. |
| `0x50` | `CMD_EXPORT_BEGIN` | C → D | Yes | Prepares encrypted vault snapshot blob (`"VKBK"` v2 includes encrypted `fido_meta.bin` + `passkeys.bin` when present); returns `{"total_size": N, "chunk_size": 1024, "sha256": "..."}`. |
| `0x51` | `CMD_EXPORT_CHUNK` | C → D | Yes | `{"offset": 0}` → returns raw encrypted bytes. |
| `0x52` | `CMD_IMPORT_BEGIN` | C → D | Yes | `{"total_size": N, "sha256": "..."}` (`total_size` max 512 KB) to clone backup onto a second ESP32-S3 (accepts `"VKBK"` v1 vault-only and v2 vault+Passkeys; PBKDF2 bounds `10k–200k`; rejects v2 passkeys without FIDO metadata). Locked imports are rejected over BLE (`ERR_LOCKED`); locked restore is allowed over USB-OTG. Unlocked import requires the owning session. Pending buffers clear on lock, unlock, and disconnect, and cross-session aborts are rejected. |
| `0x53` | `CMD_IMPORT_CHUNK` | C → D | Yes | `[offset (4B LE)] || [raw_bytes]`. On final chunk, verifies SHA-256 and structure, then requires a physical `BOOT` tap (10 s cap, `ERR_TOUCH_TIMEOUT`) before atomic swap. Unlinks stale `passkeys.bin` if v2 restores metadata without passkeys, and resets vault/PIN fail counters only when credentials actually change. |
| `0x60` | `CMD_LIST_PASSKEYS` | C → D | Yes | Vault unlocked only. Returns metadata ONLY (private keys NEVER leave ESP32), up to **64** discoverable Passkeys. Supports optional pagination request `{"offset": 0, "limit": 15}` (`limit` clamped `1..50`, auto-capped under `3800 B` JSON). When `offset` or `limit` is provided, responds with `{"passkeys": [...], "total": N, "has_more": bool}`; when omitted (legacy clients), responds directly with `[...]`. Each item: `{"id":1,"rp_id":"github.com","rp_name":"GitHub","user_name":"...","user_display_name":"...","sign_count":3,"created_at":1735689600}`. |
| `0x61` | `CMD_DELETE_PASSKEY` | C → D | Yes | Vault unlocked only. `{"id": 1}`. Deletes discoverable Passkey from encrypted `/vault/passkeys.bin`. |
| `0x62` | `CMD_GET_FIDO_STATUS` | C → D | Yes | Returns `{"pin_set": bool, "retries_remaining": 0..8, "max_retries": 3..8, "blocked": bool, "passkey_count": N, "last_trace": [...]}` (`passkey_count` is `0` while locked; hitting `0` retries locks FIDO2 non-destructively without wiping `/vault/passkeys.bin`; optional zero-secret `last_trace` holds up to 12 recent CTAP2 command/status tags). |
| `0x63` | `CMD_SET_FIDO_PIN` | C → D | Yes | Unlocked session only. Supports three modes: (1) Set/change PIN with `{"current_pin":"..." (if set),"new_pin":"...","max_retries":optional 3..8}` (`4..63` UTF-8 bytes; verifies `current_pin` against NVS retry counter, resets to `max_retries`). (2) Non-destructive Master-Password recovery (works when blocked at `0` retries or forgotten) with `{"master_password":"...","new_pin":"...","max_retries":optional 3..8}` (verifies Master Password against `/vault/header.bin` with NVS rate limiting, re-wraps existing `FIDO_KEY`, resets retries to `max_retries`, preserves 100% of `/vault/passkeys.bin`). (3) Update max retry policy only with `{"max_retries":3..8}` (clamps current retries down if lowered). |

### 4.2 Standard Status Codes (Byte 1 of Response)
- `0x00` `OK`
- `0x01` `ERR_LOCKED` (Vault must be unlocked first)
- `0x02` `ERR_BAD_PASSWORD` (Body includes `{"retry_after_sec": N}`)
- `0x03` `ERR_RATE_LIMITED` (Wait `retry_after_sec`)
- `0x04` `ERR_TIME_NOT_SYNCED` (TOTP requested before time sync)
- `0x05` `ERR_NOT_FOUND`
- `0x06` `ERR_TOUCH_TIMEOUT` (User did not press `BOOT` button within 10 s)
- `0x07` `ERR_INVALID_FORMAT`
- `0x08` `ERR_STORAGE_FULL` (Storage or internal failure)
- `0x09` `ERR_NO_SPACE` (Too little free storage for the operation. Refused up front; nothing was changed)

---

## 5. Hardware UX Contract (`BOOT` Button & Onboard LED)

- **LED States:**
  - **Solid Red / Slow Red Blink:** Locked (waiting for unlock).
  - **Solid Blue:** BLE/USB Connected (Locked).
  - **Solid Green:** Unlocked & Ready.
  - **Fast Yellow Blink:** Waiting for physical `BOOT` button confirmation (Auto-Type).
  - **Pulsing Cyan:** Waiting for physical `BOOT` button User Presence confirmation (FIDO2 / Passkeys).
  - **Brief White/Cyan Wink:** `CTAPHID_WINK` device identification.
- **Physical `BOOT` Button:**
  - **Short Press:** Confirms pending `CMD_INIT_VAULT` or `CMD_IMPORT_CHUNK` (10 s cap, cancelled on disconnect; concurrent touch waits rejected), opt-in Auto-Type (when `require_touch=true`), or FIDO2 User Presence (15 s timeout).
  - **Long Press (3 seconds):** Immediately locks the vault (zeroizes RAM).