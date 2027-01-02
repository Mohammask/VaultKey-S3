<p align="center">
  <img src="docs/logo.png" width="120" alt="VaultKey-S3">
</p>

<h1 align="center">VaultKey-S3</h1>

<p align="center">
  Open-source ESP32-S3 hardware password manager, offline 2FA authenticator, and USB FIDO2/CTAP2 Passkey security key — paired with a Material 3 Android app.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-ESP32--S3%20%26%20Android-10b981?style=flat-square" alt="Platform">
  <a href="https://github.com/Mohammask/VaultKey-S3/releases/latest"><img src="https://img.shields.io/badge/Release-v1.2.4-06b6d4?style=flat-square" alt="Release v1.2.4"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-64748b?style=flat-square" alt="License GPLv3"></a>
  <a href="PROTOCOL.md"><img src="https://img.shields.io/badge/FIDO2-CTAP2.0-38bdf8?style=flat-square" alt="FIDO2 CTAP2.0"></a>
</p>

<p align="center">
  <a href="#screenshots">Screenshots</a> ·
  <a href="#features">Features</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#security-architecture">Security</a> ·
  <a href="PROTOCOL.md">Protocol</a> ·
  <a href="#build-from-source">Build</a>
</p>

---

## Screenshots

<table align="center">
  <tr>
    <th align="center" width="33%">Vault &amp; 2FA</th>
    <th align="center" width="33%">Passkeys</th>
    <th align="center" width="33%">Settings</th>
  </tr>
  <tr>
    <td align="center" width="33%"><img src="docs/screenshots/vault.png" width="240" alt="Vault and live 2FA screen"></td>
    <td align="center" width="33%"><img src="docs/screenshots/passkeys.png" width="240" alt="Hardware Passkeys screen"></td>
    <td align="center" width="33%"><img src="docs/screenshots/settings.png" width="240" alt="Settings and backup screen"></td>
  </tr>
</table>

## Features

- **USB FIDO2 / CTAP2.0 Passkeys:** Discoverable (`ES256`) and non-discoverable USB Passkeys over `EP3` CTAPHID with physical `BOOT` button confirmation and pulsing cyan LED.
- **Non-Destructive PIN Lockout:** Configurable max PIN attempts (`3`, `5`, or `8`, default `8`). Reaching `0` blocks USB FIDO2 without wiping Passkeys; recover inside the app using your Master Password.
- **High-Capacity Encrypted Vault:** Holds up to **256** login/TOTP entries and **64** discoverable Passkeys in a 1 MB LittleFS partition using paginated listing and PSRAM staging.
- **Offline Hardware TOTP:** RFC 6238 codes are computed solely on the ESP32-S3; seeds never leave the dongle. Time syncs automatically on connect.
- **USB HID Auto-Type:** Types credentials or 2FA codes straight into the active field, with optional **Alt-Code Mode (Windows)** for non-English keyboard layouts.
- **Android Companion App (`com.vaultkey.s3`):** Unified **BLE** and **USB-OTG** transport, Material 3 UI, encrypted tags and pins, optional `AutofillService`, `BiometricPrompt` quick unlock, and 15s auto-clearing clipboard.
- **Encrypted Backup & Clone (`.vkbk` v2):** SHA-256 verified export/import to clone passwords and Passkeys onto a spare ESP32-S3.

## Hardware Requirements

- **Any ESP32-S3 board with native USB-OTG and 4 MB+ Flash** (tested reference board: **ESP32-S3 SuperMini / `ESP32-S3FH4R2`** with 4 MB Flash, 2 MB Quad PSRAM, `BOOT` button on `GPIO 0`, onboard LED on `GPIO 48` WS2812 RGB by default; single-color GPIO LED configurable via `menuconfig`).
- The pre-built web flasher binary targets **Quad PSRAM** (`4 MB+ Flash`). Boards with **Octal PSRAM** (e.g., `N16R8`) or different LED GPIOs should adjust `menuconfig` and build from source. A ready-made config for the **Seeed Studio XIAO ESP32-S3** is described in [firmware/README.md](firmware/README.md#seeed-studio-xiao-esp32-s3), and one for the **ESP32-S3 DevKitC / YD-ESP32-S3 N16R8** in [firmware/README.md](firmware/README.md#esp32-s3-devkitc--yd-esp32-s3-n16r8).
- **USB-C data cable** (plus a USB-C OTG adapter/cable when connecting directly to Android).

An ESP32-C3 SuperMini community port is maintained separately by [chinderdelis](https://github.com/chinderdelis) in [VaultKey-ESP](https://github.com/chinderdelis/VaultKey-ESP).

## Quick Start

1. **Flash firmware:** Open the [**1-Click Web Flasher**](https://mohammask.github.io/VaultKey-S3/), hold `BOOT` (`GPIO 0`), plug in your ESP32-S3 board, and click **Install VaultKey-S3**. When updating an existing dongle, leave **Erase device** unchecked to preserve `nvs` and `vault` data (export a `.vkbk` backup first as good practice). For fresh/blank boards, the merged binary can be flashed manually at `0x0`; to update an existing board via `esptool`, flash only the app binary at `0x10000`.
2. **Install Android app:** Download `app-release.apk` from [**GitHub Releases**](https://github.com/Mohammask/VaultKey-S3/releases/latest) and verify it against `SHA256SUMS.txt`.
3. **Initialize vault:** Connect via **Bluetooth LE** or **USB-OTG**, set a strong Master Password, and optionally set a FIDO2 PIN under **Passkeys**.

## Backup & Restore

`.vkbk` backups are portable across supported ESP32-S3 boards.
If you restore the same backup onto a second board and use both boards alternately on sites that strictly enforce FIDO2 `sign_count` clone detection, the older board will be rejected.
For daily multi-key use, register each board as a separate passkey and keep `.vkbk` backups for recovery.

## Security Architecture

| Layer | Design |
| :--- | :--- |
| **Vault at Rest** | `AES-256-GCM` with random 12-byte nonces under a random 256-bit `VEK` |
| **Master KDF** | Hardware-midstate `PBKDF2-HMAC-SHA256` (`100,000` iterations, random 16-byte salt) |
| **Transport Tunnel** | Ephemeral `X25519` + `HKDF-SHA256` (`"VaultKey-Session-v1"`) + directional `AES-256-GCM` counters |
| **FIDO2 Passkeys** | Dedicated 256-bit `FIDO_KEY` dual-wrapped by `VEK` and PIN-derived `KEK`; private keys never leave the chip |
| **Lockout & Recovery** | NVS-persisted rate limits; `0` PIN retries blocks USB FIDO2 non-destructively until Master Password recovery |
| **Backups** | Encrypted `.vkbk` v2 snapshots (v1 compatible) with SHA-256 verification |
| **eFuses / Bootloader** | Secure Boot and Flash Encryption remain **disabled by default** for DIY reflashing (see [SECURITY.md](SECURITY.md)) |

Wire framing, GATT UUIDs, USB descriptors, and opcode definitions are specified in [**PROTOCOL.md**](PROTOCOL.md). Physical threat model and reporting guidance are in [**SECURITY.md**](SECURITY.md).

## Build from Source

### Firmware (`ESP-IDF v6.1.1`)
```bash
cd firmware
idf.py set-target esp32s3
idf.py build
idf.py -p <PORT> flash monitor
```

### Android App
```bash
cd android
./gradlew testDebugUnitTest assembleDebug
```

For a signed release APK, copy `android/keystore.properties.example` to `android/keystore.properties` (gitignored) — or set `VAULTKEY_KEYSTORE_PROPERTIES` — and run:
```bash
./gradlew assembleRelease
```

## Project Structure

```text
VaultKey-S3/
├── firmware/       # ESP-IDF v6.1.1 firmware (NimBLE, TinyUSB composite, CTAP2, LittleFS)
├── android/        # Kotlin + Jetpack Compose Material 3 app (com.vaultkey.s3)
├── docs/           # Web flasher, merged firmware, logo assets, screenshots
├── PROTOCOL.md     # Wire protocol specification (v1.2.4)
├── SECURITY.md     # Security architecture, threat model & disclosure policy
└── LICENSE         # GNU General Public License v3.0
```

## Credits

Inspired by Dr. Maker's [DrPasswords](https://github.com/drmakerr/DrPasswords) concept.

## License

Released under the **GNU General Public License v3.0 (GPLv3)** — see [LICENSE](LICENSE).

<p align="center"><sub>Made with ♥️ by Mohammask</sub></p>
