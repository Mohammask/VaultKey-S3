# VaultKey-S3 Firmware (ESP-IDF)

ESP-IDF firmware for the **ESP32-S3 SuperMini (`ESP32-S3FH4R2`)** hardware password manager, TOTP authenticator, and FIDO2/CTAP2.0 Passkey security key implementing `../PROTOCOL.md` byte-for-byte.

## Hardware Defaults (`board_config.h` / `Kconfig.projbuild`)
- **MCU:** `ESP32-S3FH4R2` (4 MB QSPI Flash, 2 MB Quad PSRAM, no eFuse locking by default)
- **USB-OTG Pins:** `GPIO 19` (`D-`), `GPIO 20` (`D+`) (`CONFIG_ESP_CONSOLE_SECONDARY_NONE=y` avoids USB-Serial-JTAG conflicts)
- **BOOT Button:** `GPIO 0` (active-low; short press confirms FIDO2 User Presence or opt-in Auto-Type, 3 s hold locks the vault immediately)
- **Onboard LED:** `GPIO 48` (WS2812 RGB by default; configurable via `idf.py menuconfig -> VaultKey-S3 Board & Security Configuration` for single-color GPIO LEDs)

### Optional touch pad
`CONFIG_VAULTKEY_TOUCH_PAD=y` accepts a touch on a bare metal pad (for example a coin soldered to `GPIO 1`) as an alternative to pressing `BOOT`. It only approves pending requests; locking still needs a 3 s `BOOT` press. Keep the pad untouched while plugging in, because the untouched level is measured at startup. If it reacts too easily, raise `CONFIG_VAULTKEY_TOUCH_PAD_THRESHOLD_PERCENT`.

## Partition Layout (`partitions.csv`)
| Partition | Type / SubType | Offset | Size | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `nvs` | `data / nvs` | `0x9000` | `24 KB` | NimBLE state, rate-limit counters, FIDO2 PIN retry policy |
| `phy_init` | `data / phy` | `0xF000` | `4 KB` | BLE PHY calibration |
| `factory` | `app / factory` | `0x10000` | `2.94 MB` | Single factory firmware (no OTA) |
| `vault` | `data / spiffs` | `0x300000` | `1.00 MB` | LittleFS encrypted vault & Passkeys |

## Build & Flash (ESP-IDF v6.1.1)
```bash
cd firmware
idf.py set-target esp32s3
idf.py build
idf.py -p <PORT> flash monitor
```

### Seeed Studio XIAO ESP32-S3
`sdkconfig.xiao_esp32s3` holds the overrides for this board (8 MB Flash, Octal PSRAM, active-low LED on `GPIO 21`). Build it in its own directory so it does not reuse another board's `sdkconfig`:
```bash
idf.py -B build/xiao -D SDKCONFIG=build/xiao/sdkconfig -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.xiao_esp32s3" build
idf.py -B build/xiao -p <PORT> flash
```
To enter the bootloader, hold the small `BOOT` button while plugging in USB. The partition table is unchanged, so the upper 4 MB of Flash stays unused.

### ESP32-S3 DevKitC / YD-ESP32-S3 N16R8
`sdkconfig.devkitc_n16r8` holds the overrides for this board (16 MB Flash, 8 MB Octal PSRAM, WS2812 RGB LED on `GPIO 48`). Build it in its own directory so it does not reuse another board's `sdkconfig`:
```bash
idf.py -B build/n16r8 -D SDKCONFIG=build/n16r8/sdkconfig -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.devkitc_n16r8" build
idf.py -B build/n16r8 -p <PORT> flash
```
- On dual-USB-C boards, use the USB / OTG port (not the UART / CH343 port) for FIDO2 and HID keyboard operation.
- The onboard WS2812 LED defaults to `GPIO 48`. Some DevKitC v1.1 boards use `GPIO 38`, and some boards ship with an open RGB solder jumper that needs to be bridged.
- Uses the standard 4 MB partition table; the remaining flash is unused.

## Security & USB Composite Summary
- **Session Tunnel:** Constant-time RFC 7748 `X25519` + `HKDF-SHA256` (`"VaultKey-Session-v1"`) + `AES-256-GCM` with monotonic directional nonces (`direction_prefix (4B LE) || msg_counter (8B LE)`).
- **Vault at Rest:** Hardware-midstate `PBKDF2-HMAC-SHA256` (100,000 iterations) wraps a random 256-bit `VEK` in internal SRAM (zeroized on lock, timeout, disconnect, or 3 s `BOOT` hold). Up to 256 encrypted logins and 64 discoverable Passkeys.
- **USB Composite Endpoints:** `EP0` (Control) + `EP1 IN` (Boot HID Keyboard) + `EP2 IN/OUT` (Vendor Bulk `0xFF/0x56/0x01`) + `EP3 IN/OUT` (FIDO2 CTAPHID `0xF1D0`, 64-byte Interrupt).
