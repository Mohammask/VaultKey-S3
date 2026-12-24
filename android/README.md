# VaultKey-S3 Android Companion App

Kotlin, Jetpack Compose, and Material 3 companion app for the **ESP32-S3 SuperMini (`VaultKey-S3`)** hardware password manager, TOTP authenticator, and FIDO2/CTAP2 Passkey security key. Implements `../PROTOCOL.md` byte-for-byte.

## Architecture
- **`protocol/`:** `"VK"` packet framing, chunk reassembly, paginated opcodes `0x01`–`0x63`, and Moshi DTOs.
- **`crypto/`:** Ephemeral RFC 7748 `X25519` (Tink), `HKDF-SHA256` (`"VaultKey-Session-v1"`), directional `AES-256-GCM` session encryption, and optional `BiometricPrompt` + Android Keystore key wrapping.
- **`transport/`:** Unified `DongleTransport` over **BLE GATT** (`NordicSemiconductor/Kotlin-BLE-Library`, MTU 517, 180 B safe chunks) and native **USB-OTG Vendor Bulk** (`VID 0x303A / PID 0x4005`, Interface `0xFF/0x56/0x01`). `MockDongleTransport` lives exclusively in `src/debug/` and is excluded from release APKs.
- **`autofill/`:** Android `AutofillService` with inline keyboard suggestions fetching credentials on demand from the unlocked dongle (zero vault secrets persisted on disk).
- **`ui/`:** Material 3 Compose screens for Dongle connect/pair, Unlock (+ optional Biometrics), Vault & live 2FA, Hardware Passkeys & PIN recovery, and Encrypted Backup/Restore.

## Build & Test
```bash
cd android
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

## Release Signing
1. Copy `keystore.properties.example` to `keystore.properties` (gitignored), or set `VAULTKEY_KEYSTORE_PROPERTIES` in your environment to the properties file path.
2. Fill in `storeFile`, `storePassword`, `keyAlias`, and `keyPassword`.
3. Build the R8-minified signed APK:
   ```bash
   ./gradlew assembleRelease
   ```
