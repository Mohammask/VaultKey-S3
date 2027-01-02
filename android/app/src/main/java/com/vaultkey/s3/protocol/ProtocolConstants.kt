package com.vaultkey.s3.protocol

import java.util.UUID

/**
 * Byte-for-byte constants from PROTOCOL.md v1.0.0.
 */
object ProtocolConstants {
    // Section 1.1: BLE GATT (NimBLE Peripheral)
    const val BLE_DEVICE_NAME_PREFIX = "VaultKey-"
    const val BLE_PREFERRED_MTU = 517
    const val BLE_MIN_CHUNK_SIZE = 20

    val BLE_SERVICE_UUID: UUID = UUID.fromString("6e400001-b5a3-f393-e0a9-e50e24dcca9e")
    val BLE_RX_CHAR_UUID: UUID = UUID.fromString("6e400002-b5a3-f393-e0a9-e50e24dcca9e")
    val BLE_TX_CHAR_UUID: UUID = UUID.fromString("6e400003-b5a3-f393-e0a9-e50e24dcca9e")

    // Section 1.2: USB-OTG Vendor Bulk Composite Device (TinyUSB)
    const val USB_VID = 0x303A
    const val USB_PID = 0x4005
    const val USB_INTERFACE_CLASS = 0xFF
    const val USB_INTERFACE_SUBCLASS = 0x56 // 'V'
    const val USB_INTERFACE_PROTOCOL = 0x01
    const val USB_BULK_MAX_PACKET_SIZE = 64

    // Section 2: Packet Framing
    const val FRAME_MAGIC_0: Byte = 0x56 // 'V'
    const val FRAME_MAGIC_1: Byte = 0x4B // 'K'
    const val FRAME_HEADER_SIZE = 6
    const val MAX_PAYLOAD_SIZE = 4096

    const val FLAG_PLAINTEXT: Byte = 0x00
    const val FLAG_ENCRYPTED: Byte = 0x01

    // Section 3.1: Ephemeral Session Handshake
    const val X25519_KEY_SIZE = 32
    const val NONCE_RANDOM_SIZE = 16
    const val AES_KEY_SIZE = 32
    const val AES_GCM_NONCE_SIZE = 12
    const val AES_GCM_TAG_BITS = 128
    const val AES_GCM_TAG_BYTES = 16

    val HKDF_INFO: ByteArray = "VaultKey-Session-v1".toByteArray(Charsets.UTF_8)
    // Multi-byte integers are Little-Endian per PROTOCOL.md header rule:
    // 0x00000001 (C->D) -> 01 00 00 00; 0x00000002 (D->C) -> 02 00 00 00
    val NONCE_PREFIX_C2D: ByteArray = byteArrayOf(0x01, 0x00, 0x00, 0x00)
    val NONCE_PREFIX_D2C: ByteArray = byteArrayOf(0x02, 0x00, 0x00, 0x00)

    // Section 4.1: Inner Command Header
    const val INNER_HEADER_SIZE = 2
    const val BACKUP_DEFAULT_CHUNK_SIZE = 1024
    const val MAX_BACKUP_SIZE = 512 * 1024
}

enum class Opcode(val code: Byte) {
    CMD_HELLO(0x01),
    CMD_PING(0x02),
    CMD_INIT_VAULT(0x10),
    CMD_UNLOCK(0x11),
    CMD_LOCK(0x12),
    CMD_TIME_SYNC(0x13),
    CMD_CHANGE_MASTER_PASSWORD(0x15),
    CMD_LIST_ENTRIES(0x20),
    CMD_GET_ENTRY(0x21),
    CMD_UPSERT_ENTRY(0x22),
    CMD_DELETE_ENTRY(0x23),
    CMD_GET_TOTP(0x30),
    CMD_AUTO_TYPE(0x40),
    CMD_EXPORT_BEGIN(0x50),
    CMD_EXPORT_CHUNK(0x51),
    CMD_IMPORT_BEGIN(0x52),
    CMD_IMPORT_CHUNK(0x53),
    CMD_LIST_PASSKEYS(0x60),
    CMD_DELETE_PASSKEY(0x61),
    CMD_GET_FIDO_STATUS(0x62),
    CMD_SET_FIDO_PIN(0x63);

    companion object {
        fun fromByte(value: Byte): Opcode? = entries.firstOrNull { it.code == value }
    }
}

enum class StatusCode(val code: Byte, val defaultMessage: String) {
    OK(0x00, "OK"),
    ERR_LOCKED(0x01, "Vault is locked. Unlock your VaultKey-S3 first."),
    ERR_BAD_PASSWORD(0x02, "Incorrect master password."),
    ERR_RATE_LIMITED(0x03, "Too many failed attempts. Please wait before retrying."),
    ERR_TIME_NOT_SYNCED(0x04, "Dongle clock is not synced. Reconnect to sync UTC time."),
    ERR_NOT_FOUND(0x05, "Requested entry was not found on dongle."),
    ERR_TOUCH_TIMEOUT(0x06, "Physical BOOT button was not pressed within 10 seconds."),
    ERR_INVALID_FORMAT(0x07, "Invalid command or backup format."),
    ERR_STORAGE_FULL(0x08, "Dongle LittleFS vault storage is full."),
    ERR_NO_SPACE(0x09, "Not enough free storage on the dongle.");

    companion object {
        fun fromByte(value: Byte): StatusCode =
            entries.firstOrNull { it.code == value } ?: ERR_INVALID_FORMAT
    }
}

/** Optional parts of the firmware: bits of `features` in RSP_HELLO. [bit] is the mask, for example `1 shl 0`. */
enum class DongleFeature(val bit: Int)

enum class LockState(val wireValue: Int) {
    LOCKED(0),
    UNLOCKED(1),
    UNINITIALIZED(2);

    companion object {
        fun fromWire(value: Int): LockState =
            entries.firstOrNull { it.wireValue == value } ?: LOCKED
    }
}

enum class AutoTypeMode(val wireValue: String, val label: String) {
    USER_PASS_ENTER("user_pass_enter", "User + Tab + Pass + Enter"),
    USER_ONLY("user_only", "Username Only"),
    PASS_ONLY("pass_only", "Password Only"),
    TOTP_ONLY("totp_only", "2FA Code Only")
}
