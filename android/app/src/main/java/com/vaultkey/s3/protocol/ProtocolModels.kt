package com.vaultkey.s3.protocol

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass
import com.squareup.moshi.Moshi
import com.squareup.moshi.Types

/**
 * JSON & binary command payloads strictly matching PROTOCOL.md Section 4.1.
 */
object ProtocolJson {
    val moshi: Moshi = Moshi.Builder().build()

    inline fun <reified T> toJsonBytes(value: T): ByteArray {
        val adapter = moshi.adapter(T::class.java)
        return adapter.toJson(value).toByteArray(Charsets.UTF_8)
    }

    inline fun <reified T> fromJsonBytes(bytes: ByteArray): T {
        val adapter = moshi.adapter(T::class.java)
        return requireNotNull(adapter.fromJson(bytes.toString(Charsets.UTF_8))) {
            "Failed to parse JSON body for ${T::class.java.simpleName}"
        }
    }

    fun entryListFromJsonBytes(bytes: ByteArray): List<VaultEntrySummary> =
        entryPageFromJsonBytes(bytes).entries

    fun entryPageFromJsonBytes(bytes: ByteArray): PagedEntriesResponse {
        val raw = bytes.toString(Charsets.UTF_8).trimStart()
        if (raw.isEmpty()) return PagedEntriesResponse()
        return if (raw.startsWith("[")) {
            val listType = Types.newParameterizedType(List::class.java, VaultEntrySummary::class.java)
            val list = moshi.adapter<List<VaultEntrySummary>>(listType).fromJson(raw) ?: emptyList()
            PagedEntriesResponse(entries = list, total = list.size, hasMore = false)
        } else {
            moshi.adapter(PagedEntriesResponse::class.java).fromJson(raw) ?: PagedEntriesResponse()
        }
    }

    fun entryListToJsonBytes(entries: List<VaultEntrySummary>): ByteArray {
        val listType = Types.newParameterizedType(List::class.java, VaultEntrySummary::class.java)
        val adapter = moshi.adapter<List<VaultEntrySummary>>(listType)
        return adapter.toJson(entries).toByteArray(Charsets.UTF_8)
    }

    fun passkeyListFromJsonBytes(bytes: ByteArray): List<PasskeySummary> =
        passkeyPageFromJsonBytes(bytes).passkeys

    fun passkeyPageFromJsonBytes(bytes: ByteArray): PagedPasskeysResponse {
        val raw = bytes.toString(Charsets.UTF_8).trimStart()
        if (raw.isEmpty()) return PagedPasskeysResponse()
        return if (raw.startsWith("[")) {
            val listType = Types.newParameterizedType(List::class.java, PasskeySummary::class.java)
            val list = moshi.adapter<List<PasskeySummary>>(listType).fromJson(raw) ?: emptyList()
            PagedPasskeysResponse(passkeys = list, total = list.size, hasMore = false)
        } else {
            moshi.adapter(PagedPasskeysResponse::class.java).fromJson(raw) ?: PagedPasskeysResponse()
        }
    }

    fun passkeyListToJsonBytes(passkeys: List<PasskeySummary>): ByteArray {
        val listType = Types.newParameterizedType(List::class.java, PasskeySummary::class.java)
        val adapter = moshi.adapter<List<PasskeySummary>>(listType)
        return adapter.toJson(passkeys).toByteArray(Charsets.UTF_8)
    }
}

data class HelloHandshakeInfo(
    val firmwareMajor: Int,
    val firmwareMinor: Int,
    val firmwarePatch: Int,
    val lockState: LockState,
    /** Bits of [DongleFeature]; 0 for firmware that is older than all of them. */
    val features: Int
) {
    val firmwareVersionString: String
        get() = "v$firmwareMajor.$firmwareMinor.$firmwarePatch"
}

@JsonClass(generateAdapter = true)
data class PingResponse(
    @Json(name = "lock_state") val lockState: Int = 0,
    @Json(name = "time_synced") val timeSynced: Boolean = false,
    @Json(name = "entry_count") val entryCount: Int = 0
) {
    val parsedLockState: LockState
        get() = LockState.fromWire(lockState)
}

@JsonClass(generateAdapter = true)
data class InitVaultRequest(
    @Json(name = "password") val password: String
)

@JsonClass(generateAdapter = true)
data class UnlockRequest(
    @Json(name = "password") val password: String,
    @Json(name = "unix_time") val unixTime: Long
)

@JsonClass(generateAdapter = true)
data class TimeSyncRequest(
    @Json(name = "unix_time") val unixTime: Long
)

@JsonClass(generateAdapter = true)
data class ErrorRetryBody(
    @Json(name = "retry_after_sec") val retryAfterSec: Int = 0,
    @Json(name = "retries_remaining") val retriesRemaining: Int = -1
)

@JsonClass(generateAdapter = true)
data class ChangeMasterPasswordRequest(
    @Json(name = "current_password") val currentPassword: String,
    @Json(name = "new_password") val newPassword: String
)

@JsonClass(generateAdapter = true)
data class ListPageRequest(
    @Json(name = "offset") val offset: Int = 0,
    @Json(name = "limit") val limit: Int = 15
)

@JsonClass(generateAdapter = true)
data class PagedEntriesResponse(
    @Json(name = "entries") val entries: List<VaultEntrySummary> = emptyList(),
    @Json(name = "total") val total: Int = 0,
    @Json(name = "has_more") val hasMore: Boolean = false
)

@JsonClass(generateAdapter = true)
data class PagedPasskeysResponse(
    @Json(name = "passkeys") val passkeys: List<PasskeySummary> = emptyList(),
    @Json(name = "total") val total: Int = 0,
    @Json(name = "has_more") val hasMore: Boolean = false
)

/**
 * Lightweight entry metadata returned by CMD_LIST_ENTRIES (0x20).
 * Contains NO passwords and NO raw TOTP seeds.
 */
@JsonClass(generateAdapter = true)
data class VaultEntrySummary(
    @Json(name = "id") val id: Int,
    @Json(name = "title") val title: String,
    @Json(name = "user") val user: String,
    @Json(name = "domain") val domain: String = "",
    @Json(name = "pkg") val pkg: String = "",
    @Json(name = "tag") val tag: String = "",
    @Json(name = "pinned") val pinned: Boolean = false,
    @Json(name = "has_totp") val hasTotp: Boolean = false
)

@JsonClass(generateAdapter = true)
data class EntryIdRequest(
    @Json(name = "id") val id: Int
)

/**
 * Decrypted password + metadata returned on demand by CMD_GET_ENTRY (0x21).
 * Never contains raw TOTP seed.
 */
@JsonClass(generateAdapter = true)
data class VaultEntryDetail(
    @Json(name = "id") val id: Int,
    @Json(name = "title") val title: String,
    @Json(name = "user") val user: String,
    @Json(name = "pass") val pass: String,
    @Json(name = "domain") val domain: String = "",
    @Json(name = "pkg") val pkg: String = "",
    @Json(name = "tag") val tag: String = "",
    @Json(name = "pinned") val pinned: Boolean = false,
    @Json(name = "has_totp") val hasTotp: Boolean = false
)

@JsonClass(generateAdapter = true)
data class UpsertEntryRequest(
    @Json(name = "id") val id: Int,
    @Json(name = "title") val title: String,
    @Json(name = "user") val user: String,
    @Json(name = "pass") val pass: String,
    @Json(name = "domain") val domain: String = "",
    @Json(name = "pkg") val pkg: String = "",
    @Json(name = "tag") val tag: String? = null,
    @Json(name = "pinned") val pinned: Boolean? = null,
    @Json(name = "totp_secret") val totpSecret: String? = null,
    @Json(name = "totp_digits") val totpDigits: Int = 6,
    @Json(name = "totp_period") val totpPeriod: Int = 30
)

/**
 * Discoverable FIDO2 / CTAP2 Passkey metadata returned by CMD_LIST_PASSKEYS (0x60).
 * Private keys NEVER leave the ESP32-S3.
 */
@JsonClass(generateAdapter = true)
data class PasskeySummary(
    @Json(name = "id") val id: Int,
    @Json(name = "rp_id") val rpId: String,
    @Json(name = "rp_name") val rpName: String = "",
    @Json(name = "user_name") val userName: String = "",
    @Json(name = "user_display_name") val userDisplayName: String = "",
    @Json(name = "sign_count") val signCount: Long = 0L,
    @Json(name = "created_at") val createdAt: Long = 0L
)

@JsonClass(generateAdapter = true)
data class PasskeyIdRequest(
    @Json(name = "id") val id: Int
)

@JsonClass(generateAdapter = true)
data class FidoStatusResponse(
    @Json(name = "pin_set") val pinSet: Boolean = false,
    @Json(name = "retries_remaining") val retriesRemaining: Int = 8,
    @Json(name = "max_retries") val maxRetries: Int = 8,
    @Json(name = "blocked") val blocked: Boolean = false,
    @Json(name = "passkey_count") val passkeyCount: Int = 0,
    @Json(name = "last_trace") val lastTrace: List<String> = emptyList()
) {
    val isBlocked: Boolean
        get() = blocked || (pinSet && retriesRemaining == 0)
}

@JsonClass(generateAdapter = true)
data class SetFidoPinRequest(
    @Json(name = "current_pin") val currentPin: String? = null,
    @Json(name = "new_pin") val newPin: String? = null,
    @Json(name = "master_password") val masterPassword: String? = null,
    @Json(name = "max_retries") val maxRetries: Int? = null
)

@JsonClass(generateAdapter = true)
data class UpsertEntryResponse(
    @Json(name = "id") val id: Int = 0
)

@JsonClass(generateAdapter = true)
data class TotpResponse(
    @Json(name = "code") val code: String,
    @Json(name = "remaining_sec") val remainingSec: Int
)

@JsonClass(generateAdapter = true)
data class AutoTypeRequest(
    @Json(name = "id") val id: Int,
    @Json(name = "mode") val mode: String,
    @Json(name = "require_touch") val requireTouch: Boolean = false,
    @Json(name = "win_alt_mode") val winAltMode: Boolean = false
)

@JsonClass(generateAdapter = true)
data class ExportBeginResponse(
    @Json(name = "total_size") val totalSize: Int,
    @Json(name = "chunk_size") val chunkSize: Int = ProtocolConstants.BACKUP_DEFAULT_CHUNK_SIZE,
    @Json(name = "sha256") val sha256: String
)

@JsonClass(generateAdapter = true)
data class ExportChunkRequest(
    @Json(name = "offset") val offset: Int
)

@JsonClass(generateAdapter = true)
data class ImportBeginRequest(
    @Json(name = "total_size") val totalSize: Int,
    @Json(name = "sha256") val sha256: String
)

class DongleProtocolException(
    val statusCode: StatusCode,
    val retryAfterSec: Int = 0,
    val retriesRemaining: Int = -1,
    message: String = statusCode.defaultMessage
) : Exception(message)

class SessionDesyncException(
    message: String = "Session encryption lost sync. Please reconnect to your dongle.",
    cause: Throwable? = null
) : IllegalStateException(message, cause)
