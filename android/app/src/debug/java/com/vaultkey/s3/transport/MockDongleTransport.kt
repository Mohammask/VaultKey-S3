package com.vaultkey.s3.transport

import com.vaultkey.s3.crypto.DeviceSessionCrypto
import com.vaultkey.s3.crypto.TotpEngine
import com.vaultkey.s3.protocol.AutoTypeRequest
import com.vaultkey.s3.protocol.ChangeMasterPasswordRequest
import com.vaultkey.s3.protocol.EntryIdRequest
import com.vaultkey.s3.protocol.ErrorRetryBody
import com.vaultkey.s3.protocol.ExportBeginResponse
import com.vaultkey.s3.protocol.ExportChunkRequest
import com.vaultkey.s3.protocol.FidoStatusResponse
import com.vaultkey.s3.protocol.FrameCodec
import com.vaultkey.s3.protocol.FrameReassembler
import com.vaultkey.s3.protocol.ImportBeginRequest
import com.vaultkey.s3.protocol.InitVaultRequest
import com.vaultkey.s3.protocol.ListPageRequest
import com.vaultkey.s3.protocol.LockState
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.PagedEntriesResponse
import com.vaultkey.s3.protocol.PagedPasskeysResponse
import com.vaultkey.s3.protocol.PasskeyIdRequest
import com.vaultkey.s3.protocol.PasskeySummary
import com.vaultkey.s3.protocol.PingResponse
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.ProtocolFrame
import com.vaultkey.s3.protocol.ProtocolJson
import com.vaultkey.s3.protocol.SetFidoPinRequest
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.protocol.TimeSyncRequest
import com.vaultkey.s3.protocol.TotpResponse
import com.vaultkey.s3.protocol.UnlockRequest
import com.vaultkey.s3.protocol.UpsertEntryRequest
import com.vaultkey.s3.protocol.UpsertEntryResponse
import com.vaultkey.s3.protocol.VaultEntryDetail
import com.vaultkey.s3.protocol.VaultEntrySummary
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

/**
 * Debug-only full PROTOCOL.md firmware simulator.
 *
 * Exercises 100% of the real framing, 64-byte chunking, X25519 + HKDF-SHA256 + AES-256-GCM
 * session crypto, brute-force rate limiting, hardware-side RFC 6238 TOTP computation (seeds never
 * leave this class), simulated BOOT button confirmation, and SHA-256 chunked backup export/import.
 */
class MockDongleTransport(
    initialUninitialized: Boolean = false,
    private val simulatedTouchDelayMs: Long = 900L,
    private val simulatedCommandDelayMs: Long = 0L,
    private val emitDebugTrace: Boolean = false
) : DongleTransport {

    private data class StoredEntry(
        val id: Int,
        val title: String,
        val user: String,
        val pass: String,
        val domain: String,
        val pkg: String,
        val tag: String = "",
        val pinned: Boolean = false,
        val totpSecret: String?,
        val totpDigits: Int = 6,
        val totpPeriod: Int = 30
    )

    override val transportType: TransportType = TransportType.DEBUG_MOCK

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val deviceCrypto = DeviceSessionCrypto()
    private val rxReassembler = FrameReassembler()
    private val txReassembler = FrameReassembler()

    private val _connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    override val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _incomingFrames = MutableSharedFlow<ProtocolFrame>(
        replay = 0,
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    override val incomingFrames: SharedFlow<ProtocolFrame> = _incomingFrames.asSharedFlow()

    // Simulated ESP32-S3 LittleFS/NVS vault state
    private var masterPassword: String? = if (initialUninitialized) null else DEFAULT_DEBUG_PASSWORD
    private var lockState: LockState = if (initialUninitialized) LockState.UNINITIALIZED else LockState.LOCKED
    private var failedAttempts: Int = 0
    private var lockoutUntilEpochMs: Long = 0L
    private var clockOffsetSeconds: Long? = null

    private val nextId = AtomicInteger(6)
    private val entries = linkedMapOf<Int, StoredEntry>().apply {
        if (!initialUninitialized) {
            put(
                1,
                StoredEntry(
                    id = 1,
                    title = "GitHub",
                    user = "alex-dev",
                    pass = "Tr0ub4dor&3#VaultS3!",
                    domain = "github.com",
                    pkg = "com.github.android",
                    tag = "Dev",
                    pinned = true,
                    totpSecret = "JBSWY3DPEHPK3PXP"
                )
            )
            put(
                2,
                StoredEntry(
                    id = 2,
                    title = "Proton Mail",
                    user = "alex@example.com",
                    pass = "Pr0t0n-Hardware-Key-94!",
                    domain = "account.proton.me",
                    pkg = "ch.protonmail.android",
                    tag = "Personal",
                    totpSecret = "GEZDGNBVGY3TQOJQ"
                )
            )
            put(
                3,
                StoredEntry(
                    id = 3,
                    title = "Cloudflare",
                    user = "alex@example.com",
                    pass = "Cf!9xR2mQp#88LkZw",
                    domain = "dash.cloudflare.com",
                    pkg = "",
                    tag = "Work",
                    totpSecret = "MFRGGZDFMZTWQ2LK"
                )
            )
            put(
                4,
                StoredEntry(
                    id = 4,
                    title = "Bitwarden",
                    user = "alex@example.com",
                    pass = "Bw$4mN7vKj@22PqXr",
                    domain = "vault.bitwarden.com",
                    pkg = "com.x8bit.bitwarden",
                    tag = "Personal",
                    totpSecret = "KRSXG5CTMVRXEZLU"
                )
            )
            put(
                5,
                StoredEntry(
                    id = 5,
                    title = "SSH Lab",
                    user = "alex-dev",
                    pass = "Ssh#88Lab!Node01",
                    domain = "lab.example.com",
                    pkg = "",
                    tag = "Dev",
                    totpSecret = null
                )
            )
        }
    }

    // Simulated FIDO2/CTAP2 discoverable passkeys
    private var fidoPin: String? = "1234"
    private var fidoPinSet: Boolean = true
    private var fidoMaxRetries: Int = 8
    private var fidoPinRetries: Int = 8
    private val passkeys = linkedMapOf<Int, PasskeySummary>().apply {
        if (!initialUninitialized) {
            val nowSec = System.currentTimeMillis() / 1000L
            put(
                1,
                PasskeySummary(
                    id = 1,
                    rpId = "github.com",
                    rpName = "GitHub",
                    userName = "alex-dev",
                    userDisplayName = "Alex",
                    signCount = 4L,
                    createdAt = nowSec - 86_400L * 14
                )
            )
            put(
                2,
                PasskeySummary(
                    id = 2,
                    rpId = "google.com",
                    rpName = "Google",
                    userName = "alex@example.com",
                    userDisplayName = "Alex",
                    signCount = 2L,
                    createdAt = nowSec - 86_400L * 6
                )
            )
            put(
                3,
                PasskeySummary(
                    id = 3,
                    rpId = "discord.com",
                    rpName = "Discord",
                    userName = "alex",
                    userDisplayName = "Alex",
                    signCount = 7L,
                    createdAt = nowSec - 3_600L * 18
                )
            )
        }
    }

    // Simulated backup export/import buffers
    private var activeExportBlob: ByteArray? = null
    private var pendingImportExpectedSize: Int = 0
    private var pendingImportExpectedSha256: String = ""
    private var pendingImportBuffer = ByteArrayOutputStream()

    override suspend fun connect() {
        _connectionState.value = ConnectionState.Connecting("VaultKey-S3 (Virtual)")
        delay(220)
        deviceCrypto.close()
        rxReassembler.reset()
        txReassembler.reset()
        _connectionState.value = ConnectionState.Connected(
            label = "VaultKey-S3 (Virtual)",
            transportType = TransportType.DEBUG_MOCK,
            negotiatedMtu = 517
        )
    }

    override suspend fun disconnect() {
        deviceCrypto.close()
        rxReassembler.reset()
        txReassembler.reset()
        if (lockState == LockState.UNLOCKED) {
            lockState = LockState.LOCKED
        }
        _connectionState.value = ConnectionState.Disconnected
    }

    override suspend fun sendFrame(frame: ProtocolFrame) {
        // Exercise real framing + 64-byte chunking + reassembly roundtrip
        val encoded = FrameCodec.encode(frame)
        val chunks = FrameCodec.chunk(encoded, ProtocolConstants.USB_BULK_MAX_PACKET_SIZE)
        for (chunk in chunks) {
            val reassembled = rxReassembler.feed(chunk)
            for (rxFrame in reassembled) {
                scope.launch {
                    handleIncomingFrame(rxFrame)
                }
            }
        }
    }

    private suspend fun handleIncomingFrame(frame: ProtocolFrame) {
        if (simulatedCommandDelayMs > 0 && frame.isEncrypted) {
            delay(simulatedCommandDelayMs)
        }
        val innerPlaintext = if (frame.isEncrypted) {
            if (!deviceCrypto.isEstablished) {
                emitResponse(frame.seq, Opcode.CMD_PING.code, StatusCode.ERR_INVALID_FORMAT, encrypted = false)
                return
            }
            deviceCrypto.decryptFromClient(frame.payload)
        } else {
            frame.payload
        }

        if (innerPlaintext.size < ProtocolConstants.INNER_HEADER_SIZE) {
            emitResponse(frame.seq, 0x00, StatusCode.ERR_INVALID_FORMAT, encrypted = frame.isEncrypted)
            return
        }

        val opcodeByte = innerPlaintext[0]
        val opcode = Opcode.fromByte(opcodeByte)
        val body = innerPlaintext.copyOfRange(ProtocolConstants.INNER_HEADER_SIZE, innerPlaintext.size)

        if (opcode == null) {
            emitResponse(frame.seq, opcodeByte, StatusCode.ERR_INVALID_FORMAT, encrypted = frame.isEncrypted)
            return
        }

        // Enforce PROTOCOL.md Section 2: Plaintext ONLY allowed for CMD_HELLO and CMD_PING
        if (!frame.isEncrypted && opcode != Opcode.CMD_HELLO && opcode != Opcode.CMD_PING) {
            emitResponse(frame.seq, opcodeByte, StatusCode.ERR_INVALID_FORMAT, encrypted = false)
            return
        }

        when (opcode) {
            Opcode.CMD_HELLO -> handleHello(frame.seq, body)
            Opcode.CMD_PING -> handlePing(frame.seq, frame.isEncrypted)
            Opcode.CMD_INIT_VAULT -> handleInitVault(frame.seq, body)
            Opcode.CMD_UNLOCK -> handleUnlock(frame.seq, body)
            Opcode.CMD_LOCK -> handleLock(frame.seq)
            Opcode.CMD_TIME_SYNC -> handleTimeSync(frame.seq, body)
            Opcode.CMD_CHANGE_MASTER_PASSWORD -> handleChangeMasterPassword(frame.seq, body)
            Opcode.CMD_LIST_ENTRIES -> handleListEntries(frame.seq, body)
            Opcode.CMD_GET_ENTRY -> handleGetEntry(frame.seq, body)
            Opcode.CMD_UPSERT_ENTRY -> handleUpsertEntry(frame.seq, body)
            Opcode.CMD_DELETE_ENTRY -> handleDeleteEntry(frame.seq, body)
            Opcode.CMD_GET_TOTP -> handleGetTotp(frame.seq, body)
            Opcode.CMD_AUTO_TYPE -> handleAutoType(frame.seq, body)
            Opcode.CMD_EXPORT_BEGIN -> handleExportBegin(frame.seq)
            Opcode.CMD_EXPORT_CHUNK -> handleExportChunk(frame.seq, body)
            Opcode.CMD_IMPORT_BEGIN -> handleImportBegin(frame.seq, body)
            Opcode.CMD_IMPORT_CHUNK -> handleImportChunk(frame.seq, body)
            Opcode.CMD_LIST_PASSKEYS -> handleListPasskeys(frame.seq, body)
            Opcode.CMD_DELETE_PASSKEY -> handleDeletePasskey(frame.seq, body)
            Opcode.CMD_GET_FIDO_STATUS -> handleGetFidoStatus(frame.seq)
            Opcode.CMD_SET_FIDO_PIN -> handleSetFidoPin(frame.seq, body)
        }
    }

    private suspend fun handleHello(seq: UByte, body: ByteArray) {
        if (body.size < ProtocolConstants.X25519_KEY_SIZE + ProtocolConstants.NONCE_RANDOM_SIZE) {
            emitResponse(seq, Opcode.CMD_HELLO.code, StatusCode.ERR_INVALID_FORMAT, encrypted = false)
            return
        }
        val cPub = body.copyOfRange(0, ProtocolConstants.X25519_KEY_SIZE)
        val cNonce = body.copyOfRange(
            ProtocolConstants.X25519_KEY_SIZE,
            ProtocolConstants.X25519_KEY_SIZE + ProtocolConstants.NONCE_RANDOM_SIZE
        )
        val (dPub, dNonce) = deviceCrypto.acceptHandshake(cPub, cNonce)

        // RSP_HELLO body: D_pub (32B) + device_nonce (16B) + fw_version (3B) + lock_state (1B)
        val rspBody = ByteArray(ProtocolConstants.X25519_KEY_SIZE + ProtocolConstants.NONCE_RANDOM_SIZE + 4)
        System.arraycopy(dPub, 0, rspBody, 0, 32)
        System.arraycopy(dNonce, 0, rspBody, 32, 16)
        rspBody[48] = 1 // fw major
        rspBody[49] = 2 // fw minor
        rspBody[50] = 2 // fw patch
        rspBody[51] = lockState.wireValue.toByte()

        emitResponse(seq, Opcode.CMD_HELLO.code, StatusCode.OK, rspBody, encrypted = false)
    }

    private suspend fun handlePing(seq: UByte, encrypted: Boolean) {
        val rsp = PingResponse(
            lockState = lockState.wireValue,
            timeSynced = clockOffsetSeconds != null,
            entryCount = entries.size
        )
        emitResponse(seq, Opcode.CMD_PING.code, StatusCode.OK, ProtocolJson.toJsonBytes(rsp), encrypted)
    }

    private suspend fun handleInitVault(seq: UByte, body: ByteArray) {
        val req = runCatching { ProtocolJson.fromJsonBytes<InitVaultRequest>(body) }.getOrNull()
        if (req == null || req.password.length < 6) {
            emitResponse(seq, Opcode.CMD_INIT_VAULT.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        masterPassword = req.password
        lockState = LockState.UNLOCKED
        failedAttempts = 0
        lockoutUntilEpochMs = 0L
        emitResponse(seq, Opcode.CMD_INIT_VAULT.code, StatusCode.OK)
    }

    private suspend fun handleUnlock(seq: UByte, body: ByteArray) {
        val req = runCatching { ProtocolJson.fromJsonBytes<UnlockRequest>(body) }.getOrNull()
        if (req == null) {
            emitResponse(seq, Opcode.CMD_UNLOCK.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }

        val nowMs = System.currentTimeMillis()
        if (nowMs < lockoutUntilEpochMs) {
            val remaining = ((lockoutUntilEpochMs - nowMs + 999) / 1000).toInt().coerceAtLeast(1)
            emitResponse(
                seq,
                Opcode.CMD_UNLOCK.code,
                StatusCode.ERR_RATE_LIMITED,
                ProtocolJson.toJsonBytes(ErrorRetryBody(remaining))
            )
            return
        }

        if (masterPassword == null) {
            emitResponse(seq, Opcode.CMD_UNLOCK.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }

        // Persist failed attempt count before password verification per PROTOCOL.md Section 3.2
        if (req.password != masterPassword) {
            failedAttempts++
            val delaySec = when {
                failedAttempts <= 3 -> 0
                failedAttempts == 4 -> 5
                failedAttempts == 5 -> 15
                else -> 60
            }
            if (delaySec > 0) {
                lockoutUntilEpochMs = nowMs + delaySec * 1000L
            }
            emitResponse(
                seq,
                Opcode.CMD_UNLOCK.code,
                StatusCode.ERR_BAD_PASSWORD,
                ProtocolJson.toJsonBytes(ErrorRetryBody(delaySec))
            )
            return
        }

        failedAttempts = 0
        lockoutUntilEpochMs = 0L
        clockOffsetSeconds = req.unixTime - (nowMs / 1000L)
        lockState = LockState.UNLOCKED
        emitResponse(seq, Opcode.CMD_UNLOCK.code, StatusCode.OK)
    }

    private suspend fun handleLock(seq: UByte) {
        if (lockState == LockState.UNLOCKED) {
            lockState = LockState.LOCKED
        }
        emitResponse(seq, Opcode.CMD_LOCK.code, StatusCode.OK)
    }

    private suspend fun handleTimeSync(seq: UByte, body: ByteArray) {
        val req = runCatching { ProtocolJson.fromJsonBytes<TimeSyncRequest>(body) }.getOrNull()
        if (req == null || req.unixTime <= 0L) {
            emitResponse(seq, Opcode.CMD_TIME_SYNC.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        clockOffsetSeconds = req.unixTime - (System.currentTimeMillis() / 1000L)
        emitResponse(seq, Opcode.CMD_TIME_SYNC.code, StatusCode.OK)
    }

    private suspend fun handleChangeMasterPassword(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_CHANGE_MASTER_PASSWORD.code, StatusCode.ERR_LOCKED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<ChangeMasterPasswordRequest>(body) }.getOrNull()
        if (req == null || req.newPassword.length < 8) {
            emitResponse(seq, Opcode.CMD_CHANGE_MASTER_PASSWORD.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        val nowMs = System.currentTimeMillis()
        if (nowMs < lockoutUntilEpochMs) {
            val remaining = ((lockoutUntilEpochMs - nowMs + 999) / 1000).toInt().coerceAtLeast(1)
            emitResponse(
                seq,
                Opcode.CMD_CHANGE_MASTER_PASSWORD.code,
                StatusCode.ERR_RATE_LIMITED,
                ProtocolJson.toJsonBytes(ErrorRetryBody(retryAfterSec = remaining))
            )
            return
        }
        if (req.currentPassword != masterPassword) {
            failedAttempts++
            val delaySec = when {
                failedAttempts <= 3 -> 0
                failedAttempts == 4 -> 5
                failedAttempts == 5 -> 15
                else -> 60
            }
            if (delaySec > 0) lockoutUntilEpochMs = nowMs + delaySec * 1000L
            emitResponse(
                seq,
                Opcode.CMD_CHANGE_MASTER_PASSWORD.code,
                StatusCode.ERR_BAD_PASSWORD,
                ProtocolJson.toJsonBytes(ErrorRetryBody(retryAfterSec = delaySec))
            )
            return
        }
        failedAttempts = 0
        lockoutUntilEpochMs = 0L
        masterPassword = req.newPassword
        emitResponse(seq, Opcode.CMD_CHANGE_MASTER_PASSWORD.code, StatusCode.OK)
    }

    private suspend fun handleListEntries(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_LIST_ENTRIES.code, StatusCode.ERR_LOCKED)
            return
        }
        val list = entries.values.map {
            VaultEntrySummary(
                id = it.id,
                title = it.title,
                user = it.user,
                domain = it.domain,
                pkg = it.pkg,
                tag = it.tag,
                pinned = it.pinned,
                hasTotp = !it.totpSecret.isNullOrBlank()
            )
        }
        val rawBody = body.toString(Charsets.UTF_8)
        val paginated = rawBody.contains("\"offset\"") || rawBody.contains("\"limit\"")
        val pageReq = if (body.isNotEmpty()) {
            runCatching { ProtocolJson.fromJsonBytes<ListPageRequest>(body) }.getOrNull()
        } else null
        val offset = (pageReq?.offset ?: 0).coerceAtLeast(0)
        val limit = (pageReq?.limit ?: 15).coerceIn(1, 50)
        val maxJson = if (paginated) 3800 - 48 else 3800
        val pageItems = mutableListOf<VaultEntrySummary>()
        var runningLen = 2
        for (idx in offset until list.size) {
            if (paginated && pageItems.size >= limit) break
            val item = list[idx]
            val itemLen = ProtocolJson.toJsonBytes(item).size
            val extra = itemLen + if (pageItems.isNotEmpty()) 1 else 0
            if (pageItems.isNotEmpty() && runningLen + extra > maxJson) break
            pageItems.add(item)
            runningLen += extra
        }
        val rspBytes = if (paginated) {
            val hasMore = (offset + pageItems.size) < list.size
            ProtocolJson.toJsonBytes(PagedEntriesResponse(entries = pageItems, total = list.size, hasMore = hasMore))
        } else {
            ProtocolJson.entryListToJsonBytes(pageItems)
        }
        emitResponse(seq, Opcode.CMD_LIST_ENTRIES.code, StatusCode.OK, rspBytes)
    }

    private suspend fun handleGetEntry(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_GET_ENTRY.code, StatusCode.ERR_LOCKED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<EntryIdRequest>(body) }.getOrNull()
        val entry = req?.let { entries[it.id] }
        if (entry == null) {
            emitResponse(seq, Opcode.CMD_GET_ENTRY.code, StatusCode.ERR_NOT_FOUND)
            return
        }
        // SECURITY CONTRACT: Never return raw TOTP seed
        val detail = VaultEntryDetail(
            id = entry.id,
            title = entry.title,
            user = entry.user,
            pass = entry.pass,
            domain = entry.domain,
            pkg = entry.pkg,
            tag = entry.tag,
            pinned = entry.pinned,
            hasTotp = !entry.totpSecret.isNullOrBlank()
        )
        emitResponse(seq, Opcode.CMD_GET_ENTRY.code, StatusCode.OK, ProtocolJson.toJsonBytes(detail))
    }

    private suspend fun handleUpsertEntry(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_UPSERT_ENTRY.code, StatusCode.ERR_LOCKED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<UpsertEntryRequest>(body) }.getOrNull()
        if (req == null || req.title.isBlank()) {
            emitResponse(seq, Opcode.CMD_UPSERT_ENTRY.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        val existing = if (req.id > 0) entries[req.id] else null
        val targetId = if (req.id == 0) nextId.getAndIncrement() else req.id
        val normalizedSecret = when {
            req.totpSecret == null -> existing?.totpSecret // omitted: preserve existing secret
            req.totpSecret.isBlank() -> null // explicit empty string: clear TOTP secret
            else -> req.totpSecret.trim().uppercase().replace(" ", "")
        }
        if (normalizedSecret != null && !TotpEngine.isValidBase32(normalizedSecret)) {
            emitResponse(seq, Opcode.CMD_UPSERT_ENTRY.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        entries[targetId] = StoredEntry(
            id = targetId,
            title = req.title.trim(),
            user = req.user.trim(),
            pass = req.pass,
            domain = req.domain.trim(),
            pkg = req.pkg.trim(),
            tag = req.tag?.trim()?.take(24) ?: (existing?.tag ?: ""),
            pinned = req.pinned ?: (existing?.pinned ?: false),
            totpSecret = normalizedSecret,
            totpDigits = req.totpDigits,
            totpPeriod = req.totpPeriod
        )
        emitResponse(
            seq,
            Opcode.CMD_UPSERT_ENTRY.code,
            StatusCode.OK,
            ProtocolJson.toJsonBytes(UpsertEntryResponse(targetId))
        )
    }

    private suspend fun handleDeleteEntry(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_DELETE_ENTRY.code, StatusCode.ERR_LOCKED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<EntryIdRequest>(body) }.getOrNull()
        if (req == null || entries.remove(req.id) == null) {
            emitResponse(seq, Opcode.CMD_DELETE_ENTRY.code, StatusCode.ERR_NOT_FOUND)
            return
        }
        emitResponse(seq, Opcode.CMD_DELETE_ENTRY.code, StatusCode.OK)
    }

    private suspend fun handleGetTotp(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_GET_TOTP.code, StatusCode.ERR_LOCKED)
            return
        }
        val offset = clockOffsetSeconds
        if (offset == null) {
            emitResponse(seq, Opcode.CMD_GET_TOTP.code, StatusCode.ERR_TIME_NOT_SYNCED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<EntryIdRequest>(body) }.getOrNull()
        val entry = req?.let { entries[it.id] }
        val secret = entry?.totpSecret
        if (entry == null || secret.isNullOrBlank()) {
            emitResponse(seq, Opcode.CMD_GET_TOTP.code, StatusCode.ERR_NOT_FOUND)
            return
        }
        val deviceNowSec = (System.currentTimeMillis() / 1000L) + offset
        val (code, remaining) = TotpEngine.generateTotp(
            base32Secret = secret,
            unixTimeSeconds = deviceNowSec,
            digits = entry.totpDigits,
            periodSeconds = entry.totpPeriod
        )
        emitResponse(
            seq,
            Opcode.CMD_GET_TOTP.code,
            StatusCode.OK,
            ProtocolJson.toJsonBytes(TotpResponse(code = code, remainingSec = remaining))
        )
    }

    private suspend fun handleAutoType(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_AUTO_TYPE.code, StatusCode.ERR_LOCKED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<AutoTypeRequest>(body) }.getOrNull()
        if (req == null || !entries.containsKey(req.id)) {
            emitResponse(seq, Opcode.CMD_AUTO_TYPE.code, StatusCode.ERR_NOT_FOUND)
            return
        }
        if (req.requireTouch && simulatedTouchDelayMs > 0) {
            // Simulates fast yellow/white LED waiting for short BOOT button press
            delay(simulatedTouchDelayMs)
        }
        emitResponse(seq, Opcode.CMD_AUTO_TYPE.code, StatusCode.OK)
    }

    private suspend fun handleExportBegin(seq: UByte) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_EXPORT_BEGIN.code, StatusCode.ERR_LOCKED)
            return
        }
        // Build deterministic simulated encrypted vault snapshot blob
        val header = "VKBK1".toByteArray(Charsets.UTF_8)
        val payload = entries.values.joinToString("\n") {
            "${it.id}|${it.title}|${it.user}|${it.pass}|${it.domain}|${it.pkg}|${it.totpSecret.orEmpty()}"
        }.toByteArray(Charsets.UTF_8)
        val snapshot = ByteArray(header.size + payload.size).apply {
            System.arraycopy(header, 0, this, 0, header.size)
            for (i in payload.indices) {
                this[header.size + i] = (payload[i].toInt() xor 0x5A).toByte()
            }
        }
        activeExportBlob = snapshot
        val digestHex = sha256Hex(snapshot)
        val rsp = ExportBeginResponse(
            totalSize = snapshot.size,
            chunkSize = ProtocolConstants.BACKUP_DEFAULT_CHUNK_SIZE,
            sha256 = digestHex
        )
        emitResponse(seq, Opcode.CMD_EXPORT_BEGIN.code, StatusCode.OK, ProtocolJson.toJsonBytes(rsp))
    }

    private suspend fun handleExportChunk(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_EXPORT_CHUNK.code, StatusCode.ERR_LOCKED)
            return
        }
        val blob = activeExportBlob
        val req = runCatching { ProtocolJson.fromJsonBytes<ExportChunkRequest>(body) }.getOrNull()
        if (blob == null || req == null || req.offset < 0 || req.offset >= blob.size) {
            emitResponse(seq, Opcode.CMD_EXPORT_CHUNK.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        val end = minOf(req.offset + ProtocolConstants.BACKUP_DEFAULT_CHUNK_SIZE, blob.size)
        val chunk = blob.copyOfRange(req.offset, end)
        emitResponse(seq, Opcode.CMD_EXPORT_CHUNK.code, StatusCode.OK, chunk)
    }

    private suspend fun handleImportBegin(seq: UByte, body: ByteArray) {
        // Real ESP32-S3 firmware allows cold-cloning onto Uninitialized, Locked, or Unlocked units
        val req = runCatching { ProtocolJson.fromJsonBytes<ImportBeginRequest>(body) }.getOrNull()
        if (req == null || req.totalSize <= 0 || req.sha256.length != 64) {
            emitResponse(seq, Opcode.CMD_IMPORT_BEGIN.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        pendingImportExpectedSize = req.totalSize
        pendingImportExpectedSha256 = req.sha256.lowercase()
        pendingImportBuffer = ByteArrayOutputStream(req.totalSize)
        emitResponse(seq, Opcode.CMD_IMPORT_BEGIN.code, StatusCode.OK)
    }

    private suspend fun handleImportChunk(seq: UByte, body: ByteArray) {
        if (body.size < 4 || pendingImportExpectedSize <= 0) {
            emitResponse(seq, Opcode.CMD_IMPORT_CHUNK.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        val offset = ByteBuffer.wrap(body, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int
        if (offset != pendingImportBuffer.size()) {
            emitResponse(seq, Opcode.CMD_IMPORT_CHUNK.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        pendingImportBuffer.write(body, 4, body.size - 4)

        if (pendingImportBuffer.size() >= pendingImportExpectedSize) {
            val full = pendingImportBuffer.toByteArray()
            val actualHash = sha256Hex(full)
            if (full.size != pendingImportExpectedSize || actualHash != pendingImportExpectedSha256) {
                pendingImportExpectedSize = 0
                pendingImportBuffer.reset()
                emitResponse(seq, Opcode.CMD_IMPORT_CHUNK.code, StatusCode.ERR_INVALID_FORMAT)
                return
            }
            // Atomic swap simulation if valid VKBK1 mock format
            if (full.size >= 5 && full.copyOfRange(0, 5).toString(Charsets.UTF_8) == "VKBK1") {
                val decoded = ByteArray(full.size - 5) { idx ->
                    (full[5 + idx].toInt() xor 0x5A).toByte()
                }.toString(Charsets.UTF_8)
                val parsed = linkedMapOf<Int, StoredEntry>()
                decoded.lines().filter { it.isNotBlank() }.forEach { line ->
                    val parts = line.split("|")
                    if (parts.size >= 7) {
                        val id = parts[0].toIntOrNull() ?: return@forEach
                        parsed[id] = StoredEntry(
                            id = id,
                            title = parts[1],
                            user = parts[2],
                            pass = parts[3],
                            domain = parts[4],
                            pkg = parts[5],
                            totpSecret = parts[6].ifBlank { null }
                        )
                    }
                }
                entries.clear()
                entries.putAll(parsed)
                nextId.set((entries.keys.maxOrNull() ?: 0) + 1)
            }
            if (masterPassword == null) {
                masterPassword = DEFAULT_DEBUG_PASSWORD
            }
            failedAttempts = 0
            lockoutUntilEpochMs = 0L
            lockState = LockState.LOCKED
            pendingImportExpectedSize = 0
            pendingImportBuffer.reset()
        }
        emitResponse(seq, Opcode.CMD_IMPORT_CHUNK.code, StatusCode.OK)
    }

    private suspend fun handleListPasskeys(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_LIST_PASSKEYS.code, StatusCode.ERR_LOCKED)
            return
        }
        val list = passkeys.values.toList()
        val rawBody = body.toString(Charsets.UTF_8)
        val paginated = rawBody.contains("\"offset\"") || rawBody.contains("\"limit\"")
        val pageReq = if (body.isNotEmpty()) {
            runCatching { ProtocolJson.fromJsonBytes<ListPageRequest>(body) }.getOrNull()
        } else null
        val offset = (pageReq?.offset ?: 0).coerceAtLeast(0)
        val limit = (pageReq?.limit ?: 15).coerceIn(1, 50)
        val maxJson = if (paginated) 3800 - 48 else 3800
        val pageItems = mutableListOf<PasskeySummary>()
        var runningLen = 2
        for (idx in offset until list.size) {
            if (paginated && pageItems.size >= limit) break
            val item = list[idx]
            val itemLen = ProtocolJson.toJsonBytes(item).size
            val extra = itemLen + if (pageItems.isNotEmpty()) 1 else 0
            if (pageItems.isNotEmpty() && runningLen + extra > maxJson) break
            pageItems.add(item)
            runningLen += extra
        }
        val rspBytes = if (paginated) {
            val hasMore = (offset + pageItems.size) < list.size
            ProtocolJson.toJsonBytes(PagedPasskeysResponse(passkeys = pageItems, total = list.size, hasMore = hasMore))
        } else {
            ProtocolJson.passkeyListToJsonBytes(pageItems)
        }
        emitResponse(seq, Opcode.CMD_LIST_PASSKEYS.code, StatusCode.OK, rspBytes)
    }

    private suspend fun handleDeletePasskey(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_DELETE_PASSKEY.code, StatusCode.ERR_LOCKED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<PasskeyIdRequest>(body) }.getOrNull()
        if (req == null || passkeys.remove(req.id) == null) {
            emitResponse(seq, Opcode.CMD_DELETE_PASSKEY.code, StatusCode.ERR_NOT_FOUND)
            return
        }
        emitResponse(seq, Opcode.CMD_DELETE_PASSKEY.code, StatusCode.OK)
    }

    private suspend fun handleGetFidoStatus(seq: UByte) {
        val rsp = FidoStatusResponse(
            pinSet = fidoPinSet,
            retriesRemaining = fidoPinRetries,
            maxRetries = fidoMaxRetries,
            blocked = (fidoPinSet && fidoPinRetries == 0),
            passkeyCount = if (lockState == LockState.UNLOCKED) passkeys.size else 0,
            lastTrace = if (emitDebugTrace) {
                listOf("INIT 0x00 ok", "INFO 0x00 ok", "PIN:05 0x00 L20", "GETASS 0x00 ok_uv")
            } else {
                emptyList()
            }
        )
        emitResponse(seq, Opcode.CMD_GET_FIDO_STATUS.code, StatusCode.OK, ProtocolJson.toJsonBytes(rsp))
    }

    private suspend fun handleSetFidoPin(seq: UByte, body: ByteArray) {
        if (lockState != LockState.UNLOCKED) {
            emitResponse(seq, Opcode.CMD_SET_FIDO_PIN.code, StatusCode.ERR_LOCKED)
            return
        }
        val req = runCatching { ProtocolJson.fromJsonBytes<SetFidoPinRequest>(body) }.getOrNull()
        if (req == null) {
            emitResponse(seq, Opcode.CMD_SET_FIDO_PIN.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }
        val reqMax = req.maxRetries
        if (reqMax != null && reqMax !in 3..8) {
            emitResponse(seq, Opcode.CMD_SET_FIDO_PIN.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }

        // Update max_retries only (accept omitted or JSON null/empty PIN/password fields)
        if (req.newPin.isNullOrEmpty() && reqMax != null &&
            req.masterPassword.isNullOrEmpty() && req.currentPin.isNullOrEmpty()
        ) {
            fidoMaxRetries = reqMax
            if (fidoPinRetries > reqMax) fidoPinRetries = reqMax
            handleGetFidoStatus(seq)
            return
        }

        val newPin = req.newPin
        if (newPin.isNullOrEmpty() || newPin.toByteArray(Charsets.UTF_8).size !in 4..63) {
            emitResponse(seq, Opcode.CMD_SET_FIDO_PIN.code, StatusCode.ERR_INVALID_FORMAT)
            return
        }

        if (!req.masterPassword.isNullOrEmpty()) {
            val nowMs = System.currentTimeMillis()
            if (nowMs < lockoutUntilEpochMs) {
                val remSec = ((lockoutUntilEpochMs - nowMs + 999L) / 1000L).toInt()
                emitResponse(
                    seq,
                    Opcode.CMD_SET_FIDO_PIN.code,
                    StatusCode.ERR_RATE_LIMITED,
                    ProtocolJson.toJsonBytes(ErrorRetryBody(retryAfterSec = remSec, retriesRemaining = fidoPinRetries))
                )
                return
            }
            if (req.masterPassword != masterPassword) {
                failedAttempts++
                val delaySec = when {
                    failedAttempts <= 3 -> 0
                    failedAttempts == 4 -> 5
                    failedAttempts == 5 -> 15
                    else -> 60
                }
                if (delaySec > 0) lockoutUntilEpochMs = nowMs + delaySec * 1000L
                emitResponse(
                    seq,
                    Opcode.CMD_SET_FIDO_PIN.code,
                    StatusCode.ERR_BAD_PASSWORD,
                    ProtocolJson.toJsonBytes(ErrorRetryBody(retryAfterSec = delaySec, retriesRemaining = fidoPinRetries))
                )
                return
            }
            failedAttempts = 0
            lockoutUntilEpochMs = 0L
            if (reqMax != null) fidoMaxRetries = reqMax
            fidoPin = newPin
            fidoPinSet = true
            fidoPinRetries = fidoMaxRetries
            handleGetFidoStatus(seq)
            return
        }

        if (fidoPinSet) {
            if (fidoPinRetries <= 0) {
                emitResponse(
                    seq,
                    Opcode.CMD_SET_FIDO_PIN.code,
                    StatusCode.ERR_RATE_LIMITED,
                    ProtocolJson.toJsonBytes(ErrorRetryBody(retriesRemaining = 0))
                )
                return
            }
            if (req.currentPin.isNullOrEmpty()) {
                emitResponse(seq, Opcode.CMD_SET_FIDO_PIN.code, StatusCode.ERR_INVALID_FORMAT)
                return
            }
            fidoPinRetries--
            if (req.currentPin != fidoPin) {
                val status = if (fidoPinRetries == 0) StatusCode.ERR_RATE_LIMITED else StatusCode.ERR_BAD_PASSWORD
                emitResponse(
                    seq,
                    Opcode.CMD_SET_FIDO_PIN.code,
                    status,
                    ProtocolJson.toJsonBytes(ErrorRetryBody(retriesRemaining = fidoPinRetries))
                )
                return
            }
        }
        if (reqMax != null) fidoMaxRetries = reqMax
        fidoPin = newPin
        fidoPinSet = true
        fidoPinRetries = fidoMaxRetries
        handleGetFidoStatus(seq)
    }

    private suspend fun emitResponse(
        seq: UByte,
        opcodeByte: Byte,
        status: StatusCode,
        body: ByteArray = ByteArray(0),
        encrypted: Boolean = true
    ) {
        val inner = ByteArray(ProtocolConstants.INNER_HEADER_SIZE + body.size)
        inner[0] = opcodeByte
        inner[1] = status.code
        System.arraycopy(body, 0, inner, ProtocolConstants.INNER_HEADER_SIZE, body.size)

        val payload = if (encrypted) deviceCrypto.encryptToClient(inner) else inner
        val flags = if (encrypted) ProtocolConstants.FLAG_ENCRYPTED else ProtocolConstants.FLAG_PLAINTEXT
        val responseFrame = ProtocolFrame(flags = flags, seq = seq, payload = payload)

        // Chunk and reassemble outgoing response to exercise client-side stream framing too
        val encoded = FrameCodec.encode(responseFrame)
        val chunks = FrameCodec.chunk(encoded, ProtocolConstants.USB_BULK_MAX_PACKET_SIZE)
        for (chunk in chunks) {
            val frames = txReassembler.feed(chunk)
            for (f in frames) {
                _incomingFrames.emit(f)
            }
        }
    }

    companion object {
        const val DEFAULT_DEBUG_PASSWORD = "vaultkey-debug"

        fun sha256Hex(data: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(data)
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
