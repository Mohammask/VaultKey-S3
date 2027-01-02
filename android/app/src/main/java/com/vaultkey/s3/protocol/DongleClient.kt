package com.vaultkey.s3.protocol

import com.vaultkey.s3.BuildConfig
import com.vaultkey.s3.crypto.ClientSessionCrypto
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.DongleTransport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * High-level PROTOCOL.md client over any [DongleTransport].
 *
 * Guarantees:
 * - Establishes ephemeral X25519 + HKDF-SHA256 + AES-256-GCM session via CMD_HELLO on connect.
 * - Immediately auto-sends UTC CMD_TIME_SYNC upon connection so TOTP codes are ready right away.
 * - Serializes all RPCs with [commandMutex] and shields in-flight send/receive/decrypt with
 *   [NonCancellable] + bounded timeout so caller cancellation can never desync D2C GCM nonces.
 * - Detects any unexpected AEAD failure / unmatched encrypted frame and fails closed cleanly.
 * - Zeroizes all session keys on disconnect.
 */
class DongleClient(
    val transport: DongleTransport,
    private val onSessionDesynced: ((String) -> Unit)? = null
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val sessionCrypto = ClientSessionCrypto()
    private val commandMutex = Mutex()
    private val seqCounter = AtomicInteger(0)
    private val pendingResponses = ConcurrentHashMap<UByte, CompletableDeferred<ProtocolFrame>>()

    @Volatile
    private var isClosing: Boolean = false

    @Volatile
    private var sessionDesynced: Boolean = false

    private var frameCollectorJob: Job? = null

    val connectionState: StateFlow<ConnectionState>
        get() = transport.connectionState

    var lastHandshakeInfo: HelloHandshakeInfo? = null
        private set

    var lastTimeSyncedEpochSec: Long? = null
        private set

    suspend fun connectAndHandshake(): HelloHandshakeInfo {
        disconnect()
        isClosing = false
        sessionDesynced = false
        transport.connect()

        val collectorReady = CompletableDeferred<Unit>()
        frameCollectorJob = scope.launch {
            transport.incomingFrames
                .onSubscription { collectorReady.complete(Unit) }
                .collect { frame ->
                    val waiter = pendingResponses.remove(frame.seq)
                    if (waiter != null) {
                        waiter.complete(frame)
                    } else if (frame.isEncrypted && !isClosing && sessionCrypto.isEstablished) {
                        // Never silently drop an encrypted D2C frame: its nonce counter already advanced on device.
                        failSessionDesync(
                            "Received unexpected encrypted response (seq=${frame.seq}). Session reset to prevent desync."
                        )
                    }
                }
        }
        collectorReady.await()

        val handshakeInfo = performHelloHandshake()
        lastHandshakeInfo = handshakeInfo

        // Auto-send UTC Time Sync immediately upon connection per architecture requirement
        runCatching {
            val nowSec = System.currentTimeMillis() / 1000L
            syncTime(nowSec)
        }

        return handshakeInfo
    }

    suspend fun disconnect() {
        isClosing = true
        frameCollectorJob?.cancel()
        frameCollectorJob = null
        pendingResponses.values.forEach { it.cancel() }
        pendingResponses.clear()
        sessionCrypto.close()
        lastHandshakeInfo = null
        lastTimeSyncedEpochSec = null
        runCatching { transport.disconnect() }
    }

    private fun failSessionDesync(reason: String, cause: Throwable? = null): SessionDesyncException {
        val ex = SessionDesyncException(reason, cause)
        val shouldNotify = !isClosing && !sessionDesynced
        sessionDesynced = true
        isClosing = true
        sessionCrypto.close()
        pendingResponses.values.forEach { it.completeExceptionally(ex) }
        pendingResponses.clear()
        if (shouldNotify) {
            onSessionDesynced?.invoke(reason)
        }
        return ex
    }

    private suspend fun performHelloHandshake(): HelloHandshakeInfo {
        val (cPub, cNonce) = sessionCrypto.beginHandshake()
        val helloBody = ByteArray(ProtocolConstants.X25519_KEY_SIZE + ProtocolConstants.NONCE_RANDOM_SIZE)
        System.arraycopy(cPub, 0, helloBody, 0, ProtocolConstants.X25519_KEY_SIZE)
        System.arraycopy(
            cNonce,
            0,
            helloBody,
            ProtocolConstants.X25519_KEY_SIZE,
            ProtocolConstants.NONCE_RANDOM_SIZE
        )

        val (_, body) = sendCommandRaw(
            opcode = Opcode.CMD_HELLO,
            body = helloBody,
            encrypted = false,
            timeoutMs = DEFAULT_TIMEOUT_MS
        )

        val expectedSize = ProtocolConstants.X25519_KEY_SIZE + ProtocolConstants.NONCE_RANDOM_SIZE + 4
        if (body.size < expectedSize) {
            throw DongleProtocolException(
                StatusCode.ERR_INVALID_FORMAT,
                message = "RSP_HELLO truncated (${body.size} bytes, expected $expectedSize)"
            )
        }

        val dPub = body.copyOfRange(0, 32)
        val dNonce = body.copyOfRange(32, 48)
        val fwMajor = body[48].toInt() and 0xFF
        val fwMinor = body[49].toInt() and 0xFF
        val fwPatch = body[50].toInt() and 0xFF
        val lockState = LockState.fromWire(body[51].toInt() and 0xFF)
        val features = if (body.size >= expectedSize + Int.SIZE_BYTES) {
            ByteBuffer.wrap(body, expectedSize, Int.SIZE_BYTES).order(ByteOrder.LITTLE_ENDIAN).int
        } else {
            0
        }

        sessionCrypto.completeHandshake(dPub, dNonce)
        return HelloHandshakeInfo(
            firmwareMajor = fwMajor,
            firmwareMinor = fwMinor,
            firmwarePatch = fwPatch,
            lockState = lockState,
            features = features
        )
    }

    suspend fun ping(): PingResponse {
        val (_, body) = sendCommandRaw(
            opcode = Opcode.CMD_PING,
            body = ByteArray(0),
            encrypted = sessionCrypto.isEstablished
        )
        return ProtocolJson.fromJsonBytes(body)
    }

    suspend fun initVault(masterPassword: String) {
        sendCommandRaw(
            opcode = Opcode.CMD_INIT_VAULT,
            body = ProtocolJson.toJsonBytes(InitVaultRequest(masterPassword)),
            timeoutMs = KDF_TIMEOUT_MS
        )
    }

    suspend fun unlock(masterPassword: String, unixTimeSeconds: Long = System.currentTimeMillis() / 1000L) {
        sendCommandRaw(
            opcode = Opcode.CMD_UNLOCK,
            body = ProtocolJson.toJsonBytes(UnlockRequest(masterPassword, unixTimeSeconds)),
            timeoutMs = KDF_TIMEOUT_MS
        )
        lastTimeSyncedEpochSec = unixTimeSeconds
    }

    suspend fun lock(timeoutMs: Long = DEFAULT_TIMEOUT_MS, closeSession: Boolean = false) {
        val body = if (closeSession) {
            """{"close_session":true}""".toByteArray(Charsets.UTF_8)
        } else {
            ByteArray(0)
        }
        sendCommandRaw(opcode = Opcode.CMD_LOCK, body = body, timeoutMs = timeoutMs)
    }

    suspend fun syncTime(unixTimeSeconds: Long = System.currentTimeMillis() / 1000L) {
        sendCommandRaw(
            opcode = Opcode.CMD_TIME_SYNC,
            body = ProtocolJson.toJsonBytes(TimeSyncRequest(unixTimeSeconds))
        )
        lastTimeSyncedEpochSec = unixTimeSeconds
    }

    suspend fun changeMasterPassword(currentPassword: String, newPassword: String) {
        sendCommandRaw(
            opcode = Opcode.CMD_CHANGE_MASTER_PASSWORD,
            body = ProtocolJson.toJsonBytes(ChangeMasterPasswordRequest(currentPassword, newPassword)),
            timeoutMs = DUAL_KDF_TIMEOUT_MS
        )
    }

    suspend fun listEntries(pageSize: Int = DEFAULT_PAGE_SIZE): List<VaultEntrySummary> {
        val limit = pageSize.coerceIn(1, MAX_PAGE_SIZE)
        val collected = mutableListOf<VaultEntrySummary>()
        var offset = 0
        for (pageIdx in 0 until MAX_LIST_PAGES) {
            val reqBody = ProtocolJson.toJsonBytes(ListPageRequest(offset = offset, limit = limit))
            val (_, body) = sendCommandRaw(opcode = Opcode.CMD_LIST_ENTRIES, body = reqBody)
            if (body.isEmpty()) break
            val page = ProtocolJson.entryPageFromJsonBytes(body)
            collected.addAll(page.entries)
            if (!page.hasMore || page.entries.isEmpty()) break
            offset += page.entries.size
        }
        return collected
    }

    suspend fun getEntry(id: Int): VaultEntryDetail {
        val (_, body) = sendCommandRaw(
            opcode = Opcode.CMD_GET_ENTRY,
            body = ProtocolJson.toJsonBytes(EntryIdRequest(id))
        )
        return ProtocolJson.fromJsonBytes(body)
    }

    suspend fun upsertEntry(request: UpsertEntryRequest): Int {
        val (_, body) = sendCommandRaw(
            opcode = Opcode.CMD_UPSERT_ENTRY,
            body = ProtocolJson.toJsonBytes(request)
        )
        return if (body.isNotEmpty()) {
            runCatching { ProtocolJson.fromJsonBytes<UpsertEntryResponse>(body).id }
                .getOrDefault(request.id)
        } else {
            request.id
        }
    }

    suspend fun deleteEntry(id: Int) {
        sendCommandRaw(
            opcode = Opcode.CMD_DELETE_ENTRY,
            body = ProtocolJson.toJsonBytes(EntryIdRequest(id))
        )
    }

    suspend fun listPasskeys(pageSize: Int = DEFAULT_PAGE_SIZE): List<PasskeySummary> {
        val limit = pageSize.coerceIn(1, MAX_PAGE_SIZE)
        val collected = mutableListOf<PasskeySummary>()
        var offset = 0
        for (pageIdx in 0 until MAX_LIST_PAGES) {
            val reqBody = ProtocolJson.toJsonBytes(ListPageRequest(offset = offset, limit = limit))
            val (_, body) = sendCommandRaw(opcode = Opcode.CMD_LIST_PASSKEYS, body = reqBody)
            if (body.isEmpty()) break
            val page = ProtocolJson.passkeyPageFromJsonBytes(body)
            collected.addAll(page.passkeys)
            if (!page.hasMore || page.passkeys.isEmpty()) break
            offset += page.passkeys.size
        }
        return collected
    }

    suspend fun deletePasskey(id: Int) {
        sendCommandRaw(
            opcode = Opcode.CMD_DELETE_PASSKEY,
            body = ProtocolJson.toJsonBytes(PasskeyIdRequest(id))
        )
    }

    suspend fun getFidoStatus(): FidoStatusResponse {
        val (_, body) = sendCommandRaw(opcode = Opcode.CMD_GET_FIDO_STATUS, body = ByteArray(0))
        return ProtocolJson.fromJsonBytes(body)
    }

    suspend fun setFidoPin(
        currentPin: String? = null,
        newPin: String? = null,
        masterPassword: String? = null,
        maxRetries: Int? = null
    ): FidoStatusResponse {
        val timeout = if (newPin == null && masterPassword == null) DEFAULT_TIMEOUT_MS else DUAL_KDF_TIMEOUT_MS
        val (_, body) = sendCommandRaw(
            opcode = Opcode.CMD_SET_FIDO_PIN,
            body = ProtocolJson.toJsonBytes(
                SetFidoPinRequest(
                    currentPin = currentPin,
                    newPin = newPin,
                    masterPassword = masterPassword,
                    maxRetries = maxRetries
                )
            ),
            timeoutMs = timeout
        )
        return ProtocolJson.fromJsonBytes(body)
    }

    suspend fun getTotp(id: Int): TotpResponse {
        val (_, body) = sendCommandRaw(
            opcode = Opcode.CMD_GET_TOTP,
            body = ProtocolJson.toJsonBytes(EntryIdRequest(id))
        )
        return ProtocolJson.fromJsonBytes(body)
    }

    suspend fun autoType(
        id: Int,
        mode: AutoTypeMode,
        requireTouch: Boolean = false,
        winAltMode: Boolean = false
    ) {
        val timeout = if (requireTouch) TOUCH_CONFIRM_TIMEOUT_MS else DEFAULT_TIMEOUT_MS
        sendCommandRaw(
            opcode = Opcode.CMD_AUTO_TYPE,
            body = ProtocolJson.toJsonBytes(
                AutoTypeRequest(
                    id = id,
                    mode = mode.wireValue,
                    requireTouch = requireTouch,
                    winAltMode = winAltMode
                )
            ),
            timeoutMs = timeout
        )
    }

    /**
     * Executes PROTOCOL.md CMD_EXPORT_BEGIN (0x50) + sequential CMD_EXPORT_CHUNK (0x51),
     * verifying the SHA-256 digest before returning the encrypted snapshot bytes.
     */
    suspend fun exportEncryptedVault(onProgress: (Float) -> Unit = {}): Pair<ByteArray, String> {
        val (_, beginBody) = sendCommandRaw(opcode = Opcode.CMD_EXPORT_BEGIN, body = ByteArray(0))
        val meta = ProtocolJson.fromJsonBytes<ExportBeginResponse>(beginBody)
        if (meta.totalSize !in 1..ProtocolConstants.MAX_BACKUP_SIZE) {
            val msg = if (meta.totalSize <= 0) {
                "Empty vault export snapshot"
            } else {
                "Backup snapshot exceeds ${ProtocolConstants.MAX_BACKUP_SIZE / 1024} KB limit (${meta.totalSize} bytes)"
            }
            throw DongleProtocolException(StatusCode.ERR_INVALID_FORMAT, message = msg)
        }

        val out = ByteArrayOutputStream(meta.totalSize)
        var offset = 0
        while (offset < meta.totalSize) {
            val (_, chunkBytes) = sendCommandRaw(
                opcode = Opcode.CMD_EXPORT_CHUNK,
                body = ProtocolJson.toJsonBytes(ExportChunkRequest(offset))
            )
            if (chunkBytes.isEmpty()) {
                throw DongleProtocolException(StatusCode.ERR_INVALID_FORMAT, message = "Unexpected empty export chunk at $offset")
            }
            val remaining = meta.totalSize - offset
            if (chunkBytes.size > remaining || chunkBytes.size > ProtocolConstants.MAX_BACKUP_SIZE - offset) {
                throw DongleProtocolException(
                    StatusCode.ERR_INVALID_FORMAT,
                    message = "Export chunk exceeds declared backup size (offset=$offset, chunk=${chunkBytes.size}, total=${meta.totalSize})"
                )
            }
            out.write(chunkBytes)
            offset += chunkBytes.size
            onProgress((offset.toFloat() / meta.totalSize.toFloat()).coerceIn(0f, 1f))
        }

        val fullBytes = out.toByteArray()
        val computedSha256 = sha256Hex(fullBytes)
        if (!computedSha256.equals(meta.sha256, ignoreCase = true)) {
            throw DongleProtocolException(
                StatusCode.ERR_INVALID_FORMAT,
                message = "Backup SHA-256 mismatch (expected ${meta.sha256.take(12)}..., got ${computedSha256.take(12)}...)"
            )
        }
        return fullBytes to computedSha256
    }

    /**
     * Executes PROTOCOL.md CMD_IMPORT_BEGIN (0x52) + sequential CMD_IMPORT_CHUNK (0x53)
     * with binary `[offset (4B LE)] || [raw_bytes]` chunks.
     */
    suspend fun importEncryptedVault(
        encryptedBlob: ByteArray,
        chunkSize: Int = ProtocolConstants.BACKUP_DEFAULT_CHUNK_SIZE,
        onProgress: (Float) -> Unit = {},
        onAwaitingBootTouch: (() -> Unit)? = null
    ): String {
        require(encryptedBlob.isNotEmpty()) { "Backup file is empty" }
        require(encryptedBlob.size <= ProtocolConstants.MAX_BACKUP_SIZE) {
            "Backup file exceeds ${ProtocolConstants.MAX_BACKUP_SIZE / 1024} KB limit"
        }
        val sha256 = sha256Hex(encryptedBlob)
        sendCommandRaw(
            opcode = Opcode.CMD_IMPORT_BEGIN,
            body = ProtocolJson.toJsonBytes(ImportBeginRequest(encryptedBlob.size, sha256))
        )

        var offset = 0
        while (offset < encryptedBlob.size) {
            val end = minOf(offset + chunkSize, encryptedBlob.size)
            val sliceLen = end - offset
            val chunkPayload = ByteArray(4 + sliceLen)
            ByteBuffer.wrap(chunkPayload, 0, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(offset)
            System.arraycopy(encryptedBlob, offset, chunkPayload, 4, sliceLen)

            if (end >= encryptedBlob.size) {
                onAwaitingBootTouch?.invoke()
            }
            sendCommandRaw(
                opcode = Opcode.CMD_IMPORT_CHUNK,
                body = chunkPayload,
                timeoutMs = KDF_TIMEOUT_MS
            )
            offset = end
            onProgress((offset.toFloat() / encryptedBlob.size.toFloat()).coerceIn(0f, 1f))
        }
        return sha256
    }

    private suspend fun sendCommandRaw(
        opcode: Opcode,
        body: ByteArray,
        encrypted: Boolean = true,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS
    ): Pair<StatusCode, ByteArray> {
        val result = commandMutex.withLock {
            // Cancel cleanly BEFORE encrypting or sending so counters are untouched.
            currentCoroutineContext().ensureActive()
            if (sessionDesynced) {
                throw SessionDesyncException()
            }
            if (isClosing) {
                throw CancellationException("Dongle client is closing")
            }

            val seq = (seqCounter.getAndIncrement() and 0xFF).toUByte()
            val inner = ByteArray(ProtocolConstants.INNER_HEADER_SIZE + body.size)
            inner[0] = opcode.code
            inner[1] = 0x00 // Reserved on request
            System.arraycopy(body, 0, inner, ProtocolConstants.INNER_HEADER_SIZE, body.size)

            // Shield send + receive + decrypt from caller cancellation so C2D/D2C GCM counters stay atomic.
            withContext(NonCancellable) {
                val payload = if (encrypted) {
                    if (!sessionCrypto.isEstablished) {
                        throw SessionDesyncException("Encrypted session is not active. Please reconnect.")
                    }
                    sessionCrypto.encryptOutgoing(inner)
                } else {
                    inner
                }

                val flags = if (encrypted) ProtocolConstants.FLAG_ENCRYPTED else ProtocolConstants.FLAG_PLAINTEXT
                val requestFrame = ProtocolFrame(flags = flags, seq = seq, payload = payload)

                val deferred = CompletableDeferred<ProtocolFrame>()
                pendingResponses[seq] = deferred

                try {
                    transport.resetRequestTelemetry()
                    try {
                        transport.sendFrame(requestFrame)
                    } catch (e: Throwable) {
                        if (isClosing) throw CancellationException("Dongle client disconnected", e)
                        if (encrypted) {
                            throw failSessionDesync(
                                "Lost connection while sending command. Please reconnect.",
                                e
                            )
                        }
                        throw e
                    }

                    val responseFrame = try {
                        withTimeout(timeoutMs) { deferred.await() }
                    } catch (e: CancellationException) {
                        if (isClosing && !sessionDesynced) throw e
                        if (encrypted) {
                            val timeoutMsg = if (BuildConfig.DEBUG) {
                                val snap = transport.debugSnapshot()
                                if (snap != null) {
                                    val rxDisplay = if (snap.expectedFrameLen > 0) {
                                        "${snap.bufferedBytes}/${snap.expectedFrameLen}"
                                    } else {
                                        "${snap.rxRawBytes}/0"
                                    }
                                    "Timed out (${opcode.name}) [mtu=${snap.negotiatedMtu}, tx=${snap.txBytes}B, rxChunks=${snap.rxChunks}, rxBytes=$rxDisplay, conn=${snap.connected}]"
                                } else {
                                    "Timed out waiting for dongle response (${opcode.name}). Session reset to prevent desync."
                                }
                            } else {
                                "Timed out waiting for dongle response. Session reset to prevent desync."
                            }
                            throw failSessionDesync(timeoutMsg, e)
                        }
                        throw e
                    }

                    if (encrypted && !responseFrame.isEncrypted) {
                        throw failSessionDesync(
                            "Received unencrypted response for encrypted command. Please reconnect."
                        )
                    }

                    val responseInner = if (responseFrame.isEncrypted) {
                        try {
                            sessionCrypto.decryptIncoming(responseFrame.payload)
                        } catch (e: GeneralSecurityException) {
                            throw failSessionDesync(
                                "Session encryption lost sync (${e.message ?: "BAD_DECRYPT"}). Please reconnect.",
                                e
                            )
                        }
                    } else {
                        responseFrame.payload
                    }

                    if (responseInner.size < ProtocolConstants.INNER_HEADER_SIZE) {
                        throw DongleProtocolException(StatusCode.ERR_INVALID_FORMAT, message = "Malformed response header")
                    }

                    val status = StatusCode.fromByte(responseInner[1])
                    val rspBody = responseInner.copyOfRange(ProtocolConstants.INNER_HEADER_SIZE, responseInner.size)

                    if (status != StatusCode.OK) {
                        val errBody = if (rspBody.isNotEmpty()) {
                            runCatching { ProtocolJson.fromJsonBytes<ErrorRetryBody>(rspBody) }.getOrNull()
                        } else {
                            null
                        }
                        throw DongleProtocolException(
                            statusCode = status,
                            retryAfterSec = errBody?.retryAfterSec ?: 0,
                            retriesRemaining = errBody?.retriesRemaining ?: -1
                        )
                    }

                    status to rspBody
                } finally {
                    pendingResponses.remove(seq)
                }
            }
        }
        // Now that the wire exchange completed atomically, honor caller cancellation before continuing.
        currentCoroutineContext().ensureActive()
        return result
    }

    companion object {
        private const val DEFAULT_TIMEOUT_MS = 5_000L
        private const val KDF_TIMEOUT_MS = 15_000L
        private const val DUAL_KDF_TIMEOUT_MS = 20_000L
        private const val TOUCH_CONFIRM_TIMEOUT_MS = 15_000L
        private const val DEFAULT_PAGE_SIZE = 15
        private const val MAX_PAGE_SIZE = 50
        private const val MAX_LIST_PAGES = 64

        fun sha256Hex(data: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(data)
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
