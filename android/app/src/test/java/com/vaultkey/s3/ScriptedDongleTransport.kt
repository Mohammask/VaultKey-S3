package com.vaultkey.s3

import com.vaultkey.s3.crypto.DeviceSessionCrypto
import com.vaultkey.s3.protocol.LockState
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.ProtocolFrame
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.DongleTransport
import com.vaultkey.s3.transport.TransportType
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Transport for [com.vaultkey.s3.protocol.DongleClient] tests: performs the real handshake and encryption, records decrypted
 * requests and answers with queued replies. CMD_HELLO and CMD_TIME_SYNC are answered here and never recorded or queued.
 * With no reply queued it stays silent, so the client times out.
 */
class ScriptedDongleTransport(
    override val transportType: TransportType = TransportType.DEBUG_MOCK
) : DongleTransport {
    /** Decrypted requests in order: opcode and body. */
    val requests = mutableListOf<Pair<Opcode, ByteArray>>()
    private val replies = ArrayDeque<Pair<StatusCode, ByteArray>>()
    private val crypto = DeviceSessionCrypto()
    private var lastSeq: UByte = 0u

    /** Runs before a request is answered, so it can queue the reply that fits the request. */
    var onRequest: (Opcode, String) -> Unit = { _, _ -> }

    /** Feature bytes at the end of RSP_HELLO; empty = older firmware. */
    var helloFeatures: ByteArray = byteArrayOf(1, 0, 0, 0)

    /** Lock state reported in RSP_HELLO. */
    var helloLockState: LockState = LockState.UNLOCKED

    override val connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    override val incomingFrames = MutableSharedFlow<ProtocolFrame>(extraBufferCapacity = 16)

    fun reply(status: StatusCode, json: String = "") {
        replies.addLast(status to json.toByteArray(Charsets.UTF_8))
    }

    /** Answers the last request, for tests that look at the time while it is pending. */
    suspend fun emitReply(opcode: Opcode, status: StatusCode, json: String) =
        emit(lastSeq, opcode, status, json.toByteArray(Charsets.UTF_8), encrypted = true)

    /** Body of request number [index] as text. */
    fun requestJson(index: Int): String = requests[index].second.toString(Charsets.UTF_8)

    override suspend fun connect() {
        connectionState.value = ConnectionState.Connected("Scripted", transportType, 517)
    }

    override suspend fun disconnect() {
        connectionState.value = ConnectionState.Disconnected
    }

    override suspend fun sendFrame(frame: ProtocolFrame) {
        val inner = if (frame.isEncrypted) crypto.decryptFromClient(frame.payload) else frame.payload
        val opcode = checkNotNull(Opcode.fromByte(inner[0]))
        val body = inner.copyOfRange(ProtocolConstants.INNER_HEADER_SIZE, inner.size)
        when (opcode) {
            Opcode.CMD_HELLO -> {
                val (publicKey, nonce) = crypto.acceptHandshake(body.copyOfRange(0, 32), body.copyOfRange(32, 48))
                val hello = publicKey + nonce + byteArrayOf(1, 3, 0, helloLockState.wireValue.toByte()) + helloFeatures
                emit(frame.seq, opcode, StatusCode.OK, hello, encrypted = false)
            }
            Opcode.CMD_TIME_SYNC -> emit(frame.seq, opcode, StatusCode.OK, ByteArray(0), encrypted = true)
            else -> {
                requests += opcode to body
                lastSeq = frame.seq
                onRequest(opcode, body.toString(Charsets.UTF_8))
                val (status, replyBody) = replies.removeFirstOrNull() ?: return
                emit(frame.seq, opcode, status, replyBody, encrypted = true)
            }
        }
    }

    private suspend fun emit(seq: UByte, opcode: Opcode, status: StatusCode, body: ByteArray, encrypted: Boolean) {
        val inner = byteArrayOf(opcode.code, status.code) + body
        val payload = if (encrypted) crypto.encryptToClient(inner) else inner
        val flags = if (encrypted) ProtocolConstants.FLAG_ENCRYPTED else ProtocolConstants.FLAG_PLAINTEXT
        incomingFrames.emit(ProtocolFrame(flags = flags, seq = seq, payload = payload))
    }
}
