package com.vaultkey.s3

import com.vaultkey.s3.crypto.DeviceSessionCrypto
import com.vaultkey.s3.protocol.DongleClient
import com.vaultkey.s3.protocol.DongleProtocolException
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.ProtocolFrame
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.DongleTransport
import com.vaultkey.s3.transport.TransportType
import com.vaultkey.s3.ui.readBoundedBackupBytes
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream

class BackupSizeCapTest {

    private class BinaryExportTransport(
        private val declaredTotalSize: Int,
        private val declaredSha256: String,
        private val chunkProvider: (offset: Int, reqIndex: Int) -> ByteArray
    ) : DongleTransport {
        val opcodes = mutableListOf<Opcode>()
        private val crypto = DeviceSessionCrypto()
        private var chunkReqCount = 0

        override val transportType = TransportType.DEBUG_MOCK
        override val connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
        override val incomingFrames = MutableSharedFlow<ProtocolFrame>(extraBufferCapacity = 16)

        override suspend fun connect() {
            connectionState.value = ConnectionState.Connected("BinaryExportMock", transportType, 517)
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
                    val (pub, nonce) = crypto.acceptHandshake(body.copyOfRange(0, 32), body.copyOfRange(32, 48))
                    val hello = pub + nonce + byteArrayOf(1, 2, 5, 1) + byteArrayOf(0, 0, 0, 0)
                    emit(frame.seq, opcode, StatusCode.OK, hello, encrypted = false)
                }
                Opcode.CMD_TIME_SYNC -> emit(frame.seq, opcode, StatusCode.OK, ByteArray(0), encrypted = true)
                Opcode.CMD_EXPORT_BEGIN -> {
                    opcodes += opcode
                    val json = """{"total_size":$declaredTotalSize,"chunk_size":1024,"sha256":"$declaredSha256"}"""
                    emit(frame.seq, opcode, StatusCode.OK, json.toByteArray(Charsets.UTF_8), encrypted = true)
                }
                Opcode.CMD_EXPORT_CHUNK -> {
                    opcodes += opcode
                    val offset = Regex("\"offset\"\\s*:\\s*(\\d+)")
                        .find(body.toString(Charsets.UTF_8))
                        ?.groupValues?.get(1)?.toInt() ?: 0
                    val chunk = chunkProvider(offset, chunkReqCount++)
                    emit(frame.seq, opcode, StatusCode.OK, chunk, encrypted = true)
                }
                else -> emit(frame.seq, opcode, StatusCode.OK, ByteArray(0), encrypted = true)
            }
        }

        private suspend fun emit(seq: UByte, opcode: Opcode, status: StatusCode, body: ByteArray, encrypted: Boolean) {
            val inner = byteArrayOf(opcode.code, status.code) + body
            val payload = if (encrypted) crypto.encryptToClient(inner) else inner
            val flags = if (encrypted) ProtocolConstants.FLAG_ENCRYPTED else ProtocolConstants.FLAG_PLAINTEXT
            incomingFrames.emit(ProtocolFrame(flags = flags, seq = seq, payload = payload))
        }
    }

    private class CountingPatternStream(private val totalBytes: Int) : InputStream() {
        var bytesRead: Int = 0
            private set

        override fun read(): Int {
            if (bytesRead >= totalBytes) return -1
            val v = bytesRead and 0xFF
            bytesRead++
            return v
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (bytesRead >= totalBytes) return -1
            val n = minOf(len, totalBytes - bytesRead)
            for (i in 0 until n) {
                b[off + i] = ((bytesRead + i) and 0xFF).toByte()
            }
            bytesRead += n
            return n
        }
    }

    @Test
    fun exportRejectsNonPositiveAndOversizedTotalSize() = runBlocking {
        val dummySha = "00".repeat(32)
        for (badSize in listOf(-1, 0, ProtocolConstants.MAX_BACKUP_SIZE + 1)) {
            val transport = BinaryExportTransport(badSize, dummySha) { _, _ -> ByteArray(0) }
            val client = DongleClient(transport)
            client.connectAndHandshake()
            try {
                client.exportEncryptedVault()
                fail("Expected ERR_INVALID_FORMAT for totalSize=$badSize")
            } catch (e: DongleProtocolException) {
                assertEquals(StatusCode.ERR_INVALID_FORMAT, e.statusCode)
            }
            assertEquals(listOf(Opcode.CMD_EXPORT_BEGIN), transport.opcodes)
            client.disconnect()
        }
    }

    @Test
    fun exportRejectsChunkExceedingDeclaredTotalSize() = runBlocking {
        val dummySha = "00".repeat(32)
        val transport = BinaryExportTransport(16, dummySha) { _, _ -> ByteArray(17) { 1 } }
        val client = DongleClient(transport)
        client.connectAndHandshake()
        try {
            client.exportEncryptedVault()
            fail("Expected ERR_INVALID_FORMAT for oversized chunk")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_INVALID_FORMAT, e.statusCode)
        }
        client.disconnect()
    }

    @Test
    fun exportRejectsChunkCrossingMaxBackupBoundary() = runBlocking {
        val max = ProtocolConstants.MAX_BACKUP_SIZE
        val dummySha = "00".repeat(32)
        val transport = BinaryExportTransport(max, dummySha) { offset, _ ->
            if (offset == 0) ByteArray(max - 10) else ByteArray(11)
        }
        val client = DongleClient(transport)
        client.connectAndHandshake()
        try {
            client.exportEncryptedVault()
            fail("Expected ERR_INVALID_FORMAT when chunk exceeds MAX_BACKUP_SIZE")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_INVALID_FORMAT, e.statusCode)
        }
        client.disconnect()
    }

    @Test
    fun exportAcceptsValidAndExactMaxBackupSize() = runBlocking {
        val small = ByteArray(2500) { (it * 7 and 0xFF).toByte() }
        val smallSha = DongleClient.sha256Hex(small)
        val smallTransport = BinaryExportTransport(small.size, smallSha) { offset, _ ->
            val end = minOf(offset + 1024, small.size)
            small.copyOfRange(offset, end)
        }
        val smallClient = DongleClient(smallTransport)
        smallClient.connectAndHandshake()
        val (smallOut, smallOutSha) = smallClient.exportEncryptedVault()
        assertArrayEquals(small, smallOut)
        assertEquals(smallSha, smallOutSha)
        smallClient.disconnect()

        val maxBlob = ByteArray(ProtocolConstants.MAX_BACKUP_SIZE) { (it and 0xFF).toByte() }
        val maxSha = DongleClient.sha256Hex(maxBlob)
        val maxTransport = BinaryExportTransport(maxBlob.size, maxSha) { offset, _ ->
            val end = minOf(offset + 4096, maxBlob.size)
            maxBlob.copyOfRange(offset, end)
        }
        val maxClient = DongleClient(maxTransport)
        maxClient.connectAndHandshake()
        val (maxOut, maxOutSha) = maxClient.exportEncryptedVault()
        assertArrayEquals(maxBlob, maxOut)
        assertEquals(maxSha, maxOutSha)
        maxClient.disconnect()
    }

    @Test
    fun readBoundedBackupBytesAcceptsValidAndExactMaxSize() {
        val small = ByteArray(1337) { (it and 0xFF).toByte() }
        assertArrayEquals(small, readBoundedBackupBytes(ByteArrayInputStream(small)))

        val max = ProtocolConstants.MAX_BACKUP_SIZE
        val stream = CountingPatternStream(max)
        val result = readBoundedBackupBytes(stream)
        assertEquals(max, result.size)
        assertEquals(max, stream.bytesRead)
        for (i in 0 until max) {
            assertEquals((i and 0xFF).toByte(), result[i])
        }
    }

    @Test
    fun readBoundedBackupBytesRejectsOversizedStreamWithoutUnboundedRead() {
        val max = ProtocolConstants.MAX_BACKUP_SIZE
        for (size in listOf(max + 1, max + 100_000)) {
            val stream = CountingPatternStream(size)
            try {
                readBoundedBackupBytes(stream)
                fail("Expected IllegalArgumentException for stream size=$size")
            } catch (e: IllegalArgumentException) {
                assertTrue("Unexpected message: ${e.message}", e.message?.contains("512 KB") == true)
            }
            assertEquals(max + 1, stream.bytesRead)
        }
    }

    @Test
    fun importRejectsOversizedBlobBeforeSendingImportBegin() = runBlocking {
        val transport = ScriptedDongleTransport()
        val client = DongleClient(transport)
        client.connectAndHandshake()

        val oversized = ByteArray(ProtocolConstants.MAX_BACKUP_SIZE + 1) { 1 }
        try {
            client.importEncryptedVault(oversized)
            fail("Expected IllegalArgumentException for oversized import blob")
        } catch (e: IllegalArgumentException) {
            assertTrue("Unexpected message: ${e.message}", e.message?.contains("512 KB") == true)
        }
        assertTrue("CMD_IMPORT_BEGIN must not be sent for oversized blob", transport.requests.isEmpty())
        client.disconnect()
    }
}
