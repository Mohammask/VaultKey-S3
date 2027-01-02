package com.vaultkey.s3

import android.os.Build
import android.os.Looper
import com.vaultkey.s3.autofill.AssistStructureParser
import com.vaultkey.s3.autofill.AutofillAuthActivity
import com.vaultkey.s3.crypto.DeviceSessionCrypto
import com.vaultkey.s3.protocol.DongleClient
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.ProtocolFrame
import com.vaultkey.s3.protocol.VaultEntrySummary
import com.vaultkey.s3.transport.DongleTransport
import com.vaultkey.s3.transport.TransportType
import com.vaultkey.s3.ui.VaultViewModel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
class AutofillAndExportHardeningTest {

    private val app = RuntimeEnvironment.getApplication() as VaultKeyApplication
    private val manager = app.sessionManager

    @After
    fun tearDown() = runBlocking {
        manager.disconnect()
    }

    @Test
    fun assistStructureUsernameTargetCompatibilityEnforcesSameDomainOrBothNull() {
        // Domain-scoped password must never pair with a domainless or mismatched username
        assertFalse(
            AssistStructureParser.isUsernameTargetCompatible(
                passwordDomain = "bank.example.com",
                passwordScheme = "https",
                usernameDomain = null,
                usernameScheme = null
            )
        )
        assertFalse(
            AssistStructureParser.isUsernameTargetCompatible(
                passwordDomain = null,
                passwordScheme = null,
                usernameDomain = "evil.example.com",
                usernameScheme = "https"
            )
        )
        assertFalse(
            AssistStructureParser.isUsernameTargetCompatible(
                passwordDomain = "bank.example.com",
                passwordScheme = "https",
                usernameDomain = "other.example.com",
                usernameScheme = "https"
            )
        )
        assertFalse(
            AssistStructureParser.isUsernameTargetCompatible(
                passwordDomain = "bank.example.com",
                passwordScheme = "https",
                usernameDomain = "bank.example.com",
                usernameScheme = "http"
            )
        )
        assertFalse(
            AssistStructureParser.isUsernameTargetCompatible(
                passwordDomain = "not a valid domain",
                passwordScheme = "https",
                usernameDomain = "not a valid domain",
                usernameScheme = "https"
            )
        )

        // Same domain/scheme and native app (both null) remain allowed
        assertTrue(
            AssistStructureParser.isUsernameTargetCompatible(
                passwordDomain = "www.bank.example.com",
                passwordScheme = "https",
                usernameDomain = "bank.example.com",
                usernameScheme = "https"
            )
        )
        assertTrue(
            AssistStructureParser.isUsernameTargetCompatible(
                passwordDomain = null,
                passwordScheme = null,
                usernameDomain = null,
                usernameScheme = null
            )
        )
    }

    @Test
    fun autofillAuthRevalidatesRequestedEntryAgainstCurrentTarget() {
        val matches = listOf(
            VaultEntrySummary(id = 7, title = "Bank", user = "alice", domain = "bank.example.com")
        )
        assertTrue(AutofillAuthActivity.canAutoFetchRequestedEntry(7, matches))
        // Dongle swap where ID 7 is no longer in matching entries must block auto-fetch
        assertFalse(AutofillAuthActivity.canAutoFetchRequestedEntry(42, matches))
        assertFalse(AutofillAuthActivity.canAutoFetchRequestedEntry(-1, matches))
        assertFalse(AutofillAuthActivity.canAutoFetchRequestedEntry(7, emptyList()))

        assertTrue(
            AutofillAuthActivity.matchesEntryTarget(
                entryDomain = "example.com",
                entryPkg = "",
                webDomain = "https://login.example.com",
                packageName = "com.android.chrome",
                isTrustedBrowser = true
            )
        )
        assertFalse(
            AutofillAuthActivity.matchesEntryTarget(
                entryDomain = "evil.example",
                entryPkg = "",
                webDomain = "https://login.example.com",
                packageName = "com.android.chrome",
                isTrustedBrowser = true
            )
        )
        assertTrue(
            AutofillAuthActivity.matchesEntryTarget(
                entryDomain = "",
                entryPkg = "com.example.app",
                webDomain = null,
                packageName = "com.example.app",
                isTrustedBrowser = false
            )
        )
        assertFalse(
            AutofillAuthActivity.matchesEntryTarget(
                entryDomain = "example.com",
                entryPkg = "com.other.app",
                webDomain = "https://example.com",
                packageName = "com.example.app",
                isTrustedBrowser = false
            )
        )
    }

    @Test
    fun pendingExportBytesAreZeroizedAndClearedOnCancelLockAndDisconnect() = runBlocking {
        val viewModel = VaultViewModel(app)
        val blob = ByteArray(128) { (it + 1).toByte() }
        val sha = DongleClient.sha256Hex(blob)

        suspend fun stageExport(): ByteArray {
            val ready = CompletableDeferred<Unit>()
            val backing = ScriptedDongleTransport(TransportType.BLE)
            val crypto = DeviceSessionCrypto()
            val exportTransport = object : DongleTransport {
                override val transportType = TransportType.BLE
                override val connectionState = backing.connectionState
                override val incomingFrames = backing.incomingFrames
                override suspend fun connect() = backing.connect()
                override suspend fun disconnect() = backing.disconnect()
                override suspend fun sendFrame(frame: ProtocolFrame) {
                    val inner = if (frame.isEncrypted) crypto.decryptFromClient(frame.payload) else frame.payload
                    val op = checkNotNull(Opcode.fromByte(inner[0]))
                    val body = inner.copyOfRange(ProtocolConstants.INNER_HEADER_SIZE, inner.size)
                    when (op) {
                        Opcode.CMD_HELLO -> {
                            val (pub, nonce) = crypto.acceptHandshake(body.copyOfRange(0, 32), body.copyOfRange(32, 48))
                            val hello = pub + nonce + byteArrayOf(1, 2, 5, 1) + byteArrayOf(0, 0, 0, 0)
                            incomingFrames.emit(
                                ProtocolFrame(
                                    flags = ProtocolConstants.FLAG_PLAINTEXT,
                                    seq = frame.seq,
                                    payload = byteArrayOf(op.code, 0) + hello
                                )
                            )
                        }
                        Opcode.CMD_TIME_SYNC -> emitEnc(frame.seq, op, ByteArray(0))
                        Opcode.CMD_LIST_ENTRIES -> emitEnc(frame.seq, op, """{"entries":[]}""".toByteArray())
                        Opcode.CMD_EXPORT_BEGIN -> emitEnc(
                            frame.seq,
                            op,
                            """{"total_size":${blob.size},"chunk_size":1024,"sha256":"$sha"}""".toByteArray()
                        )
                        Opcode.CMD_EXPORT_CHUNK -> emitEnc(frame.seq, op, blob)
                        else -> emitEnc(frame.seq, op, ByteArray(0))
                    }
                }
                private suspend fun emitEnc(seq: UByte, op: Opcode, body: ByteArray) {
                    val payload = crypto.encryptToClient(byteArrayOf(op.code, 0) + body)
                    incomingFrames.emit(
                        ProtocolFrame(
                            flags = ProtocolConstants.FLAG_ENCRYPTED,
                            seq = seq,
                            payload = payload
                        )
                    )
                }
            }
            manager.connectWithTransport(exportTransport)
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue(manager.session.value.isUnlocked)
            viewModel.prepareEncryptedExport { ready.complete(Unit) }
            withTimeout(5_000L) {
                while (!ready.isCompleted) {
                    shadowOf(Looper.getMainLooper()).idle()
                    delay(15L)
                }
            }
            val buffered = viewModel.uiState.value.pendingExportBytes
            assertNotNull(buffered)
            return buffered!!
        }

        // 1. Cleared & zeroized on SAF cancel (including stale "Choose destination file" status and SHA-256)
        val cancelledBuf = stageExport()
        assertTrue(cancelledBuf.any { it != 0.toByte() })
        assertEquals(sha, viewModel.uiState.value.backupState.lastVerifiedSha256)
        assertTrue(viewModel.uiState.value.backupState.statusText?.contains("Choose destination file") == true)
        viewModel.clearPendingExport(cancelledByUser = true)
        assertNull(viewModel.uiState.value.pendingExportBytes)
        assertEquals("Export cancelled", viewModel.uiState.value.backupState.statusText)
        assertNull(viewModel.uiState.value.backupState.lastVerifiedSha256)
        assertTrue(cancelledBuf.all { it == 0.toByte() })

        // 2. Cleared & zeroized on vault lock
        val lockedBuf = stageExport()
        manager.lock()
        withTimeout(2_000L) {
            while (viewModel.uiState.value.pendingExportBytes != null) {
                shadowOf(Looper.getMainLooper()).idle()
                delay(15L)
            }
        }
        assertNull(viewModel.uiState.value.backupState.statusText)
        assertNull(viewModel.uiState.value.backupState.lastVerifiedSha256)
        assertTrue(lockedBuf.all { it == 0.toByte() })

        // 3. Cleared & zeroized on disconnect
        val disconnectedBuf = stageExport()
        manager.disconnect()
        withTimeout(2_000L) {
            while (viewModel.uiState.value.pendingExportBytes != null) {
                shadowOf(Looper.getMainLooper()).idle()
                delay(15L)
            }
        }
        assertNull(viewModel.uiState.value.pendingExportBytes)
        assertNull(viewModel.uiState.value.backupState.statusText)
        assertNull(viewModel.uiState.value.backupState.lastVerifiedSha256)
        assertTrue(disconnectedBuf.all { it == 0.toByte() })
    }
}
