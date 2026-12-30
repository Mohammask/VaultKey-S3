package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.transport.ConnectionState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
class DongleFeaturesTest {
    private val transport = ScriptedDongleTransport()
    private val manager = (RuntimeEnvironment.getApplication() as VaultKeyApplication).sessionManager

    @After fun tearDown() = runBlocking { manager.disconnect() }

    @Test fun featuresAreReadWhenConnecting() = runBlocking {
        val replies = listOf(
            byteArrayOf(5, 0, 0, 0) to 5,
            byteArrayOf(0, 0, 0, 0) to 0,
            byteArrayOf(4, 3, 2, 1) to 0x01020304,      // Little-endian
            byteArrayOf(-1, -1, -1, -1) to -1,          // All 32 bits
            byteArrayOf() to 0,                         // Older firmware
            byteArrayOf(5) to 0,                        // Cut off
            byteArrayOf(5, 0, 0, 0, 9, 9) to 5          // More fields in newer firmware
        )
        replies.forEach { (bytes, features) ->
            transport.helloFeatures = bytes
            transport.reply(StatusCode.OK, """{"entries":[]}""")
            manager.connectWithTransport(transport)
            assertEquals(bytes.contentToString(), features, manager.session.value.features)
            assertTrue(manager.session.value.isUnlocked)
        }
        // No request of its own
        assertEquals(setOf(Opcode.CMD_LIST_ENTRIES), transport.requests.map { it.first }.toSet())
    }

    @Test fun featuresAreForgottenOnDisconnect() = runBlocking {
        connect()
        manager.disconnect()
        assertEquals(0, manager.session.value.features)
    }

    @Test fun featuresAreForgottenWhenTheLinkDrops() = runBlocking {
        listOf(ConnectionState.Disconnected, ConnectionState.Error("cable")).forEach { state ->
            connect()
            transport.connectionState.value = state
            val session = withTimeout(5_000) { manager.session.first { it.connectionState == state } }
            assertEquals(0, session.features)
        }
    }

    /** Unlocking does not repeat the handshake. */
    @Test fun featuresSurviveALock() = runBlocking {
        connect()
        transport.reply(StatusCode.OK)
        manager.lock()
        assertFalse(manager.session.value.isUnlocked)
        assertEquals(1, manager.session.value.features)
    }

    private suspend fun connect() {
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        manager.connectWithTransport(transport)
        assertEquals(1, manager.session.value.features)
    }
}
