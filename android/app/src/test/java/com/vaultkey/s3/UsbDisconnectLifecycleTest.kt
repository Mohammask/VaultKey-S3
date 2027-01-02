package com.vaultkey.s3

import android.os.Build
import android.os.Looper
import com.vaultkey.s3.protocol.AutoTypeMode
import com.vaultkey.s3.protocol.LockState
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.TransportType
import com.vaultkey.s3.ui.VaultViewModel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
class UsbDisconnectLifecycleTest {

    private val app = RuntimeEnvironment.getApplication() as VaultKeyApplication
    private val manager = app.sessionManager
    private val prefs = app.preferencesRepository

    @Before
    fun setUp() = runBlocking {
        prefs.setDisconnectUsbInBackground(false)
    }

    @After
    fun tearDown() = runBlocking {
        prefs.setDisconnectUsbInBackground(false)
        manager.disconnect()
    }

    @Test
    fun unlockedUsbDisconnectSendsCmdLockBeforeClosing() = runBlocking {
        val transport = ScriptedDongleTransport(TransportType.USB_OTG)
        val events = mutableListOf<String>()
        transport.onRequest = { op, _ ->
            if (op == Opcode.CMD_LOCK) {
                events.add("lock_sent")
            }
        }
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        transport.reply(StatusCode.OK)
        manager.connectWithTransport(transport)
        assertTrue(manager.session.value.isUnlocked)
        assertEquals(TransportType.USB_OTG, manager.session.value.transportType)

        manager.disconnect()

        assertEquals(listOf(Opcode.CMD_LIST_ENTRIES, Opcode.CMD_LOCK), transport.requests.map { it.first })
        assertEquals("""{"close_session":true}""", transport.requestJson(1))
        assertEquals(listOf("lock_sent"), events)
        assertEquals(ConnectionState.Disconnected, transport.connectionState.value)
        assertFalse(manager.session.value.isConnected)
        assertEquals(LockState.LOCKED, manager.session.value.lockState)
    }

    @Test
    fun inAppLockOmitsCloseSessionFlag() = runBlocking {
        val transport = ScriptedDongleTransport(TransportType.USB_OTG)
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        transport.reply(StatusCode.OK)
        manager.connectWithTransport(transport)
        assertTrue(manager.session.value.isUnlocked)

        manager.lock()

        assertEquals(listOf(Opcode.CMD_LIST_ENTRIES, Opcode.CMD_LOCK), transport.requests.map { it.first })
        assertEquals("", transport.requestJson(1))
        assertTrue(manager.session.value.isConnected)
        assertEquals(LockState.LOCKED, manager.session.value.lockState)
    }

    @Test
    fun silentUsbDisconnectTimesOutPromptlyAndStillTearsDown() = runBlocking {
        val transport = ScriptedDongleTransport(TransportType.USB_OTG)
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        // No reply queued for CMD_LOCK: simulates an unplugged/unresponsive USB dongle
        manager.connectWithTransport(transport)
        assertTrue(manager.session.value.isUnlocked)

        val startMs = System.currentTimeMillis()
        manager.disconnect()
        val elapsedMs = System.currentTimeMillis() - startMs

        assertEquals(listOf(Opcode.CMD_LIST_ENTRIES, Opcode.CMD_LOCK), transport.requests.map { it.first })
        assertTrue("Expected bounded timeout (< 2000ms), took ${elapsedMs}ms", elapsedMs < 2_000L)
        assertEquals(ConnectionState.Disconnected, transport.connectionState.value)
        assertFalse(manager.session.value.isConnected)
        assertEquals(LockState.LOCKED, manager.session.value.lockState)
    }

    @Test
    fun bleDisconnectSkipsCmdLockAndTearsDownCleanly() = runBlocking {
        val transport = ScriptedDongleTransport(TransportType.BLE)
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        manager.connectWithTransport(transport)
        assertTrue(manager.session.value.isUnlocked)

        manager.disconnect()

        assertEquals(listOf(Opcode.CMD_LIST_ENTRIES), transport.requests.map { it.first })
        assertEquals(ConnectionState.Disconnected, transport.connectionState.value)
        assertFalse(manager.session.value.isConnected)
    }

    @Test
    fun lockedUsbDisconnectSendsCloseSessionAndBleSkipsIt() = runBlocking {
        val usbTransport = ScriptedDongleTransport(TransportType.USB_OTG).apply {
            helloLockState = LockState.LOCKED
            reply(StatusCode.OK, "{}")
        }
        manager.connectWithTransport(usbTransport)
        assertTrue(manager.session.value.isConnected)
        assertFalse(manager.session.value.isUnlocked)

        manager.disconnect()

        assertEquals(listOf(Opcode.CMD_LOCK), usbTransport.requests.map { it.first })
        assertEquals("""{"close_session":true}""", usbTransport.requestJson(0))
        assertEquals(ConnectionState.Disconnected, usbTransport.connectionState.value)
        assertFalse(manager.session.value.isConnected)

        val bleTransport = ScriptedDongleTransport(TransportType.BLE).apply {
            helloLockState = LockState.LOCKED
        }
        manager.connectWithTransport(bleTransport)
        assertTrue(manager.session.value.isConnected)
        assertFalse(manager.session.value.isUnlocked)

        manager.disconnect()

        assertTrue("BLE locked disconnect must not send CMD_LOCK", bleTransport.requests.isEmpty())
        assertEquals(ConnectionState.Disconnected, bleTransport.connectionState.value)
        assertFalse(manager.session.value.isConnected)
    }

    @Test
    fun backgroundUsbDisconnectDefaultsOffAndStaysConnected() = runBlocking {
        val viewModel = VaultViewModel(app)
        val transport = ScriptedDongleTransport(TransportType.USB_OTG)
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        manager.connectWithTransport(transport)
        assertFalse(prefs.preferences.first().disconnectUsbInBackground)

        viewModel.setUiActive(false)
        shadowOf(Looper.getMainLooper()).idle()
        delay(150L)
        shadowOf(Looper.getMainLooper()).idle()

        assertTrue(manager.session.value.isConnected)
        assertTrue(manager.session.value.isUnlocked)
        assertEquals(listOf(Opcode.CMD_LIST_ENTRIES), transport.requests.map { it.first })
    }

    @Test
    fun backgroundUsbDisconnectEnabledRespectsPickerAndBootTouchAndLocks() = runBlocking {
        val viewModel = VaultViewModel(app)
        prefs.setDisconnectUsbInBackground(true)
        assertTrue(prefs.preferences.first().disconnectUsbInBackground)

        val transport = ScriptedDongleTransport(TransportType.USB_OTG)
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        manager.connectWithTransport(transport)

        // 1. Exempt while launching a system file picker
        viewModel.markLaunchingSystemPicker()
        viewModel.setUiActive(false)
        shadowOf(Looper.getMainLooper()).idle()
        delay(150L)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("USB should remain connected during system picker", manager.session.value.isConnected)
        viewModel.clearSystemPickerFlag()

        // 2. Exempt while waiting for BOOT touch confirmation
        val autoTypeSent = CompletableDeferred<Unit>()
        transport.onRequest = { op, _ ->
            if (op == Opcode.CMD_AUTO_TYPE) autoTypeSent.complete(Unit)
        }
        val autoTypeJob = launch {
            runCatching {
                manager.autoType(id = 1, mode = AutoTypeMode.USER_PASS_ENTER, requireTouch = true)
            }
        }
        withTimeout(2_000L) { manager.session.first { it.waitingForBootTouch } }
        withTimeout(2_000L) { autoTypeSent.await() }
        viewModel.setUiActive(false)
        shadowOf(Looper.getMainLooper()).idle()
        delay(150L)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("USB should remain connected while waiting for BOOT touch", manager.session.value.isConnected)

        // Finish the autoType call cleanly before testing normal background disconnect
        transport.emitReply(Opcode.CMD_AUTO_TYPE, StatusCode.OK, "{}")
        withTimeout(2_000L) { autoTypeJob.join() }
        withTimeout(2_000L) { manager.session.first { !it.waitingForBootTouch } }

        // 3. With no exemption active, backgrounding sends CMD_LOCK and disconnects USB-OTG
        transport.reply(StatusCode.OK)
        viewModel.setUiActive(false)
        withTimeout(5_000L) {
            while (manager.session.value.isConnected) {
                shadowOf(Looper.getMainLooper()).idle()
                delay(20L)
            }
        }

        assertEquals(ConnectionState.Disconnected, transport.connectionState.value)
        assertEquals(LockState.LOCKED, manager.session.value.lockState)
        assertEquals(
            listOf(Opcode.CMD_LIST_ENTRIES, Opcode.CMD_AUTO_TYPE, Opcode.CMD_LOCK),
            transport.requests.map { it.first }
        )
        assertEquals("""{"close_session":true}""", transport.requestJson(2))
    }

    @Test
    fun backgroundAutoTypeDisconnectsUsbAfterBootTouchCompletes() = runBlocking {
        val viewModel = VaultViewModel(app)
        prefs.setDisconnectUsbInBackground(true)

        val transport = ScriptedDongleTransport(TransportType.USB_OTG)
        val autoTypeSent = CompletableDeferred<Unit>()
        transport.onRequest = { op, _ ->
            if (op == Opcode.CMD_AUTO_TYPE) autoTypeSent.complete(Unit)
        }
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        manager.connectWithTransport(transport)
        shadowOf(Looper.getMainLooper()).idle()

        viewModel.triggerAutoType(entryId = 1, mode = AutoTypeMode.USER_PASS_ENTER, requireTouch = true)
        withTimeout(2_000L) {
            while (!manager.session.value.waitingForBootTouch) {
                shadowOf(Looper.getMainLooper()).idle()
                delay(15L)
            }
        }
        withTimeout(2_000L) { autoTypeSent.await() }

        // Background while waiting for BOOT touch: must stay connected
        viewModel.setUiActive(false)
        shadowOf(Looper.getMainLooper()).idle()
        delay(150L)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue("USB should remain connected during BOOT touch", manager.session.value.isConnected)

        // Completing auto-type in background must send CMD_LOCK(close_session=true) and disconnect
        transport.reply(StatusCode.OK)
        transport.emitReply(Opcode.CMD_AUTO_TYPE, StatusCode.OK, "{}")
        withTimeout(5_000L) {
            while (manager.session.value.isConnected) {
                shadowOf(Looper.getMainLooper()).idle()
                delay(20L)
            }
        }

        assertEquals(ConnectionState.Disconnected, transport.connectionState.value)
        assertEquals(LockState.LOCKED, manager.session.value.lockState)
        assertEquals(
            listOf(Opcode.CMD_LIST_ENTRIES, Opcode.CMD_AUTO_TYPE, Opcode.CMD_LOCK),
            transport.requests.map { it.first }
        )
        assertEquals("""{"close_session":true}""", transport.requestJson(2))
    }
}
