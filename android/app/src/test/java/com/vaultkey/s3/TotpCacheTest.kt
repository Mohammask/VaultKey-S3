package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.protocol.LockState
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.protocol.TotpResponse
import com.vaultkey.s3.ui.TotpCache
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

class TotpCacheTest {

    @Test
    fun remainingSecondsTracksElapsedTimeAndExpiresAfterBackgrounding() {
        var nowMs = 10_000L
        val cache = TotpCache(elapsedRealtimeMs = { nowMs })

        cache.put(entryId = 1, response = TotpResponse(code = "123456", remainingSec = 25), fetchedAtElapsedMs = nowMs)
        assertEquals(25, cache.getValid(1)?.remainingSec)
        assertFalse(cache.needsRefresh(1))

        // App stays in background for 10 seconds: countdown jumps straight to 15s (never frozen at 25s)
        nowMs = 20_000L
        assertEquals(15, cache.getValid(1)?.remainingSec)
        assertFalse(cache.needsRefresh(1))

        // With 1s remaining (partial second rounds up cleanly), refresh is triggered
        nowMs = 34_200L
        assertEquals(1, cache.getValid(1)?.remainingSec)
        assertTrue(cache.needsRefresh(1))

        // After expiry (backgrounded past deadline), stale code is dropped and flagged for refresh
        nowMs = 35_000L
        assertNull(cache.getValid(1))
        assertTrue(cache.needsRefresh(1))
        assertTrue(cache.activeSnapshot(setOf(1)).isEmpty())

        // Storing a freshly fetched code restores a valid entry
        cache.put(entryId = 1, response = TotpResponse(code = "654321", remainingSec = 30), fetchedAtElapsedMs = nowMs)
        val fresh = cache.activeSnapshot(setOf(1))[1]
        assertEquals("654321", fresh?.code)
        assertEquals(30, fresh?.remainingSec)
    }

    @Test
    fun zeroRemainingOrBlankCodeIsNotCachedAndRemovedEntriesArePruned() {
        var nowMs = 5_000L
        val cache = TotpCache(elapsedRealtimeMs = { nowMs })

        cache.put(entryId = 1, response = TotpResponse(code = "111111", remainingSec = 0), fetchedAtElapsedMs = nowMs)
        assertNull(cache.getValid(1))
        assertTrue(cache.needsRefresh(1))

        cache.put(entryId = 1, response = TotpResponse(code = "   ", remainingSec = 20), fetchedAtElapsedMs = nowMs)
        assertNull(cache.getValid(1))

        cache.put(entryId = 2, response = TotpResponse(code = "222222", remainingSec = 20), fetchedAtElapsedMs = nowMs)
        cache.put(entryId = 3, response = TotpResponse(code = "333333", remainingSec = 20), fetchedAtElapsedMs = nowMs)
        val pruned = cache.activeSnapshot(activeIds = setOf(2))
        assertEquals(setOf(2), pruned.keys)
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
class AutoLockTotpTest {
    private val transport = ScriptedDongleTransport()
    private val manager = (RuntimeEnvironment.getApplication() as VaultKeyApplication).sessionManager

    @After fun tearDown() = runBlocking {
        manager.autoLockDelayMs = { minutes -> minutes * 60_000L }
        manager.disconnect()
    }

    @Test fun passiveTotpRefreshDoesNotResetAutoLockTimer() = runBlocking {
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        manager.connectWithTransport(transport)
        val initialJob = manager.autoLockJob
        assertNotNull(initialJob)
        assertTrue(initialJob!!.isActive)

        // Passive background refresh leaves the running auto-lock job untouched
        transport.reply(StatusCode.OK, """{"code":"123456","remaining_sec":28}""")
        val passive = manager.getTotp(id = 1, resetIdleTimer = false)
        assertEquals("123456", passive.code)
        assertEquals(28, passive.remainingSec)
        assertSame(initialJob, manager.autoLockJob)
        assertFalse(initialJob.isCancelled)

        // Explicit user-triggered call (default resetIdleTimer = true) restarts the timer
        transport.reply(StatusCode.OK, """{"code":"654321","remaining_sec":30}""")
        val explicit = manager.getTotp(id = 1)
        assertEquals("654321", explicit.code)
        assertEquals(30, explicit.remainingSec)
        assertTrue(initialJob.isCancelled)
        assertNotSame(initialJob, manager.autoLockJob)
        assertTrue(manager.autoLockJob!!.isActive)
        assertEquals(
            listOf(Opcode.CMD_LIST_ENTRIES, Opcode.CMD_GET_TOTP, Opcode.CMD_GET_TOTP),
            transport.requests.map { it.first }
        )
    }

    @Test fun autoLockExpirySendsCmdLockToDongle() = runBlocking {
        manager.autoLockDelayMs = { 50L }
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        transport.reply(StatusCode.OK)
        manager.connectWithTransport(transport)

        val locked = withTimeout(5_000) { manager.session.first { !it.isUnlocked } }
        assertEquals(LockState.LOCKED, locked.lockState)
        assertNull(manager.autoLockJob)
        assertEquals(
            listOf(Opcode.CMD_LIST_ENTRIES, Opcode.CMD_LOCK),
            transport.requests.map { it.first }
        )
    }
}
