package com.vaultkey.s3

import com.vaultkey.s3.protocol.TotpResponse
import com.vaultkey.s3.ui.TotpCache
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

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
