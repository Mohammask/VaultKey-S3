package com.vaultkey.s3

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import com.vaultkey.s3.autofill.DomainMatcher
import com.vaultkey.s3.autofill.TrustedBrowserVerifier
import com.vaultkey.s3.data.SafeClipboardHelper
import com.vaultkey.s3.protocol.DongleClient
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.transport.MockDongleTransport
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

class AutofillSecurityUnitTest {

    @Test
    fun domainMatcherBlocksSubdomainToParentAndSiblingLeakage() {
        // Parent entry matches exact and subdomains
        assertTrue(DomainMatcher.matchesDomain("https://example.com", "example.com"))
        assertTrue(DomainMatcher.matchesDomain("https://login.example.com", "example.com"))
        assertTrue(DomainMatcher.matchesDomain("https://a.b.example.com", "example.com"))
        assertTrue(DomainMatcher.matchesDomain("https://WWW.Example.COM.", "example.com"))
        assertTrue(DomainMatcher.matchesDomain("https://example.com", "www.example.com"))

        // Subdomain entry MUST NOT match parent or sibling subdomains
        assertFalse(DomainMatcher.matchesDomain("https://example.com", "login.example.com"))
        assertFalse(DomainMatcher.matchesDomain("https://other.example.com", "login.example.com"))
        assertTrue(DomainMatcher.matchesDomain("https://sso.login.example.com", "login.example.com"))

        // Suffix confusion blocked
        assertFalse(DomainMatcher.matchesDomain("https://notexample.com", "example.com"))
        assertFalse(DomainMatcher.matchesDomain("https://evil-example.com", "example.com"))
    }

    @Test
    fun domainMatcherEnforcesSchemePortAndRejectsSpoofedInputs() {
        // Scheme enforcement
        assertFalse(DomainMatcher.matchesDomain("http://bank.example.com", "https://bank.example.com"))
        assertTrue(DomainMatcher.matchesDomain("https://bank.example.com", "https://bank.example.com"))
        assertTrue(DomainMatcher.matchesDomain("http://router.local", "router.local"))
        assertTrue(DomainMatcher.matchesDomain("bank.example.com", "https://bank.example.com"))
        assertEquals(
            "http://example.com",
            DomainMatcher.formatTargetDomain("example.com", "HTTP")
        )
        assertEquals(
            "https://example.com:8443",
            DomainMatcher.formatTargetDomain("https://example.com:8443", "http")
        )

        // Port enforcement
        assertTrue(DomainMatcher.matchesDomain("https://nas.local:5001", "nas.local:5001"))
        assertFalse(DomainMatcher.matchesDomain("https://nas.local", "nas.local:5001"))
        assertFalse(DomainMatcher.matchesDomain("https://nas.local:5002", "nas.local:5001"))
        assertFalse(DomainMatcher.matchesDomain("https://example.com:8443", "example.com"))
        assertTrue(DomainMatcher.matchesDomain("https://example.com:443", "example.com"))
        assertTrue(DomainMatcher.matchesDomain("http://example.com:80", "example.com"))

        // Single-label and IP literals never wildcard subdomains
        assertTrue(DomainMatcher.matchesDomain("http://localhost:3000", "localhost:3000"))
        assertFalse(DomainMatcher.matchesDomain("http://sub.localhost", "localhost"))
        assertTrue(DomainMatcher.matchesDomain("http://127.0.0.1:8080", "127.0.0.1:8080"))
        assertFalse(DomainMatcher.matchesDomain("http://evil.127.0.0.1", "127.0.0.1"))

        // Spoofed userinfo, paths, backslashes, non-http(s) schemes
        assertFalse(DomainMatcher.matchesDomain("https://example.com@evil.com", "example.com"))
        assertFalse(DomainMatcher.matchesDomain("https://evil.com/https://example.com", "example.com"))
        assertFalse(DomainMatcher.matchesDomain("https://example.com\\@evil.com", "example.com"))
        assertFalse(DomainMatcher.matchesDomain("javascript://example.com/%0aalert(1)", "example.com"))
        assertNull(DomainMatcher.parseDomain("https://user:pass@example.com"))
    }

    @Test
    fun trustedBrowserVerifierAllowlistIsWellFormedAndStrict() {
        val hex64 = Regex("^[0-9A-F]{64}$")
        assertTrue(TrustedBrowserVerifier.ALLOWED_BROWSER_CERTS.isNotEmpty())
        for ((pkg, digests) in TrustedBrowserVerifier.ALLOWED_BROWSER_CERTS) {
            assertTrue("Package must be non-blank", pkg.isNotBlank())
            assertTrue("Package $pkg must have at least one digest", digests.isNotEmpty())
            for (digest in digests) {
                assertTrue("Digest for $pkg must be 64 uppercase hex chars: $digest", hex64.matches(digest))
            }
        }

        val chromeDigest = TrustedBrowserVerifier.ALLOWED_BROWSER_CERTS.getValue("com.android.chrome").first()
        val colonLower = chromeDigest.chunked(2).joinToString(":").lowercase()
        assertTrue(TrustedBrowserVerifier.matchesAllowedDigest("com.android.chrome", listOf(chromeDigest)))
        assertTrue(TrustedBrowserVerifier.matchesAllowedDigest("com.android.chrome", listOf(colonLower)))
        assertFalse(TrustedBrowserVerifier.matchesAllowedDigest("com.android.chrome", listOf("00".repeat(32))))
        assertFalse(TrustedBrowserVerifier.matchesAllowedDigest("com.evil.fakechrome", listOf(chromeDigest)))
        // Multi-signer APKs must always be rejected
        assertFalse(
            TrustedBrowserVerifier.matchesAllowedDigest(
                "com.android.chrome",
                listOf(chromeDigest),
                hasMultipleSigners = true
            )
        )
        assertFalse(
            TrustedBrowserVerifier.matchesAllowedDigest(
                "com.android.chrome",
                listOf(chromeDigest, "11".repeat(32))
            )
        )
    }

    @Test
    fun importEncryptedVaultSignalsBootTouchOnlyBeforeFinalChunk() = runBlocking {
        val transport = MockDongleTransport(initialUninitialized = true, simulatedTouchDelayMs = 0L)
        val client = DongleClient(transport)
        client.connectAndHandshake()

        val progressAtBootPrompt = mutableListOf<Float>()
        val blob = ByteArray(ProtocolConstants.BACKUP_DEFAULT_CHUNK_SIZE * 3 + 17) { (it and 0xFF).toByte() }
        val expectedSha = DongleClient.sha256Hex(blob)
        val lastProgress = mutableListOf(0f)

        val actualSha = client.importEncryptedVault(
            encryptedBlob = blob,
            onProgress = { lastProgress[0] = it },
            onAwaitingBootTouch = { progressAtBootPrompt.add(lastProgress[0]) }
        )

        assertEquals(expectedSha, actualSha)
        assertEquals(1, progressAtBootPrompt.size)
        // Must fire after earlier chunks completed and before the final chunk returned progress == 1f
        assertTrue(
            "Expected BOOT prompt after chunk 3, got ${progressAtBootPrompt.first()}",
            progressAtBootPrompt.first() > 0.5f && progressAtBootPrompt.first() < 1f
        )
        assertEquals(1f, lastProgress[0], 0.0001f)
        client.disconnect()
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
class SafeClipboardHelperTest {

    @Test
    fun foregroundUnchangedClipIsCleared() {
        val app = RuntimeEnvironment.getApplication()
        val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val helper = SafeClipboardHelper(app)

        helper.copySensitive("Password", "S3cret!Pass")
        assertTrue(cm.hasPrimaryClip())

        helper.clearIfUnchanged()
        assertFalse(cm.hasPrimaryClip())
        assertNull(helper.countdown.value)
    }

    @Test
    fun foregroundChangedClipIsPreserved() {
        val app = RuntimeEnvironment.getApplication()
        val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val helper = SafeClipboardHelper(app)

        helper.copySensitive("Password", "S3cret!Pass")
        cm.setPrimaryClip(ClipData.newPlainText("Other", "user-copied-note"))

        helper.clearIfUnchanged()
        assertTrue(cm.hasPrimaryClip())
        assertEquals("user-copied-note", cm.primaryClip?.getItemAt(0)?.text?.toString())
        assertNull(helper.countdown.value)
    }

    @Test
    fun backgroundUnreadableNullClearsUnconditionally() {
        val app = RuntimeEnvironment.getApplication()
        var clearCalls = 0
        val helper = SafeClipboardHelper(
            context = app,
            readClipText = { null },
            clearClip = { clearCalls++ },
            elapsedRealtimeMs = { 1_000L }
        )

        helper.copySensitive("Password", "S3cret!Pass")
        helper.clearIfUnchanged()

        assertEquals(1, clearCalls)
        assertNull(helper.countdown.value)
    }

    @Test
    fun backgroundSecurityExceptionClearsUnconditionally() {
        val app = RuntimeEnvironment.getApplication()
        var clearCalls = 0
        val helper = SafeClipboardHelper(
            context = app,
            readClipText = { throw SecurityException("background clipboard blocked") },
            clearClip = { clearCalls++ },
            elapsedRealtimeMs = { 1_000L }
        )

        helper.copySensitive("Password", "S3cret!Pass")
        helper.clearIfUnchanged()

        assertEquals(1, clearCalls)
        assertNull(helper.countdown.value)
    }

    @Test
    fun failedBackgroundClearRetriesOnForegroundAfterDeadline() {
        val app = RuntimeEnvironment.getApplication()
        var nowMs = 1_000L
        var clearCalls = 0
        var blockClear = true
        val helper = SafeClipboardHelper(
            context = app,
            readClipText = { null },
            clearClip = {
                clearCalls++
                if (blockClear) throw SecurityException("background clear blocked")
            },
            elapsedRealtimeMs = { nowMs }
        )

        helper.copySensitive("Password", "S3cret!Pass")
        assertNotNull(helper.countdown.value)

        // Before deadline elapses, onAppForeground does nothing
        nowMs = 5_000L
        helper.onAppForeground()
        assertEquals(0, clearCalls)

        // Background clear attempt throws -> stays pending
        nowMs = 16_000L
        helper.clearIfUnchanged()
        assertEquals(1, clearCalls)
        assertNull(helper.countdown.value)

        // Returning to foreground retries and clears
        blockClear = false
        helper.onAppForeground()
        assertEquals(2, clearCalls)
    }
}
