package com.vaultkey.s3

import com.vaultkey.s3.crypto.ClientSessionCrypto
import com.vaultkey.s3.crypto.CryptoPrimitives
import com.vaultkey.s3.crypto.DeviceSessionCrypto
import com.vaultkey.s3.crypto.TotpEngine
import com.vaultkey.s3.data.VaultOrganization
import com.vaultkey.s3.protocol.AutoTypeMode
import com.vaultkey.s3.protocol.AutoTypeRequest
import com.vaultkey.s3.protocol.DongleClient
import com.vaultkey.s3.protocol.DongleProtocolException
import com.vaultkey.s3.protocol.FrameCodec
import com.vaultkey.s3.protocol.FrameReassembler
import com.vaultkey.s3.protocol.LockState
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.PasskeySummary
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.ProtocolFrame
import com.vaultkey.s3.protocol.ProtocolJson
import com.vaultkey.s3.protocol.SessionDesyncException
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.protocol.UpsertEntryRequest
import com.vaultkey.s3.protocol.VaultEntrySummary
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.DongleTransport
import com.vaultkey.s3.transport.MockDongleTransport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class VaultKeyProtocolTest {

    @Test
    fun frameEncodingAndChunkedReassemblyMatchProtocolSpec() {
        val payload = ByteArray(260) { (it and 0xFF).toByte() }
        val frame = ProtocolFrame(
            flags = ProtocolConstants.FLAG_ENCRYPTED,
            seq = 0x2Au,
            payload = payload
        )

        val encoded = FrameCodec.encode(frame)
        assertEquals(ProtocolConstants.FRAME_MAGIC_0, encoded[0])
        assertEquals(ProtocolConstants.FRAME_MAGIC_1, encoded[1])
        assertEquals(ProtocolConstants.FLAG_ENCRYPTED, encoded[2])
        assertEquals(0x2A.toByte(), encoded[3])
        // 260 = 0x0104 -> Little Endian: 0x04, 0x01
        assertEquals(0x04.toByte(), encoded[4])
        assertEquals(0x01.toByte(), encoded[5])
        assertEquals(6 + 260, encoded.size)

        // Feed leading noise + 64-byte USB chunks into FrameReassembler
        val reassembler = FrameReassembler()
        val withNoise = byteArrayOf(0x00, 0x11, 0x56, 0x99.toByte()) + encoded
        val chunks = FrameCodec.chunk(withNoise, 64)
        val output = mutableListOf<ProtocolFrame>()
        for (chunk in chunks) {
            output.addAll(reassembler.feed(chunk))
        }

        assertEquals(1, output.size)
        assertEquals(frame, output.first())
    }

    @Test
    fun x25519HkdfAndDirectionalAesGcmRoundTrip() {
        val client = ClientSessionCrypto()
        val device = DeviceSessionCrypto()
        try {
            val (cPub, cNonce) = client.beginHandshake()
            val (dPub, dNonce) = device.acceptHandshake(cPub, cNonce)
            client.completeHandshake(dPub, dNonce)

            // Verify directional nonces and counter increment across multiple messages
            val msg1 = "hello-esp32-s3".toByteArray()
            val ct1 = client.encryptOutgoing(msg1)
            assertArrayEquals(msg1, device.decryptFromClient(ct1))

            val rsp1 = "ack-from-vault".toByteArray()
            val rspCt1 = device.encryptToClient(rsp1)
            assertArrayEquals(rsp1, client.decryptIncoming(rspCt1))

            val nonce0 = CryptoPrimitives.buildNonce(ProtocolConstants.NONCE_PREFIX_C2D, 0x0102L)
            assertArrayEquals(
                byteArrayOf(0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
                nonce0
            )
        } finally {
            client.close()
            device.close()
        }
    }

    @Test
    fun rfc6238TotpMatchesStandardVector() {
        // RFC 6238 SHA-1 test seed "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        val (code, remaining) = TotpEngine.generateTotp(
            base32Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            unixTimeSeconds = 59L,
            digits = 8,
            periodSeconds = 30
        )
        assertEquals("94287082", code)
        assertEquals(1, remaining)
    }

    @Test
    fun fullEndToEndClientFlowOverEncryptedMockTransport() = runBlocking {
        val unit1Transport = MockDongleTransport(initialUninitialized = false, simulatedTouchDelayMs = 0L)
        val client1 = DongleClient(unit1Transport)

        val hello = client1.connectAndHandshake()
        assertEquals(LockState.LOCKED, hello.lockState)
        assertEquals("v1.2.2", hello.firmwareVersionString)
        assertNotNull("UTC Time Sync should run automatically on connect", client1.lastTimeSyncedEpochSec)

        // Verify locked vault rejects CMD_LIST_ENTRIES
        try {
            client1.listEntries()
            fail("Expected ERR_LOCKED before unlock")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_LOCKED, e.statusCode)
        }

        // Verify bad password handling
        try {
            client1.unlock("wrong-password")
            fail("Expected ERR_BAD_PASSWORD")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_BAD_PASSWORD, e.statusCode)
        }

        // Unlock with valid password
        client1.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        val entries = client1.listEntries()
        assertTrue(entries.isNotEmpty())

        // Upsert new entry with TOTP and verify live 6-digit code
        val newId = client1.upsertEntry(
            UpsertEntryRequest(
                id = 0,
                title = "Linear",
                user = "eng@vaultkey.dev",
                pass = "SuperSecret#2026!",
                domain = "linear.app",
                pkg = "com.linear",
                totpSecret = "JBSWY3DPEHPK3PXP"
            )
        )
        val detail = client1.getEntry(newId)
        assertEquals("Linear", detail.title)
        assertEquals("SuperSecret#2026!", detail.pass)
        assertTrue(detail.hasTotp)

        val totp = client1.getTotp(newId)
        assertEquals(6, totp.code.length)
        assertTrue(totp.remainingSec in 1..30)

        // Trigger PC Auto-Type
        client1.autoType(newId, AutoTypeMode.USER_PASS_ENTER, requireTouch = true)

        // Export encrypted backup from Unit 1 and clone onto Unit 2
        val (backupBlob, exportedSha256) = client1.exportEncryptedVault()
        assertTrue(backupBlob.isNotEmpty())
        assertEquals(64, exportedSha256.length)

        val unit2Transport = MockDongleTransport(initialUninitialized = true, simulatedTouchDelayMs = 0L)
        val client2 = DongleClient(unit2Transport)
        val hello2 = client2.connectAndHandshake()
        assertEquals(LockState.UNINITIALIZED, hello2.lockState)
        // Real firmware allows cold-cloning onto an uninitialized unit and locks it post-import
        val importedSha256 = client2.importEncryptedVault(backupBlob)
        assertEquals(exportedSha256, importedSha256)
        assertEquals(LockState.LOCKED, client2.ping().parsedLockState)
        client2.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        assertTrue(client2.listEntries().any { it.title == "Linear" })

        // Lock Unit 1 and confirm ERR_LOCKED again
        client1.lock()
        try {
            client1.listEntries()
            fail("Expected ERR_LOCKED after lock")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_LOCKED, e.statusCode)
        }

        client1.disconnect()
        client2.disconnect()
    }

    @Test
    fun concurrentAndCancelledCallsKeepD2cNoncesSynchronized() = runBlocking {
        val transport = MockDongleTransport(
            initialUninitialized = false,
            simulatedTouchDelayMs = 0L,
            simulatedCommandDelayMs = 40L
        )
        val desynced = AtomicBoolean(false)
        val client = DongleClient(transport, onSessionDesynced = { desynced.set(true) })

        client.connectAndHandshake()
        client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)

        val baselineCount = client.listEntries().size

        // 1. Fire overlapping CMD_TIME_SYNC, CMD_GET_TOTP, CMD_GET_ENTRY, and CMD_UPSERT_ENTRY concurrently
        val savedId = kotlinx.coroutines.coroutineScope {
            val syncJob = async(Dispatchers.IO) { client.syncTime() }
            val totpJob = async(Dispatchers.IO) { client.getTotp(1) }
            val getJob = async(Dispatchers.IO) { client.getEntry(1) }
            val addJob = async(Dispatchers.IO) {
                client.upsertEntry(
                    UpsertEntryRequest(
                        id = 0,
                        title = "Concurrent Entry",
                        user = "user@vaultkey.dev",
                        pass = "Pass#123456!",
                        domain = "example.com"
                    )
                )
            }
            syncJob.await()
            val totp = totpJob.await()
            val detail = getJob.await()
            val id = addJob.await()
            assertEquals(6, totp.code.length)
            assertEquals("GitHub", detail.title)
            id
        }

        // Verify exact entry count (no duplicate insertion)
        assertEquals(baselineCount + 1, client.listEntries().size)

        // 2. Cancel caller coroutine mid-flight while CMD_GET_TOTP awaits delayed device response
        //    (reproduces cardTotpLoopJob.cancel() on tab switch / lifecycle pause)
        val cancelJob = launch(Dispatchers.IO) {
            client.getTotp(1)
        }
        delay(10L)
        cancelJob.cancel()
        cancelJob.join()

        // 3. Subsequent RPCs MUST stay in sync with zero BAD_DECRYPT errors
        client.syncTime()
        val afterTotp = client.getTotp(1)
        assertEquals(6, afterTotp.code.length)
        val afterDetail = client.getEntry(savedId)
        assertEquals("Concurrent Entry", afterDetail.title)
        assertEquals(baselineCount + 1, client.listEntries().size)
        assertTrue("Session must not desync on concurrent/cancelled calls", !desynced.get())

        client.disconnect()
    }

    @Test
    fun corruptedD2cTagTriggersSessionDesyncRecovery() = runBlocking {
        val backing = MockDongleTransport(initialUninitialized = false, simulatedTouchDelayMs = 0L)
        val corruptNextResponse = AtomicBoolean(false)
        val desyncCallbackFired = AtomicBoolean(false)
        val emittedFrames = MutableSharedFlow<ProtocolFrame>(extraBufferCapacity = 32)
        val bridgeScope = kotlinx.coroutines.CoroutineScope(Dispatchers.IO)
        val bridgeJob = bridgeScope.launch {
            backing.incomingFrames.collect { frame ->
                if (frame.isEncrypted && corruptNextResponse.compareAndSet(true, false)) {
                    val badPayload = frame.payload.copyOf()
                    badPayload[badPayload.lastIndex] = (badPayload[badPayload.lastIndex].toInt() xor 0xFF).toByte()
                    emittedFrames.emit(frame.copy(payload = badPayload))
                } else {
                    emittedFrames.emit(frame)
                }
            }
        }

        val flakyTransport = object : DongleTransport {
            override val transportType = backing.transportType
            override val connectionState: StateFlow<ConnectionState> = backing.connectionState
            override val incomingFrames: SharedFlow<ProtocolFrame> = emittedFrames
            override suspend fun connect() = backing.connect()
            override suspend fun disconnect() = backing.disconnect()
            override suspend fun sendFrame(frame: ProtocolFrame) = backing.sendFrame(frame)
        }

        val client = DongleClient(
            transport = flakyTransport,
            onSessionDesynced = { desyncCallbackFired.set(true) }
        )

        client.connectAndHandshake()
        corruptNextResponse.set(true)

        try {
            client.syncTime()
            fail("Expected SessionDesyncException on corrupted GCM tag")
        } catch (expected: SessionDesyncException) {
            assertTrue("Desync callback should fire to trigger clean disconnect", desyncCallbackFired.get())
        }

        // Subsequent calls must fail closed immediately instead of sending mutating commands
        try {
            client.upsertEntry(
                UpsertEntryRequest(
                    id = 0,
                    title = "Should Not Send",
                    user = "u",
                    pass = "p"
                )
            )
            fail("Expected SessionDesyncException after session marked desynced")
        } catch (_: SessionDesyncException) {
            // Expected fail-closed behavior
        }

        bridgeJob.cancel()
        client.disconnect()
    }

    @Test
    fun largeMultiChunkListEntriesReassemblesAt20And244Bytes() {
        val entries = (1..18).map { idx ->
            VaultEntrySummary(
                id = idx,
                title = "Service Account $idx",
                user = "operator.$idx@vaultkey-hardware.example.com",
                domain = "service-$idx.vaultkey.example.com",
                pkg = "com.vaultkey.service$idx.android",
                hasTotp = (idx % 2 == 0)
            )
        }
        val jsonBody = ProtocolJson.entryListToJsonBytes(entries)
        assertTrue("Expected > 2 KB JSON payload, got ${jsonBody.size}", jsonBody.size > 2048)
        assertTrue("Payload must fit within PROTOCOL.md 4096B ceiling", jsonBody.size + 18 <= ProtocolConstants.MAX_PAYLOAD_SIZE)

        val inner = ByteArray(ProtocolConstants.INNER_HEADER_SIZE + jsonBody.size)
        inner[0] = Opcode.CMD_LIST_ENTRIES.code
        inner[1] = StatusCode.OK.code
        System.arraycopy(jsonBody, 0, inner, ProtocolConstants.INNER_HEADER_SIZE, jsonBody.size)

        for (chunkSize in listOf(20, 180, 244)) {
            val clientCrypto = ClientSessionCrypto()
            val deviceCrypto = DeviceSessionCrypto()
            try {
                val (cPub, cNonce) = clientCrypto.beginHandshake()
                val (dPub, dNonce) = deviceCrypto.acceptHandshake(cPub, cNonce)
                clientCrypto.completeHandshake(dPub, dNonce)

                val encryptedPayload = deviceCrypto.encryptToClient(inner)
                val frame = ProtocolFrame(
                    flags = ProtocolConstants.FLAG_ENCRYPTED,
                    seq = 0x07u,
                    payload = encryptedPayload
                )
                val wireBytes = FrameCodec.encode(frame)
                val chunks = FrameCodec.chunk(wireBytes, chunkSize)
                assertTrue("Expected multi-chunk split for chunkSize=$chunkSize", chunks.size > 5)

                val reassembler = FrameReassembler()
                val reassembled = mutableListOf<ProtocolFrame>()
                var sawPartialTelemetry = false
                for (chunk in chunks) {
                    reassembled.addAll(reassembler.feed(chunk))
                    val (buffered, expected) = reassembler.peekProgress()
                    if (reassembled.isEmpty() && buffered >= ProtocolConstants.FRAME_HEADER_SIZE) {
                        assertEquals(wireBytes.size, expected)
                        sawPartialTelemetry = true
                    }
                }
                assertTrue("Expected partial frame telemetry for chunkSize=$chunkSize", sawPartialTelemetry)
                assertEquals(0 to 0, reassembler.peekProgress())
                assertEquals("chunkSize=$chunkSize must reassemble to exactly 1 frame", 1, reassembled.size)
                val rxFrame = reassembled.first()
                assertEquals(0x07.toUByte(), rxFrame.seq)
                assertTrue(rxFrame.isEncrypted)

                val decryptedInner = clientCrypto.decryptIncoming(rxFrame.payload)
                assertEquals(Opcode.CMD_LIST_ENTRIES.code, decryptedInner[0])
                assertEquals(StatusCode.OK.code, decryptedInner[1])
                val rxJson = decryptedInner.copyOfRange(ProtocolConstants.INNER_HEADER_SIZE, decryptedInner.size)
                val decoded = ProtocolJson.entryListFromJsonBytes(rxJson)
                assertEquals("chunkSize=$chunkSize entry count mismatch", entries.size, decoded.size)
                assertEquals(entries, decoded)
            } finally {
                clientCrypto.close()
                deviceCrypto.close()
            }
        }
    }

    @Test
    fun pinSortingTagsAndSequentialBulkDeleteWorkCleanly() = runBlocking {
        // 1. Pin sorting puts pinned IDs first without losing relative order
        val sample = listOf(
            VaultEntrySummary(id = 1, title = "Alpha", user = "a@x.com"),
            VaultEntrySummary(id = 2, title = "Beta", user = "b@x.com"),
            VaultEntrySummary(id = 3, title = "Gamma", user = "g@x.com"),
            VaultEntrySummary(id = 4, title = "Delta", user = "d@x.com")
        )
        val sorted = VaultOrganization.sortEntriesWithPins(sample, pinnedIds = setOf(2, 4))
        assertEquals(listOf(2, 4, 1, 3), sorted.map { it.id })

        // 2. Custom user-created tags (zero presets, trimming, 24-char cap, case-insensitive dedupe)
        val initialTags = emptyList<String>()
        val added1 = VaultOrganization.addCustomTag(initialTags, "  Client:   Alpha, EU  ")
        assertNotNull(added1)
        val (tagsAfter1, tag1) = added1!!
        assertEquals("Client: Alpha, EU", tag1)
        // Duplicate check ignores case and extra whitespace
        assertNull(VaultOrganization.addCustomTag(tagsAfter1, "client: alpha, eu"))
        assertNull(VaultOrganization.addCustomTag(tagsAfter1, "   "))

        val longAdded = VaultOrganization.addCustomTag(tagsAfter1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456")
        assertNotNull(longAdded)
        val (tagsAfter2, longTag) = longAdded!!
        assertEquals(VaultOrganization.MAX_TAG_LENGTH, longTag.length)
        assertEquals("ABCDEFGHIJKLMNOPQRSTUVWX", longTag)

        val decodedCustom = VaultOrganization.decodeCustomTags(VaultOrganization.encodeCustomTags(tagsAfter2))
        assertEquals(listOf(tag1, longTag), decodedCustom)

        // Entry tag mapping round-trips names containing spaces, commas, and colons
        val tagMap = mapOf(1 to longTag, 3 to tag1, 99 to "Orphan Tag")
        val roundTripped = VaultOrganization.decodeEntryTags(VaultOrganization.encodeEntryTags(tagMap))
        assertEquals(tagMap, roundTripped)
        // Active chips preserve user-defined order and exclude tags not assigned to present entries
        val active = VaultOrganization.activeTagsInUse(sample, roundTripped, decodedCustom)
        assertEquals(listOf(tag1, longTag), active)

        // Deleting a custom tag removes both its definition and all entry mappings
        val (remainingTags, remainingMap) = VaultOrganization.removeCustomTag(decodedCustom, roundTripped, tag1.lowercase())
        assertEquals(listOf(longTag), remainingTags)
        assertFalse(remainingMap.containsKey(3))
        assertEquals(longTag, remainingMap[1])

        // 3. Sequential bulk delete over encrypted DongleClient
        val transport = MockDongleTransport(initialUninitialized = false, simulatedTouchDelayMs = 0L)
        val client = DongleClient(transport)
        client.connectAndHandshake()
        client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)

        val initialIds = client.listEntries().map { it.id }
        assertTrue("Expected mock vault entries", initialIds.size >= 3)
        val targets = initialIds.take(2)
        val progressLog = mutableListOf<Pair<Int, Int>>()

        val deleted = VaultOrganization.bulkDeleteSequentially(
            ids = targets,
            deleteOne = { id -> client.deleteEntry(id) },
            onProgress = { done, total -> progressLog.add(done to total) }
        )

        assertEquals(targets, deleted)
        assertEquals(listOf(1 to 2, 2 to 2), progressLog)
        val remainingIds = client.listEntries().map { it.id }
        assertTrue(targets.none { it in remainingIds })
        assertEquals(initialIds.size - 2, remainingIds.size)

        client.disconnect()
    }

    @Test
    fun autoTypeRequestEncodesWinAltModeFlag() {
        val defaultReq = AutoTypeRequest(id = 7, mode = AutoTypeMode.USER_PASS_ENTER.wireValue)
        assertFalse(defaultReq.winAltMode)
        assertFalse(defaultReq.requireTouch)
        val defaultJson = ProtocolJson.toJsonBytes(defaultReq).toString(Charsets.UTF_8)
        assertTrue("Default payload should include win_alt_mode:false, got $defaultJson", defaultJson.contains("\"win_alt_mode\":false"))
        assertEquals(defaultReq, ProtocolJson.fromJsonBytes<AutoTypeRequest>(defaultJson.toByteArray(Charsets.UTF_8)))

        val winAltReq = AutoTypeRequest(
            id = 42,
            mode = AutoTypeMode.TOTP_ONLY.wireValue,
            requireTouch = false,
            winAltMode = true
        )
        val winAltJson = ProtocolJson.toJsonBytes(winAltReq).toString(Charsets.UTF_8)
        assertTrue("Win Alt payload should include win_alt_mode:true, got $winAltJson", winAltJson.contains("\"win_alt_mode\":true"))
        assertTrue(
            "Win Alt payload should include mode ${AutoTypeMode.TOTP_ONLY.wireValue}, got $winAltJson",
            winAltJson.contains("\"mode\":\"${AutoTypeMode.TOTP_ONLY.wireValue}\"")
        )
        assertEquals(winAltReq, ProtocolJson.fromJsonBytes<AutoTypeRequest>(winAltJson.toByteArray(Charsets.UTF_8)))

        // Backward compatibility: older JSON omitting win_alt_mode defaults to false
        val legacyJson = """{"id":9,"mode":"pass","require_touch":true}""".toByteArray(Charsets.UTF_8)
        val legacyParsed = ProtocolJson.fromJsonBytes<AutoTypeRequest>(legacyJson)
        assertEquals(9, legacyParsed.id)
        assertEquals("pass", legacyParsed.mode)
        assertTrue(legacyParsed.requireTouch)
        assertFalse(legacyParsed.winAltMode)
    }

    @Test
    fun autoTypeUserOnlyModeEncodesAndRoundTrips() {
        assertEquals("user_only", AutoTypeMode.USER_ONLY.wireValue)
        assertEquals("Username Only", AutoTypeMode.USER_ONLY.label)

        val req = AutoTypeRequest(
            id = 12,
            mode = AutoTypeMode.USER_ONLY.wireValue,
            requireTouch = true,
            winAltMode = true
        )
        val json = ProtocolJson.toJsonBytes(req).toString(Charsets.UTF_8)
        assertTrue("Expected mode user_only, got $json", json.contains("\"mode\":\"user_only\""))
        assertTrue("Expected require_touch:true, got $json", json.contains("\"require_touch\":true"))
        assertTrue("Expected win_alt_mode:true, got $json", json.contains("\"win_alt_mode\":true"))
        assertEquals(req, ProtocolJson.fromJsonBytes<AutoTypeRequest>(json.toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun encryptedTagPinnedRoundTripAndLegacyDefaultsWork() = runBlocking {
        // 1. Legacy JSON omitting tag and pinned must deserialize cleanly with defaults
        val legacyJson = """[{"id":1,"title":"Legacy","user":"u@x.com","domain":"x.com","pkg":"","has_totp":false}]"""
            .toByteArray(Charsets.UTF_8)
        val decodedLegacy = ProtocolJson.entryListFromJsonBytes(legacyJson)
        assertEquals(1, decodedLegacy.size)
        assertEquals("", decodedLegacy.first().tag)
        assertFalse(decodedLegacy.first().pinned)

        // 2. Encrypted sort/active tag helpers read directly from VaultEntrySummary
        val entries = listOf(
            VaultEntrySummary(id = 1, title = "Alpha", user = "a@x.com", tag = "Work", pinned = false),
            VaultEntrySummary(id = 2, title = "Beta", user = "b@x.com", tag = "Infra", pinned = true),
            VaultEntrySummary(id = 3, title = "Gamma", user = "g@x.com", tag = "Work", pinned = true)
        )
        assertEquals(listOf(2, 3, 1), VaultOrganization.sortEntriesEncrypted(entries).map { it.id })
        assertEquals(listOf("Infra", "Work"), VaultOrganization.activeTagsFromEntries(entries, listOf("Infra")))

        // 3. Round-trip tag & pinned over encrypted DongleClient; omitted fields preserve existing values
        val transport = MockDongleTransport(initialUninitialized = false, simulatedTouchDelayMs = 0L)
        val client = DongleClient(transport)
        client.connectAndHandshake()
        client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)

        val newId = client.upsertEntry(
            UpsertEntryRequest(
                id = 0,
                title = "Cloud",
                user = "ops@vaultkey.dev",
                pass = "Str0ng#Pass!",
                domain = "cloud.example.com",
                tag = "Ops",
                pinned = true
            )
        )
        val fetched = client.getEntry(newId)
        assertEquals("Ops", fetched.tag)
        assertTrue(fetched.pinned)

        // Update omitting tag and pinned preserves existing values
        client.upsertEntry(
            UpsertEntryRequest(
                id = newId,
                title = "Cloud Updated",
                user = "ops@vaultkey.dev",
                pass = "Str0ng#Pass!",
                domain = "cloud.example.com",
                tag = null,
                pinned = null
            )
        )
        val afterUpdate = client.getEntry(newId)
        assertEquals("Cloud Updated", afterUpdate.title)
        assertEquals("Ops", afterUpdate.tag)
        assertTrue(afterUpdate.pinned)

        client.disconnect()
    }

    @Test
    fun passkeysListStatusAndDeleteWorkOverEncryptedSession() = runBlocking {
        val transport = MockDongleTransport(initialUninitialized = false, simulatedTouchDelayMs = 0L)
        val client = DongleClient(transport)
        client.connectAndHandshake()

        // Locked status reports passkey_count=0 and rejects CMD_LIST_PASSKEYS
        val lockedStatus = client.getFidoStatus()
        assertTrue(lockedStatus.pinSet)
        assertEquals(8, lockedStatus.retriesRemaining)
        assertEquals(0, lockedStatus.passkeyCount)
        try {
            client.listPasskeys()
            fail("Expected ERR_LOCKED for CMD_LIST_PASSKEYS while locked")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_LOCKED, e.statusCode)
        }

        // Unlock and list/delete passkeys
        client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        val unlockedStatus = client.getFidoStatus()
        assertTrue(unlockedStatus.passkeyCount >= 2)

        val passkeys = client.listPasskeys()
        assertEquals(unlockedStatus.passkeyCount, passkeys.size)
        val target = passkeys.first()
        assertTrue(target.rpId.isNotBlank())

        client.deletePasskey(target.id)
        val remaining = client.listPasskeys()
        assertEquals(passkeys.size - 1, remaining.size)
        assertTrue(remaining.none { it.id == target.id })

        // Verify JSON wire format matches PROTOCOL.md snake_case fields
        val json = ProtocolJson.passkeyListToJsonBytes(listOf(
            PasskeySummary(id = 5, rpId = "example.com", rpName = "Example", userName = "u@e.com", signCount = 7L, createdAt = 100L)
        )).toString(Charsets.UTF_8)
        assertTrue(json.contains("\"rp_id\":\"example.com\""))
        assertTrue(json.contains("\"sign_count\":7"))

        client.disconnect()
    }

    @Test
    fun changeMasterPasswordAndSetFidoPinPreserveVaultAndPasskeys() = runBlocking {
        val transport = MockDongleTransport(
            initialUninitialized = false,
            simulatedTouchDelayMs = 0L,
            emitDebugTrace = true
        )
        val client = DongleClient(transport)
        client.connectAndHandshake()
        client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)

        val baselineEntries = client.listEntries().size
        val baselinePasskeys = client.listPasskeys().size

        // 1. Wrong current master password must fail and leave vault intact
        try {
            client.changeMasterPassword("wrong-current", "NewStrongPass#2026")
            fail("Expected ERR_BAD_PASSWORD for wrong current master password")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_BAD_PASSWORD, e.statusCode)
        }

        // 2. Valid master password change re-wraps key without losing entries/passkeys
        client.changeMasterPassword(MockDongleTransport.DEFAULT_DEBUG_PASSWORD, "NewStrongPass#2026")
        assertEquals(baselineEntries, client.listEntries().size)
        assertEquals(baselinePasskeys, client.listPasskeys().size)

        // Re-unlock works ONLY with the new password
        client.lock()
        try {
            client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
            fail("Old password must no longer unlock vault")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_BAD_PASSWORD, e.statusCode)
        }
        client.unlock("NewStrongPass#2026")
        assertEquals(baselineEntries, client.listEntries().size)

        // 3. FIDO2 PIN: wrong current PIN decrements retriesRemaining; correct PIN updates & resets to 8
        try {
            client.setFidoPin(currentPin = "0000", newPin = "654321")
            fail("Expected ERR_BAD_PASSWORD for wrong current FIDO2 PIN")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_BAD_PASSWORD, e.statusCode)
            assertEquals(7, e.retriesRemaining)
        }

        val updated = client.setFidoPin(currentPin = "1234", newPin = "654321")
        assertTrue(updated.pinSet)
        assertEquals(8, updated.retriesRemaining)
        assertEquals(baselinePasskeys, updated.passkeyCount)
        assertEquals(baselinePasskeys, client.listPasskeys().size)

        // Confirm old PIN is rejected and new PIN works
        try {
            client.setFidoPin(currentPin = "1234", newPin = "999999")
            fail("Old FIDO2 PIN must be rejected")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_BAD_PASSWORD, e.statusCode)
            assertEquals(7, e.retriesRemaining)
        }
        val finalStatus = client.setFidoPin(currentPin = "654321", newPin = "246810")
        assertEquals(8, finalStatus.retriesRemaining)

        // Verify optional zero-secret last_trace deserialization & backward compatibility without it
        assertTrue(finalStatus.lastTrace.isNotEmpty())
        val legacyFido = ProtocolJson.fromJsonBytes<com.vaultkey.s3.protocol.FidoStatusResponse>(
            """{"pin_set":true,"retries_remaining":8,"passkey_count":1}""".toByteArray(Charsets.UTF_8)
        )
        assertTrue(legacyFido.lastTrace.isEmpty())

        client.disconnect()
    }

    @Test
    fun paginatedEntriesAndPasskeysLoopCleanlyAndSupportLegacyArrays() = runBlocking {
        // 1. Legacy array JSON parses cleanly as single non-paginated page
        val legacyEntries = ProtocolJson.entryPageFromJsonBytes(
            """[{"id":10,"title":"Legacy","user":"a@b.com","domain":"b.com","pkg":"","has_totp":false}]"""
                .toByteArray(Charsets.UTF_8)
        )
        assertEquals(1, legacyEntries.entries.size)
        assertEquals(1, legacyEntries.total)
        assertFalse(legacyEntries.hasMore)

        val legacyPasskeys = ProtocolJson.passkeyPageFromJsonBytes(
            """[{"id":2,"rp_id":"example.com","rp_name":"Example","user_name":"u","sign_count":1,"created_at":0}]"""
                .toByteArray(Charsets.UTF_8)
        )
        assertEquals(1, legacyPasskeys.passkeys.size)
        assertEquals(1, legacyPasskeys.total)
        assertFalse(legacyPasskeys.hasMore)

        // 2. Paginated CMD_LIST_ENTRIES fetches all 45 entries across multiple pages
        val transport = MockDongleTransport(initialUninitialized = false, simulatedTouchDelayMs = 0L)
        val client = DongleClient(transport)
        client.connectAndHandshake()
        client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)

        val existingCount = client.listEntries().size
        val toAdd = (45 - existingCount).coerceAtLeast(0)
        for (i in 1..toAdd) {
            client.upsertEntry(
                UpsertEntryRequest(
                    id = 0,
                    title = "Account $i",
                    user = "user.$i@vaultkey-scale.example.com",
                    pass = "StrongPass#$i!",
                    domain = "acct-$i.example.com",
                    tag = if (i % 3 == 0) "Work" else "",
                    pinned = (i <= 2)
                )
            )
        }

        val allPaged = client.listEntries(pageSize = 12)
        assertEquals(45, allPaged.size)
        assertEquals(45, allPaged.map { it.id }.toSet().size)

        // 3. Paginated CMD_LIST_PASSKEYS with pageSize=1 fetches every stored passkey
        val allPasskeys = client.listPasskeys(pageSize = 1)
        assertTrue("Expected at least 2 mock passkeys", allPasskeys.size >= 2)
        assertEquals(allPasskeys.size, allPasskeys.map { it.id }.toSet().size)

        client.disconnect()
    }

    @Test
    fun fidoPinMaxRetriesNonDestructiveLockoutAndMasterRecoveryWork() = runBlocking {
        val transport = MockDongleTransport(initialUninitialized = false, simulatedTouchDelayMs = 0L)
        val client = DongleClient(transport)
        client.connectAndHandshake()
        client.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)

        val baselinePasskeys = client.listPasskeys()
        assertTrue("Expected baseline passkeys", baselinePasskeys.size >= 2)

        // 1. Configure max_retries = 5 alone (no newPin/currentPin/masterPassword) preserves PIN & passkeys
        val jsonRetryOnly = ProtocolJson.toJsonBytes(com.vaultkey.s3.protocol.SetFidoPinRequest(maxRetries = 5))
            .toString(Charsets.UTF_8)
        assertFalse("Retry-only payload should omit null new_pin: $jsonRetryOnly", jsonRetryOnly.contains("\"new_pin\""))
        val mid = client.setFidoPin(currentPin = null, newPin = null, masterPassword = null, maxRetries = 5)
        assertEquals(5, mid.maxRetries)
        assertEquals(5, mid.retriesRemaining)
        assertFalse(mid.isBlocked)
        assertEquals(baselinePasskeys.map { it.id }, client.listPasskeys().map { it.id })

        // Verify lowering max_retries = 3 clamps current retries from 5 down to 3 and preserves PIN
        val lowered = client.setFidoPin(currentPin = null, newPin = null, masterPassword = null, maxRetries = 3)
        assertEquals(3, lowered.maxRetries)
        assertEquals(3, lowered.retriesRemaining)
        assertFalse(lowered.isBlocked)
        assertEquals(baselinePasskeys.map { it.id }, client.listPasskeys().map { it.id })

        // 2. Exhaust all 3 attempts -> becomes blocked without wiping passkeys
        for (attempt in 1..3) {
            try {
                client.setFidoPin(currentPin = "9999", newPin = "5678")
                fail("Attempt $attempt with wrong PIN should fail")
            } catch (e: DongleProtocolException) {
                val expectedCode = if (attempt < 3) StatusCode.ERR_BAD_PASSWORD else StatusCode.ERR_RATE_LIMITED
                assertEquals(expectedCode, e.statusCode)
                assertEquals(3 - attempt, e.retriesRemaining)
            }
        }

        val blockedStatus = client.getFidoStatus()
        assertTrue(blockedStatus.blocked)
        assertTrue(blockedStatus.isBlocked)
        assertEquals(0, blockedStatus.retriesRemaining)
        assertEquals(baselinePasskeys.size, blockedStatus.passkeyCount)
        assertEquals(baselinePasskeys.map { it.id }, client.listPasskeys().map { it.id })

        // 3. Normal PIN change stays blocked while retries == 0
        try {
            client.setFidoPin(currentPin = "1234", newPin = "5678")
            fail("Expected ERR_RATE_LIMITED while FIDO2 PIN is blocked")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_RATE_LIMITED, e.statusCode)
            assertEquals(0, e.retriesRemaining)
        }

        // 4. Master-password recovery rejects wrong master password
        try {
            client.setFidoPin(newPin = "5678", masterPassword = "wrong-master-password", maxRetries = 5)
            fail("Expected ERR_BAD_PASSWORD for wrong master password during recovery")
        } catch (e: DongleProtocolException) {
            assertEquals(StatusCode.ERR_BAD_PASSWORD, e.statusCode)
            assertEquals(0, e.retriesRemaining)
        }

        // 5. Valid master password recovers PIN, applies max_retries=5, clears blocked, preserves all passkeys
        val recovered = client.setFidoPin(
            newPin = "567890",
            masterPassword = MockDongleTransport.DEFAULT_DEBUG_PASSWORD,
            maxRetries = 5
        )
        assertFalse(recovered.blocked)
        assertFalse(recovered.isBlocked)
        assertEquals(5, recovered.maxRetries)
        assertEquals(5, recovered.retriesRemaining)
        assertEquals(baselinePasskeys.size, recovered.passkeyCount)
        assertEquals(baselinePasskeys.map { it.id }, client.listPasskeys().map { it.id })

        // 6. Confirm the recovered PIN is now active and raising max_retries to 8 works
        val afterChange = client.setFidoPin(currentPin = "567890", newPin = "246810", maxRetries = 8)
        assertEquals(8, afterChange.maxRetries)
        assertEquals(8, afterChange.retriesRemaining)
        assertFalse(afterChange.isBlocked)

        client.disconnect()
    }
}
