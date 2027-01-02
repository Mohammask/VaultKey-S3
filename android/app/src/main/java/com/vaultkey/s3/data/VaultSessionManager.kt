package com.vaultkey.s3.data

import android.content.Context
import android.hardware.usb.UsbDevice
import com.vaultkey.s3.BuildConfig
import com.vaultkey.s3.autofill.DomainMatcher
import com.vaultkey.s3.protocol.AutoTypeMode
import com.vaultkey.s3.protocol.DongleClient
import com.vaultkey.s3.protocol.DongleFeature
import com.vaultkey.s3.protocol.DongleProtocolException
import com.vaultkey.s3.protocol.FidoStatusResponse
import com.vaultkey.s3.protocol.LockState
import com.vaultkey.s3.protocol.PasskeySummary
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.protocol.TotpResponse
import com.vaultkey.s3.protocol.UpsertEntryRequest
import com.vaultkey.s3.protocol.VaultEntryDetail
import com.vaultkey.s3.protocol.VaultEntrySummary
import com.vaultkey.s3.transport.BleTransport
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.DebugMockFactory
import com.vaultkey.s3.transport.DongleTransport
import com.vaultkey.s3.transport.TransportType
import com.vaultkey.s3.transport.UsbOtgTransport
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.launch

data class VaultSessionSnapshot(
    val connectionState: ConnectionState = ConnectionState.Disconnected,
    val lockState: LockState = LockState.LOCKED,
    val firmwareVersion: String? = null,
    /** Bits of [DongleFeature] */
    val features: Int = 0,
    val timeSynced: Boolean = false,
    val entries: List<VaultEntrySummary> = emptyList(),
    val isLoadingEntries: Boolean = false,
    val passkeys: List<PasskeySummary> = emptyList(),
    val isLoadingPasskeys: Boolean = false,
    val fidoStatus: FidoStatusResponse? = null,
    val waitingForBootTouch: Boolean = false,
    val lockoutRemainingSeconds: Int = 0
) {
    val isConnected: Boolean
        get() = connectionState is ConnectionState.Connected

    val isUnlocked: Boolean
        get() = isConnected && lockState == LockState.UNLOCKED

    fun supports(feature: DongleFeature): Boolean = features and feature.bit != 0

    val transportType: TransportType?
        get() = (connectionState as? ConnectionState.Connected)?.transportType
}

/**
 * Application-scoped in-memory session coordinator shared between the Compose UI and
 * [com.vaultkey.s3.autofill.VaultKeyAutofillService].
 *
 * Security invariants:
 * - Zero vault entries, passwords, or TOTP seeds are persisted to disk.
 * - Memory state is wiped immediately on lock, disconnect, or auto-lock timeout.
 */
class VaultSessionManager(
    private val context: Context,
    private val preferencesRepository: AppPreferencesRepository,
    private val clipboardHelper: SafeClipboardHelper
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _session = MutableStateFlow(VaultSessionSnapshot())
    val session: StateFlow<VaultSessionSnapshot> = _session.asStateFlow()

    private var activeClient: DongleClient? = null
    private var connectionObserverJob: Job? = null
    internal var autoLockJob: Job? = null
        private set
    internal var autoLockDelayMs: (Int) -> Long = { minutes -> minutes * 60_000L }
    private var lockoutCountdownJob: Job? = null

    suspend fun connectBle(address: String, name: String) {
        connectWithTransport(BleTransport(context, address, name))
    }

    suspend fun connectUsb(device: UsbDevice? = null) {
        connectWithTransport(UsbOtgTransport(context, device))
    }

    suspend fun connectDebugMock(initialUninitialized: Boolean = false) {
        check(BuildConfig.DEBUG) { "Debug mock transport is disabled in release builds" }
        connectWithTransport(DebugMockFactory.create(initialUninitialized = initialUninitialized))
    }

    internal suspend fun connectWithTransport(transport: DongleTransport) {
        disconnect()
        lateinit var client: DongleClient
        client = DongleClient(
            transport = transport,
            onSessionDesynced = { reason ->
                scope.launch {
                    handleSessionDesync(client, reason)
                }
            }
        )
        activeClient = client

        connectionObserverJob = scope.launch {
            client.connectionState.collect { state ->
                _session.update { current ->
                    if (state is ConnectionState.Disconnected || state is ConnectionState.Error) {
                        clearVolatileSecrets()
                        current.copy(
                            connectionState = state,
                            lockState = LockState.LOCKED,
                            firmwareVersion = null,
                            features = 0,
                            timeSynced = false,
                            entries = emptyList(),
                            isLoadingEntries = false,
                            passkeys = emptyList(),
                            isLoadingPasskeys = false,
                            fidoStatus = null,
                            waitingForBootTouch = false
                        )
                    } else {
                        current.copy(connectionState = state)
                    }
                }
            }
        }

        val handshake = client.connectAndHandshake()
        _session.update {
            it.copy(
                connectionState = client.connectionState.value,
                lockState = handshake.lockState,
                firmwareVersion = handshake.firmwareVersionString,
                features = handshake.features,
                timeSynced = client.lastTimeSyncedEpochSec != null,
                entries = emptyList()
            )
        }

        if (handshake.lockState == LockState.UNLOCKED) {
            refreshEntries()
            resetAutoLockTimer()
        }
    }

    private suspend fun handleSessionDesync(client: DongleClient, reason: String) {
        if (activeClient !== client) return
        autoLockJob?.cancel()
        autoLockJob = null
        lockoutCountdownJob?.cancel()
        lockoutCountdownJob = null
        connectionObserverJob?.cancel()
        connectionObserverJob = null
        activeClient = null
        runCatching { client.disconnect() }
        clearVolatileSecrets()
        _session.value = VaultSessionSnapshot(
            connectionState = ConnectionState.Error(reason),
            lockState = LockState.LOCKED
        )
    }

    suspend fun disconnect() {
        autoLockJob?.cancel()
        autoLockJob = null
        lockoutCountdownJob?.cancel()
        lockoutCountdownJob = null
        connectionObserverJob?.cancel()
        connectionObserverJob = null

        val previous = activeClient
        val wasUsb = _session.value.transportType == TransportType.USB_OTG
        activeClient = null
        // Closing Android UsbDeviceConnection does not emit TINYUSB_EVENT_DETACHED on ESP32-S3,
        // so send a bounded best-effort CMD_LOCK(close_session=true) before releasing the USB interface,
        // even when already LOCKED/UNINITIALIZED so the firmware resets session_ready to blinking Red.
        if (previous != null && wasUsb) {
            runCatching {
                withTimeoutOrNull(USB_LOCK_ON_DISCONNECT_TIMEOUT_MS) {
                    previous.lock(timeoutMs = USB_LOCK_ON_DISCONNECT_TIMEOUT_MS, closeSession = true)
                }
            }
        }
        runCatching { previous?.disconnect() }

        clearVolatileSecrets()
        _session.value = VaultSessionSnapshot()
    }

    suspend fun initVault(masterPassword: String) {
        val client = requireClient()
        _session.update { it.copy(waitingForBootTouch = true) }
        try {
            client.initVault(masterPassword)
        } finally {
            _session.update { it.copy(waitingForBootTouch = false) }
        }
        // Transition to unlocked immediately; sync UTC clock in the background
        _session.update {
            it.copy(
                lockState = LockState.UNLOCKED,
                timeSynced = client.lastTimeSyncedEpochSec != null,
                entries = emptyList(),
                isLoadingEntries = false,
                lockoutRemainingSeconds = 0
            )
        }
        resetAutoLockTimer()
        scope.launch {
            runCatching { client.syncTime() }
                .onSuccess { _session.update { it.copy(timeSynced = true) } }
        }
    }

    suspend fun unlock(masterPassword: String) {
        val client = requireClient()
        try {
            client.unlock(masterPassword)
            lockoutCountdownJob?.cancel()
            // Flip to UNLOCKED immediately so UI navigates straight to Vault without stalling on BLE list fetch
            _session.update {
                it.copy(
                    lockState = LockState.UNLOCKED,
                    timeSynced = true,
                    entries = emptyList(),
                    isLoadingEntries = true,
                    lockoutRemainingSeconds = 0
                )
            }
            resetAutoLockTimer()
        } catch (e: DongleProtocolException) {
            if ((e.statusCode == StatusCode.ERR_BAD_PASSWORD || e.statusCode == StatusCode.ERR_RATE_LIMITED) &&
                e.retryAfterSec > 0
            ) {
                startLockoutCountdown(e.retryAfterSec)
            }
            throw e
        }
    }

    suspend fun lock() {
        val currentJob = currentCoroutineContext()[Job]
        val pendingTimer = autoLockJob
        autoLockJob = null
        if (pendingTimer != null && pendingTimer !== currentJob) {
            pendingTimer.cancel()
        }
        runCatching { activeClient?.lock() }
        clearVolatileSecrets()
        _session.update {
            it.copy(
                lockState = LockState.LOCKED,
                entries = emptyList(),
                isLoadingEntries = false,
                passkeys = emptyList(),
                isLoadingPasskeys = false,
                waitingForBootTouch = false
            )
        }
    }

    suspend fun syncTime(): Boolean {
        val client = requireClient()
        client.syncTime()
        _session.update { it.copy(timeSynced = true) }
        return true
    }

    suspend fun changeMasterPassword(currentPassword: String, newPassword: String) {
        val client = requireClient()
        resetAutoLockTimer()
        client.changeMasterPassword(currentPassword, newPassword)
    }

    suspend fun setFidoPin(
        currentPin: String? = null,
        newPin: String? = null,
        masterPassword: String? = null,
        maxRetries: Int? = null
    ): FidoStatusResponse {
        val client = requireClient()
        resetAutoLockTimer()
        val status = client.setFidoPin(
            currentPin = currentPin,
            newPin = newPin,
            masterPassword = masterPassword,
            maxRetries = maxRetries
        )
        _session.update { it.copy(fidoStatus = status) }
        return status
    }

    suspend fun disconnectUsbIfActiveForChromePasskeys() {
        if (_session.value.transportType == TransportType.USB_OTG) {
            disconnect()
        }
    }

    suspend fun refreshEntries(): List<VaultEntrySummary> {
        val client = requireClient()
        if (_session.value.entries.isEmpty()) {
            _session.update { it.copy(isLoadingEntries = true) }
        }
        return try {
            val entries = client.listEntries()
            _session.update {
                it.copy(
                    entries = entries,
                    lockState = LockState.UNLOCKED,
                    isLoadingEntries = false
                )
            }
            resetAutoLockTimer()
            entries
        } catch (e: Throwable) {
            _session.update { it.copy(isLoadingEntries = false) }
            throw e
        }
    }

    suspend fun getEntryDetail(id: Int): VaultEntryDetail {
        val client = requireClient()
        resetAutoLockTimer()
        return client.getEntry(id)
    }

    suspend fun upsertEntry(request: UpsertEntryRequest): Int {
        val client = requireClient()
        val savedId = client.upsertEntry(request)
        refreshEntries()
        return savedId
    }

    suspend fun deleteEntry(id: Int, refreshAfter: Boolean = true) {
        val client = requireClient()
        client.deleteEntry(id)
        if (refreshAfter) {
            refreshEntries()
        }
    }

    suspend fun refreshPasskeys(): List<PasskeySummary> {
        val client = requireClient()
        if (_session.value.passkeys.isEmpty()) {
            _session.update { it.copy(isLoadingPasskeys = true) }
        }
        return try {
            val status = runCatching { client.getFidoStatus() }.getOrNull()
            val list = client.listPasskeys()
            _session.update {
                it.copy(
                    passkeys = list,
                    isLoadingPasskeys = false,
                    fidoStatus = status ?: it.fidoStatus?.copy(passkeyCount = list.size)
                )
            }
            resetAutoLockTimer()
            list
        } catch (e: Throwable) {
            _session.update { it.copy(isLoadingPasskeys = false) }
            throw e
        }
    }

    suspend fun deletePasskey(id: Int, refreshAfter: Boolean = true) {
        val client = requireClient()
        client.deletePasskey(id)
        if (refreshAfter) {
            refreshPasskeys()
        }
    }

    suspend fun refreshFidoStatus(): FidoStatusResponse {
        val client = requireClient()
        val status = client.getFidoStatus()
        _session.update { it.copy(fidoStatus = status) }
        return status
    }

    suspend fun getTotp(id: Int, resetIdleTimer: Boolean = true): TotpResponse {
        val client = requireClient()
        if (resetIdleTimer) {
            resetAutoLockTimer()
        }
        return client.getTotp(id)
    }

    suspend fun autoType(
        id: Int,
        mode: AutoTypeMode,
        requireTouch: Boolean,
        winAltMode: Boolean = false
    ) {
        val client = requireClient()
        resetAutoLockTimer()
        if (requireTouch) {
            _session.update { it.copy(waitingForBootTouch = true) }
        }
        try {
            client.autoType(id = id, mode = mode, requireTouch = requireTouch, winAltMode = winAltMode)
        } finally {
            _session.update { it.copy(waitingForBootTouch = false) }
        }
    }

    suspend fun exportEncryptedVault(onProgress: (Float) -> Unit): Pair<ByteArray, String> {
        val client = requireClient()
        resetAutoLockTimer()
        return client.exportEncryptedVault(onProgress)
    }

    suspend fun importEncryptedVault(blob: ByteArray, onProgress: (Float) -> Unit): String {
        val client = requireClient()
        resetAutoLockTimer()
        val sha256 = try {
            client.importEncryptedVault(
                encryptedBlob = blob,
                onProgress = onProgress,
                onAwaitingBootTouch = {
                    _session.update { it.copy(waitingForBootTouch = true) }
                }
            )
        } finally {
            _session.update { it.copy(waitingForBootTouch = false) }
        }
        // Real ESP32-S3 firmware locks the device & zeroizes VEK after atomic vault swap.
        val postState = runCatching { client.ping().parsedLockState }.getOrDefault(LockState.LOCKED)
        if (postState == LockState.UNLOCKED) {
            refreshEntries()
        } else {
            autoLockJob?.cancel()
            autoLockJob = null
            clearVolatileSecrets()
            _session.update {
                it.copy(
                    lockState = postState,
                    entries = emptyList(),
                    isLoadingEntries = false,
                    passkeys = emptyList(),
                    isLoadingPasskeys = false,
                    waitingForBootTouch = false
                )
            }
        }
        return sha256
    }

    /**
     * Matches in-memory metadata summaries for Android Autofill without touching disk.
     * Callers must set [isTrustedBrowser] only after verifying package name and signing cert digest.
     */
    fun findAutofillMatches(
        webDomain: String?,
        packageName: String?,
        isTrustedBrowser: Boolean = false
    ): List<VaultEntrySummary> {
        val snapshot = _session.value
        if (!snapshot.isUnlocked) return emptyList()

        return if (isTrustedBrowser) {
            if (webDomain.isNullOrBlank()) return emptyList()
            snapshot.entries.filter { entry ->
                DomainMatcher.matchesDomain(targetRaw = webDomain, entryRaw = entry.domain)
            }
        } else {
            val normalizedPkg = packageName?.lowercase()?.trim().orEmpty()
            if (normalizedPkg.isEmpty()) return emptyList()
            snapshot.entries.filter { entry ->
                val entryPkg = entry.pkg.lowercase().trim()
                entryPkg.isNotEmpty() && normalizedPkg == entryPkg
            }
        }
    }

    fun resetAutoLockTimer() {
        autoLockJob?.cancel()
        if (!_session.value.isUnlocked) return
        autoLockJob = scope.launch {
            val timeoutMinutes = preferencesRepository.preferences.first().autoLockMinutes
            delay(autoLockDelayMs(timeoutMinutes))
            val myJob = currentCoroutineContext()[Job]
            if (myJob?.isActive == true && autoLockJob === myJob && _session.value.isUnlocked) {
                lock()
            }
        }
    }

    private fun startLockoutCountdown(seconds: Int) {
        lockoutCountdownJob?.cancel()
        lockoutCountdownJob = scope.launch {
            for (remaining in seconds downTo 1) {
                _session.update { it.copy(lockoutRemainingSeconds = remaining) }
                delay(1_000L)
            }
            _session.update { it.copy(lockoutRemainingSeconds = 0) }
        }
    }

    private fun clearVolatileSecrets() {
        clipboardHelper.clearNow()
    }

    private fun requireClient(): DongleClient {
        return activeClient ?: throw IllegalStateException("No VaultKey-S3 dongle is currently connected")
    }

    companion object {
        internal const val USB_LOCK_ON_DISCONNECT_TIMEOUT_MS = 500L
    }
}
