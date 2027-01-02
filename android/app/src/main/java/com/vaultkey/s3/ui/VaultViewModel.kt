package com.vaultkey.s3.ui

import android.app.Application
import android.content.Context
import android.hardware.usb.UsbDevice
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.view.autofill.AutofillManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.vaultkey.s3.VaultKeyApplication
import com.vaultkey.s3.crypto.BiometricKeyStoreManager
import com.vaultkey.s3.crypto.CryptoPrimitives
import com.vaultkey.s3.data.AppPreferences
import com.vaultkey.s3.data.ClipboardCountdownState
import com.vaultkey.s3.data.ThemeMode
import com.vaultkey.s3.data.VaultOrganization
import com.vaultkey.s3.data.VaultSessionSnapshot
import com.vaultkey.s3.protocol.AutoTypeMode
import com.vaultkey.s3.protocol.DongleProtocolException
import com.vaultkey.s3.protocol.PasskeySummary
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.SessionDesyncException
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.protocol.TotpResponse
import com.vaultkey.s3.protocol.UpsertEntryRequest
import com.vaultkey.s3.protocol.VaultEntryDetail
import com.vaultkey.s3.protocol.VaultEntrySummary
import com.vaultkey.s3.transport.BleTransport
import com.vaultkey.s3.transport.ConnectionState
import com.vaultkey.s3.transport.DiscoveredBleDevice
import com.vaultkey.s3.transport.UsbOtgTransport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.SecureRandom
import javax.crypto.Cipher

enum class AppTab(val label: String) {
    CONNECT("Dongle"),
    VAULT("Vault"),
    PASSKEYS("Passkeys"),
    SETTINGS("Settings")
}

internal fun readBoundedBackupBytes(
    input: InputStream,
    maxBytes: Int = ProtocolConstants.MAX_BACKUP_SIZE
): ByteArray {
    require(maxBytes >= 0) { "maxBytes must be non-negative" }
    val out = ByteArrayOutputStream(minOf(maxBytes, 8 * 1024))
    val buf = ByteArray(8 * 1024)
    var total = 0
    while (true) {
        val toRead = minOf(buf.size, (maxBytes - total) + 1)
        val read = input.read(buf, 0, toRead)
        if (read <= 0) break
        total += read
        if (total > maxBytes) {
            val limitLabel = if (maxBytes % 1024 == 0) "${maxBytes / 1024} KB" else "$maxBytes bytes"
            throw IllegalArgumentException("Backup file exceeds $limitLabel limit")
        }
        out.write(buf, 0, read)
    }
    return out.toByteArray()
}

data class BackupTransferState(
    val inProgress: Boolean = false,
    val isImport: Boolean = false,
    val progress: Float = 0f,
    val statusText: String? = null,
    val lastVerifiedSha256: String? = null
)

data class CachedTotp(
    val code: String,
    val expiresAtElapsedMs: Long
) {
    fun remainingSeconds(nowElapsedMs: Long): Int {
        val diffMs = expiresAtElapsedMs - nowElapsedMs
        if (diffMs <= 0L) return 0
        return ((diffMs + 999L) / 1_000L).toInt().coerceAtLeast(1)
    }

    fun isExpired(nowElapsedMs: Long): Boolean = nowElapsedMs >= expiresAtElapsedMs

    fun needsRefresh(nowElapsedMs: Long): Boolean = remainingSeconds(nowElapsedMs) <= 1

    fun toTotpResponse(nowElapsedMs: Long): TotpResponse =
        TotpResponse(code = code, remainingSec = remainingSeconds(nowElapsedMs))
}

/**
 * Deadline-backed in-memory TOTP cache so backgrounding/Doze never freezes countdowns
 * or exposes expired codes as still valid.
 */
internal class TotpCache(
    private val elapsedRealtimeMs: () -> Long = { SystemClock.elapsedRealtime() }
) {
    private val entries = LinkedHashMap<Int, CachedTotp>()

    @Synchronized
    fun clear() {
        entries.clear()
    }

    @Synchronized
    fun put(entryId: Int, response: TotpResponse, fetchedAtElapsedMs: Long) {
        val ttlSec = response.remainingSec.coerceAtLeast(0)
        if (ttlSec <= 0 || response.code.isBlank()) {
            entries.remove(entryId)
            return
        }
        entries[entryId] = CachedTotp(
            code = response.code,
            expiresAtElapsedMs = fetchedAtElapsedMs + ttlSec * 1_000L
        )
    }

    @Synchronized
    fun getValid(entryId: Int, nowElapsedMs: Long = elapsedRealtimeMs()): TotpResponse? {
        val cached = entries[entryId] ?: return null
        if (cached.isExpired(nowElapsedMs)) {
            entries.remove(entryId)
            return null
        }
        return cached.toTotpResponse(nowElapsedMs)
    }

    @Synchronized
    fun needsRefresh(entryId: Int, nowElapsedMs: Long = elapsedRealtimeMs()): Boolean {
        val cached = entries[entryId] ?: return true
        return cached.needsRefresh(nowElapsedMs)
    }

    @Synchronized
    fun activeSnapshot(
        activeIds: Set<Int>,
        nowElapsedMs: Long = elapsedRealtimeMs()
    ): Map<Int, TotpResponse> {
        entries.keys.retainAll(activeIds)
        val out = LinkedHashMap<Int, TotpResponse>(entries.size)
        val iter = entries.entries.iterator()
        while (iter.hasNext()) {
            val (id, cached) = iter.next()
            if (cached.isExpired(nowElapsedMs)) {
                iter.remove()
            } else {
                out[id] = cached.toTotpResponse(nowElapsedMs)
            }
        }
        return out
    }
}

data class VaultUiState(
    val selectedTab: AppTab = AppTab.CONNECT,
    val isScanningBle: Boolean = false,
    val showAllBleDevices: Boolean = false,
    val discoveredBleDevices: List<DiscoveredBleDevice> = emptyList(),
    val detectedUsbDevice: UsbDevice? = null,
    val isBusy: Boolean = false,
    val isSavingEntry: Boolean = false,
    val statusBanner: String? = null,
    val errorBanner: String? = null,
    val searchQuery: String = "",
    val filterOnly2fa: Boolean = false,
    val selectedTagFilter: String? = null,
    val isSelectionMode: Boolean = false,
    val selectedEntryIds: Set<Int> = emptySet(),
    val bulkDeleteProgress: Pair<Int, Int>? = null,
    val tagSheetOpen: Boolean = false,
    val passkeySearchQuery: String = "",
    val isPasskeySelectionMode: Boolean = false,
    val selectedPasskeyIds: Set<Int> = emptySet(),
    val passkeyBulkDeleteProgress: Pair<Int, Int>? = null,
    val changePasswordSheetOpen: Boolean = false,
    val fidoPinSheetOpen: Boolean = false,
    val isUpdatingSecurityCredential: Boolean = false,
    val securitySheetError: String? = null,
    val totpByEntryId: Map<Int, TotpResponse> = emptyMap(),
    val copyingEntryId: Int? = null,
    val selectedEntryDetail: VaultEntryDetail? = null,
    val liveTotp: TotpResponse? = null,
    val isLoadingDetail: Boolean = false,
    val editorOpen: Boolean = false,
    val editingEntry: VaultEntryDetail? = null,
    val backupState: BackupTransferState = BackupTransferState(),
    val isAutofillServiceEnabled: Boolean = false,
    val canUseBiometrics: Boolean = false,
    val pendingExportBytes: ByteArray? = null
)

class VaultViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as VaultKeyApplication
    val sessionManager = app.sessionManager
    val preferencesRepository = app.preferencesRepository
    val clipboardHelper = app.clipboardHelper
    val biometricManager = app.biometricKeyStoreManager

    val sessionState: StateFlow<VaultSessionSnapshot> = sessionManager.session
    val preferences: StateFlow<AppPreferences> = preferencesRepository.preferences.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = AppPreferences()
    )
    val clipboardCountdown: StateFlow<ClipboardCountdownState?> = clipboardHelper.countdown

    private val _uiState = MutableStateFlow(
        VaultUiState(
            canUseBiometrics = biometricManager.canUseBiometrics()
        )
    )
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    private var bleScanJob: Job? = null
    private var entryLoadJob: Job? = null
    private var cardTotpLoopJob: Job? = null
    private var statusBannerDismissJob: Job? = null
    private var isUiActive: Boolean = true
    private var awaitingSystemPicker: Boolean = false
    private val totpCache = TotpCache()

    init {
        refreshUsbDevice()
        refreshAutofillStatus()
        // Auto-dismiss success/info banners after 3 seconds (errors stay sticky until dismissed)
        viewModelScope.launch {
            _uiState
                .map { it.statusBanner }
                .distinctUntilChanged()
                .collect { banner ->
                    statusBannerDismissJob?.cancel()
                    if (!banner.isNullOrBlank()) {
                        statusBannerDismissJob = viewModelScope.launch {
                            delay(3_000L)
                            _uiState.update { state ->
                                if (state.statusBanner == banner) state.copy(statusBanner = null) else state
                            }
                        }
                    }
                }
        }
        // Automatically clear volatile UI state when locked or disconnected
        viewModelScope.launch {
            sessionState.collect { snap ->
                if (!snap.isUnlocked) {
                    entryLoadJob?.cancel()
                    entryLoadJob = null
                    cardTotpLoopJob?.cancel()
                    cardTotpLoopJob = null
                    totpCache.clear()
                    clearPendingExport()
                    _uiState.update {
                        val desyncErr = (snap.connectionState as? ConnectionState.Error)?.message
                        it.copy(
                            totpByEntryId = emptyMap(),
                            copyingEntryId = null,
                            isSavingEntry = false,
                            isSelectionMode = false,
                            selectedEntryIds = emptySet(),
                            bulkDeleteProgress = null,
                            tagSheetOpen = false,
                            selectedTagFilter = null,
                            isPasskeySelectionMode = false,
                            selectedPasskeyIds = emptySet(),
                            passkeyBulkDeleteProgress = null,
                            changePasswordSheetOpen = false,
                            fidoPinSheetOpen = false,
                            isUpdatingSecurityCredential = false,
                            securitySheetError = null,
                            selectedEntryDetail = null,
                            liveTotp = null,
                            editorOpen = false,
                            editingEntry = null,
                            selectedTab = if (desyncErr != null) AppTab.CONNECT else it.selectedTab,
                            statusBanner = if (desyncErr != null) null else it.statusBanner,
                            errorBanner = desyncErr ?: it.errorBanner
                        )
                    }
                } else if (snap.entries.any { it.hasTotp } && isUiActive && cardTotpLoopJob?.isActive != true) {
                    startCardTotpLoop()
                }
            }
        }
    }

    fun setUiActive(active: Boolean) {
        isUiActive = active
        if (!active) {
            cardTotpLoopJob?.cancel()
            cardTotpLoopJob = null
            // Keep USB-OTG alive in background by default; release only when the user opts in
            // and neither a system file picker nor a BOOT touch confirmation is in progress.
            if (!awaitingSystemPicker && !sessionState.value.waitingForBootTouch) {
                viewModelScope.launch {
                    if (preferencesRepository.preferences.first().disconnectUsbInBackground &&
                        !awaitingSystemPicker &&
                        !sessionState.value.waitingForBootTouch
                    ) {
                        sessionManager.disconnectUsbIfActiveForChromePasskeys()
                    }
                }
            }
        } else {
            awaitingSystemPicker = false
            recalculateTotpSnapshot()
            if (sessionState.value.isUnlocked && sessionState.value.entries.any { it.hasTotp }) {
                startCardTotpLoop()
            }
        }
    }

    fun onAppForeground() {
        recalculateTotpSnapshot()
        if (isUiActive && sessionState.value.isUnlocked && sessionState.value.entries.any { it.hasTotp }) {
            if (cardTotpLoopJob?.isActive != true) {
                startCardTotpLoop()
            }
        }
    }

    fun markLaunchingSystemPicker() {
        awaitingSystemPicker = true
    }

    fun clearSystemPickerFlag() {
        awaitingSystemPicker = false
    }

    fun selectTab(tab: AppTab) {
        _uiState.update { it.copy(selectedTab = tab) }
        if (tab == AppTab.SETTINGS) {
            refreshAutofillStatus()
            if (sessionState.value.isConnected) {
                viewModelScope.launch { runCatching { sessionManager.refreshFidoStatus() } }
            }
        } else if (tab == AppTab.CONNECT) {
            refreshUsbDevice()
        } else if (tab == AppTab.PASSKEYS) {
            if (sessionState.value.isUnlocked) {
                refreshPasskeysAsync()
            } else if (sessionState.value.isConnected) {
                viewModelScope.launch { runCatching { sessionManager.refreshFidoStatus() } }
            }
        }
    }

    fun dismissMessages() {
        _uiState.update { it.copy(statusBanner = null, errorBanner = null) }
    }

    fun refreshUsbDevice() {
        val usb = UsbOtgTransport.findVaultKeyUsbDevice(app)
        _uiState.update { it.copy(detectedUsbDevice = usb) }
    }

    fun refreshAutofillStatus() {
        val enabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching {
                val manager = app.getSystemService(AutofillManager::class.java)
                manager?.hasEnabledAutofillServices() == true
            }.getOrDefault(false)
        } else {
            false
        }
        _uiState.update {
            it.copy(
                isAutofillServiceEnabled = enabled,
                canUseBiometrics = biometricManager.canUseBiometrics()
            )
        }
    }

    fun setShowAllBleDevices(showAll: Boolean) {
        val wasScanning = _uiState.value.isScanningBle
        _uiState.update { it.copy(showAllBleDevices = showAll, discoveredBleDevices = emptyList()) }
        if (wasScanning) {
            stopBleScan()
            startBleScan()
        }
    }

    fun startBleScan() {
        if (bleScanJob?.isActive == true) return
        val showAll = _uiState.value.showAllBleDevices
        _uiState.update {
            it.copy(
                isScanningBle = true,
                discoveredBleDevices = emptyList(),
                errorBanner = null
            )
        }
        bleScanJob = viewModelScope.launch {
            BleTransport.scanVaultKeyDevices(app, showAllDevices = showAll)
                .catch { e ->
                    _uiState.update {
                        it.copy(
                            isScanningBle = false,
                            errorBanner = e.message ?: "BLE scan failed. Check Bluetooth & permissions."
                        )
                    }
                }
                .collect { found ->
                    _uiState.update { state ->
                        val updated = state.discoveredBleDevices
                            .filterNot { it.address == found.address } + found
                        state.copy(discoveredBleDevices = updated.sortedByDescending { it.rssi })
                    }
                }
        }
    }

    fun stopBleScan() {
        bleScanJob?.cancel()
        bleScanJob = null
        _uiState.update { it.copy(isScanningBle = false) }
    }

    fun connectBle(device: DiscoveredBleDevice) {
        stopBleScan()
        runBusyAction("Connecting to ${device.name}...") {
            sessionManager.connectBle(device.address, device.name)
            _uiState.update {
                it.copy(
                    selectedTab = AppTab.VAULT,
                    statusBanner = null
                )
            }
        }
    }

    fun connectUsb(device: UsbDevice? = null) {
        stopBleScan()
        runBusyAction("Connecting via USB-OTG Bulk...") {
            sessionManager.connectUsb(device ?: _uiState.value.detectedUsbDevice)
            _uiState.update {
                it.copy(
                    selectedTab = AppTab.VAULT,
                    statusBanner = null
                )
            }
        }
    }

    fun connectDebugMock(uninitialized: Boolean = false) {
        stopBleScan()
        runBusyAction("Starting virtual ESP32-S3 session...") {
            sessionManager.connectDebugMock(initialUninitialized = uninitialized)
            _uiState.update {
                it.copy(
                    selectedTab = AppTab.VAULT,
                    statusBanner = null
                )
            }
        }
    }

    fun disconnect() {
        stopBleScan()
        viewModelScope.launch {
            sessionManager.disconnect()
            _uiState.update {
                it.copy(
                    selectedTab = AppTab.CONNECT,
                    statusBanner = "Disconnected • Session keys & memory wiped"
                )
            }
        }
    }

    fun initVault(password: String) {
        runBusyAction("Initializing vault...") {
            sessionManager.initVault(password)
            _uiState.update {
                it.copy(
                    selectedTab = AppTab.VAULT,
                    statusBanner = "Vault initialized and unlocked"
                )
            }
        }
    }

    fun unlock(password: String, onUnlocked: (() -> Unit)? = null) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    statusBanner = "Unlocking vault...",
                    errorBanner = null
                )
            }
            val result = runCatching { sessionManager.unlock(password) }
            if (result.isFailure) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusBanner = null,
                        errorBanner = formatProtocolError(result.exceptionOrNull()!!)
                    )
                }
                return@launch
            }
            // Navigate to Vault immediately; fetch entries and TOTP codes asynchronously
            _uiState.update {
                it.copy(
                    isBusy = false,
                    selectedTab = AppTab.VAULT,
                    statusBanner = null
                )
            }
            onUnlocked?.invoke()
            loadEntriesAsync()
        }
    }

    private fun loadEntriesAsync() {
        entryLoadJob?.cancel()
        entryLoadJob = viewModelScope.launch {
            runCatching { sessionManager.refreshEntries() }
                .onSuccess { entries ->
                    val remoteTags = entries.map { it.tag }.filter { it.isNotBlank() }
                    if (remoteTags.isNotEmpty()) {
                        preferencesRepository.registerSuggestedTags(remoteTags)
                    }
                    if (isUiActive && entries.any { it.hasTotp }) {
                        startCardTotpLoop()
                    }
                    if (_uiState.value.selectedTab == AppTab.PASSKEYS) {
                        refreshPasskeysAsync()
                    }
                }
                .onFailure { err ->
                    if (sessionState.value.isUnlocked) {
                        _uiState.update { it.copy(errorBanner = formatProtocolError(err)) }
                    }
                }
        }
    }

    fun refreshPasskeysAsync() {
        if (!sessionState.value.isUnlocked) return
        viewModelScope.launch {
            runCatching { sessionManager.refreshPasskeys() }
                .onFailure { err ->
                    if (sessionState.value.isUnlocked) {
                        _uiState.update { it.copy(errorBanner = formatProtocolError(err)) }
                    }
                }
        }
    }

    fun updatePasskeySearchQuery(query: String) {
        _uiState.update { it.copy(passkeySearchQuery = query) }
    }

    fun enterPasskeySelectionMode(id: Int) {
        _uiState.update {
            it.copy(
                isPasskeySelectionMode = true,
                selectedPasskeyIds = setOf(id)
            )
        }
    }

    fun togglePasskeySelection(id: Int) {
        _uiState.update { state ->
            val updated = if (id in state.selectedPasskeyIds) {
                state.selectedPasskeyIds - id
            } else {
                state.selectedPasskeyIds + id
            }
            state.copy(
                selectedPasskeyIds = updated,
                isPasskeySelectionMode = updated.isNotEmpty()
            )
        }
    }

    fun togglePasskeySelectAll(visibleIds: List<Int>) {
        if (visibleIds.isEmpty()) return
        _uiState.update { state ->
            val allSelected = visibleIds.all { it in state.selectedPasskeyIds }
            val updated = if (allSelected) {
                state.selectedPasskeyIds - visibleIds.toSet()
            } else {
                state.selectedPasskeyIds + visibleIds
            }
            state.copy(
                isPasskeySelectionMode = true,
                selectedPasskeyIds = updated
            )
        }
    }

    fun exitPasskeySelectionMode() {
        if (_uiState.value.passkeyBulkDeleteProgress != null) return
        _uiState.update {
            it.copy(
                isPasskeySelectionMode = false,
                selectedPasskeyIds = emptySet()
            )
        }
    }

    fun deletePasskey(id: Int) {
        runBusyAction("Deleting Passkey...") {
            sessionManager.deletePasskey(id)
            _uiState.update { state ->
                val remaining = state.selectedPasskeyIds - id
                state.copy(
                    selectedPasskeyIds = remaining,
                    isPasskeySelectionMode = remaining.isNotEmpty() && state.isPasskeySelectionMode,
                    statusBanner = "Passkey deleted"
                )
            }
        }
    }

    fun bulkDeleteSelectedPasskeys() {
        if (_uiState.value.passkeyBulkDeleteProgress != null) return
        val ids = _uiState.value.selectedPasskeyIds.toList()
        if (ids.isEmpty()) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    passkeyBulkDeleteProgress = 0 to ids.size,
                    statusBanner = null,
                    errorBanner = null
                )
            }
            val deletedIds = mutableListOf<Int>()
            try {
                VaultOrganization.bulkDeleteSequentially(
                    ids = ids,
                    deleteOne = { id ->
                        sessionManager.deletePasskey(id, refreshAfter = false)
                        deletedIds.add(id)
                    },
                    onProgress = { done, total ->
                        _uiState.update { it.copy(passkeyBulkDeleteProgress = done to total) }
                    }
                )
                runCatching { sessionManager.refreshPasskeys() }
                val noun = if (deletedIds.size == 1) "Passkey" else "Passkeys"
                _uiState.update {
                    it.copy(
                        passkeyBulkDeleteProgress = null,
                        isPasskeySelectionMode = false,
                        selectedPasskeyIds = emptySet(),
                        statusBanner = "Deleted ${deletedIds.size} $noun"
                    )
                }
            } catch (err: Throwable) {
                runCatching { sessionManager.refreshPasskeys() }
                _uiState.update {
                    val remaining = it.selectedPasskeyIds - deletedIds.toSet()
                    it.copy(
                        passkeyBulkDeleteProgress = null,
                        selectedPasskeyIds = remaining,
                        isPasskeySelectionMode = remaining.isNotEmpty(),
                        errorBanner = formatProtocolError(err)
                    )
                }
            }
        }
    }

    fun unlockWithBiometricCipher(cipher: Cipher) {
        val wrapped = preferences.value.biometricWrappedSecret
        if (wrapped == null) {
            _uiState.update { it.copy(errorBanner = "Biometric quick-unlock is not enrolled") }
            return
        }
        val masterPassword = runCatching {
            biometricManager.decryptWithAuthenticatedCipher(cipher, wrapped)
        }.getOrElse {
            _uiState.update {
                it.copy(errorBanner = "Biometric key invalidated. Please unlock with your master password.")
            }
            viewModelScope.launch {
                biometricManager.deleteKey()
                preferencesRepository.clearBiometricQuickUnlock()
            }
            return
        }
        unlock(masterPassword)
    }

    fun saveBiometricWrappedPassword(cipher: Cipher, masterPassword: String) {
        viewModelScope.launch {
            runCatching {
                val wrapped = biometricManager.encryptWithAuthenticatedCipher(cipher, masterPassword)
                preferencesRepository.saveBiometricWrappedSecret(wrapped)
            }.onSuccess {
                _uiState.update { it.copy(statusBanner = "Biometric unlock enabled") }
            }.onFailure { err ->
                _uiState.update { it.copy(errorBanner = err.message ?: "Failed to enroll biometric unlock") }
            }
        }
    }

    fun disableBiometricQuickUnlock() {
        viewModelScope.launch {
            biometricManager.deleteKey()
            preferencesRepository.clearBiometricQuickUnlock()
            _uiState.update { it.copy(statusBanner = "Biometric Quick-Unlock key wiped from Keystore") }
        }
    }

    fun lockVault() {
        viewModelScope.launch {
            sessionManager.lock()
            _uiState.update {
                it.copy(
                    statusBanner = "Vault locked"
                )
            }
        }
    }

    fun syncTimeNow() {
        runBusyAction("Syncing UTC clock...") {
            sessionManager.syncTime()
            _uiState.update { it.copy(statusBanner = "Clock synced to UTC") }
        }
    }

    fun openChangePasswordSheet() {
        _uiState.update { it.copy(changePasswordSheetOpen = true, securitySheetError = null) }
    }

    fun clearSecuritySheetError() {
        _uiState.update { it.copy(securitySheetError = null) }
    }

    fun closeChangePasswordSheet() {
        if (_uiState.value.isUpdatingSecurityCredential) return
        _uiState.update { it.copy(changePasswordSheetOpen = false, securitySheetError = null) }
    }

    fun changeMasterPassword(currentPassword: String, newPassword: String) {
        if (_uiState.value.isUpdatingSecurityCredential) return
        viewModelScope.launch {
            _uiState.update { it.copy(isUpdatingSecurityCredential = true, securitySheetError = null) }
            try {
                sessionManager.changeMasterPassword(currentPassword, newPassword)
                val hadBio = preferences.value.biometricEnabled
                if (hadBio) {
                    runCatching {
                        biometricManager.deleteKey()
                        preferencesRepository.clearBiometricQuickUnlock()
                    }
                }
                _uiState.update {
                    it.copy(
                        isUpdatingSecurityCredential = false,
                        changePasswordSheetOpen = false,
                        securitySheetError = null,
                        statusBanner = if (hadBio) {
                            "Master password updated • Re-enable biometrics on next unlock"
                        } else {
                            "Master password updated"
                        }
                    )
                }
            } catch (err: Throwable) {
                _uiState.update {
                    it.copy(
                        isUpdatingSecurityCredential = false,
                        securitySheetError = formatProtocolError(err)
                    )
                }
            }
        }
    }

    fun openFidoPinSheet() {
        if (sessionState.value.isUnlocked && sessionState.value.fidoStatus == null) {
            viewModelScope.launch { runCatching { sessionManager.refreshFidoStatus() } }
        }
        _uiState.update { it.copy(fidoPinSheetOpen = true, securitySheetError = null) }
    }

    fun closeFidoPinSheet() {
        if (_uiState.value.isUpdatingSecurityCredential) return
        _uiState.update { it.copy(fidoPinSheetOpen = false, securitySheetError = null) }
    }

    fun setFidoPin(
        currentPin: String? = null,
        newPin: String? = null,
        masterPassword: String? = null,
        maxRetries: Int? = null
    ) {
        if (_uiState.value.isUpdatingSecurityCredential) return
        val wasSet = sessionState.value.fidoStatus?.pinSet == true
        viewModelScope.launch {
            _uiState.update { it.copy(isUpdatingSecurityCredential = true, securitySheetError = null) }
            try {
                val updated = sessionManager.setFidoPin(
                    currentPin = currentPin,
                    newPin = newPin,
                    masterPassword = masterPassword,
                    maxRetries = maxRetries
                )
                val banner = when {
                    !masterPassword.isNullOrEmpty() -> "FIDO2 PIN reset. All Passkeys preserved."
                    newPin.isNullOrEmpty() && maxRetries != null -> "FIDO2 max attempts set to ${updated.maxRetries}"
                    wasSet -> "FIDO2 PIN updated"
                    else -> "FIDO2 PIN set"
                }
                _uiState.update {
                    it.copy(
                        isUpdatingSecurityCredential = false,
                        fidoPinSheetOpen = false,
                        securitySheetError = null,
                        statusBanner = banner
                    )
                }
            } catch (err: Throwable) {
                val msg = if (err is DongleProtocolException && err.statusCode == StatusCode.ERR_BAD_PASSWORD && !masterPassword.isNullOrEmpty()) {
                    if (err.retryAfterSec > 0) {
                        "Incorrect master password. Wait ${err.retryAfterSec}s before retrying."
                    } else {
                        "Incorrect master password."
                    }
                } else if (err is DongleProtocolException && err.statusCode == StatusCode.ERR_BAD_PASSWORD && err.retriesRemaining >= 0) {
                    if (err.retriesRemaining == 0) {
                        "FIDO2 PIN is blocked. Use Master Password recovery below (Passkeys are preserved)."
                    } else {
                        "Incorrect FIDO2 PIN (${err.retriesRemaining} tries remaining)."
                    }
                } else if (err is DongleProtocolException && err.statusCode == StatusCode.ERR_RATE_LIMITED) {
                    if (!masterPassword.isNullOrEmpty() && err.retryAfterSec > 0) {
                        "Rate limit active. Retry in ${err.retryAfterSec}s."
                    } else {
                        "FIDO2 PIN is blocked. Use Master Password recovery below (Passkeys are preserved)."
                    }
                } else {
                    formatProtocolError(err)
                }
                if (err is DongleProtocolException && err.retriesRemaining >= 0) {
                    viewModelScope.launch { runCatching { sessionManager.refreshFidoStatus() } }
                }
                _uiState.update {
                    it.copy(
                        isUpdatingSecurityCredential = false,
                        securitySheetError = msg
                    )
                }
            }
        }
    }

    fun updateSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
    }

    fun toggle2faFilter() {
        _uiState.update { it.copy(filterOnly2fa = !it.filterOnly2fa) }
    }

    fun openEntryDetail(summary: VaultEntrySummary) {
        val currentTotp = totpCache.getValid(summary.id)
        _uiState.update {
            it.copy(
                isLoadingDetail = true,
                selectedEntryDetail = null,
                liveTotp = currentTotp,
                errorBanner = null
            )
        }
        viewModelScope.launch {
            runCatching { sessionManager.getEntryDetail(summary.id) }
                .onSuccess { detail ->
                    _uiState.update {
                        it.copy(
                            isLoadingDetail = false,
                            selectedEntryDetail = detail,
                            liveTotp = totpCache.getValid(detail.id)
                        )
                    }
                    if (detail.hasTotp && totpCache.needsRefresh(detail.id)) {
                        fetchAndCacheTotp(detail.id)
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            isLoadingDetail = false,
                            errorBanner = formatProtocolError(err)
                        )
                    }
                }
        }
    }

    fun closeEntryDetail() {
        _uiState.update { it.copy(selectedEntryDetail = null, liveTotp = null) }
    }

    fun copyEntryPassword(entry: VaultEntrySummary) {
        viewModelScope.launch {
            _uiState.update { it.copy(copyingEntryId = entry.id, errorBanner = null) }
            runCatching { sessionManager.getEntryDetail(entry.id) }
                .onSuccess { detail ->
                    clipboardHelper.copySensitive("Password", detail.pass)
                    sessionManager.resetAutoLockTimer()
                }
                .onFailure { err ->
                    _uiState.update { it.copy(errorBanner = formatProtocolError(err)) }
                }
            _uiState.update { it.copy(copyingEntryId = null) }
        }
    }

    fun copyEntryTotp(entryId: Int) {
        val valid = totpCache.getValid(entryId)
        if (valid != null) {
            clipboardHelper.copySensitive("2FA Code", valid.code)
            sessionManager.resetAutoLockTimer()
            return
        }
        recalculateTotpSnapshot()
        viewModelScope.launch {
            val fresh = fetchAndCacheTotp(entryId)
            if (fresh != null && fresh.remainingSec > 0) {
                clipboardHelper.copySensitive("2FA Code", fresh.code)
                sessionManager.resetAutoLockTimer()
            } else if (sessionState.value.isUnlocked) {
                _uiState.update { it.copy(errorBanner = "Could not refresh 2FA code from dongle.") }
            }
        }
    }

    private suspend fun fetchAndCacheTotp(entryId: Int, resetIdleTimer: Boolean = true): TotpResponse? {
        val fetchStartMs = SystemClock.elapsedRealtime()
        val fetched = runCatching { sessionManager.getTotp(entryId, resetIdleTimer = resetIdleTimer) }.getOrNull() ?: return null
        totpCache.put(entryId, fetched, fetchStartMs)
        recalculateTotpSnapshot()
        return totpCache.getValid(entryId)
    }

    private fun recalculateTotpSnapshot() {
        val activeIds = sessionState.value.entries.filter { it.hasTotp }.map { it.id }.toSet()
        val snapshot = totpCache.activeSnapshot(activeIds)
        _uiState.update { state ->
            val detailId = state.selectedEntryDetail?.id
            state.copy(
                totpByEntryId = snapshot,
                liveTotp = if (detailId != null) snapshot[detailId] else null
            )
        }
    }

    private fun startCardTotpLoop() {
        if (cardTotpLoopJob?.isActive == true) return
        cardTotpLoopJob = viewModelScope.launch {
            while (isActive && isUiActive && sessionState.value.isUnlocked) {
                val totpEntries = sessionState.value.entries.filter { it.hasTotp }
                if (totpEntries.isEmpty()) break

                recalculateTotpSnapshot()
                val nowMs = SystemClock.elapsedRealtime()
                val needsFetch = totpEntries.filter { entry -> totpCache.needsRefresh(entry.id, nowMs) }

                for (entry in needsFetch) {
                    if (!isActive || !isUiActive || !sessionState.value.isUnlocked) break
                    val refreshed = fetchAndCacheTotp(entry.id, resetIdleTimer = false)
                    if (refreshed == null && !sessionState.value.timeSynced) {
                        break
                    }
                }

                delay(500L)
                if (!isActive || !isUiActive || !sessionState.value.isUnlocked) break
                recalculateTotpSnapshot()
            }
        }
    }

    fun triggerAutoType(entryId: Int, mode: AutoTypeMode, requireTouch: Boolean) {
        val winAlt = preferences.value.winAltAutoType
        if (mode == AutoTypeMode.TOTP_ONLY) {
            recalculateTotpSnapshot()
            if (totpCache.needsRefresh(entryId)) {
                viewModelScope.launch { fetchAndCacheTotp(entryId) }
            }
        }
        viewModelScope.launch {
            _uiState.update { it.copy(errorBanner = null, statusBanner = null) }
            try {
                runCatching { sessionManager.autoType(entryId, mode, requireTouch, winAltMode = winAlt) }
                    .onSuccess {
                        _uiState.update {
                            it.copy(statusBanner = "Auto-Type done (${mode.label})")
                        }
                    }
                    .onFailure { err ->
                        _uiState.update { it.copy(errorBanner = formatProtocolError(err)) }
                    }
            } finally {
                if (!isUiActive &&
                    !awaitingSystemPicker &&
                    !sessionState.value.waitingForBootTouch &&
                    preferencesRepository.preferences.first().disconnectUsbInBackground
                ) {
                    sessionManager.disconnectUsbIfActiveForChromePasskeys()
                }
            }
        }
    }

    fun copySensitive(label: String, value: String) {
        clipboardHelper.copySensitive(label, value)
        sessionManager.resetAutoLockTimer()
    }

    fun openAddEntryEditor() {
        _uiState.update { it.copy(editorOpen = true, editingEntry = null) }
    }

    fun openEditEntryEditor(detail: VaultEntryDetail) {
        _uiState.update { it.copy(editorOpen = true, editingEntry = detail) }
    }

    fun closeEditor() {
        _uiState.update { it.copy(editorOpen = false, editingEntry = null) }
    }

    fun saveEntry(request: UpsertEntryRequest) {
        if (_uiState.value.isSavingEntry) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isSavingEntry = true,
                    statusBanner = null,
                    errorBanner = null
                )
            }
            try {
                val savedId = sessionManager.upsertEntry(request)
                request.tag?.takeIf { it.isNotBlank() }?.let { tag ->
                    preferencesRepository.registerSuggestedTags(listOf(tag))
                }
                _uiState.update {
                    it.copy(
                        isSavingEntry = false,
                        editorOpen = false,
                        editingEntry = null,
                        statusBanner = if (request.id == 0) "Entry added to vault" else "Entry updated"
                    )
                }
                if (_uiState.value.selectedEntryDetail?.id == savedId) {
                    val updated = sessionState.value.entries.firstOrNull { it.id == savedId }
                    if (updated != null) {
                        openEntryDetail(updated)
                    }
                }
            } catch (err: Throwable) {
                _uiState.update {
                    it.copy(
                        isSavingEntry = false,
                        errorBanner = formatProtocolError(err)
                    )
                }
            }
        }
    }

    fun deleteEntry(id: Int) {
        runBusyAction("Deleting entry...") {
            sessionManager.deleteEntry(id)
            preferencesRepository.removeMetadataForIds(listOf(id))
            closeEntryDetail()
            _uiState.update { state ->
                val remaining = state.selectedEntryIds - id
                state.copy(
                    selectedEntryIds = remaining,
                    isSelectionMode = remaining.isNotEmpty() && state.isSelectionMode,
                    statusBanner = "Entry deleted"
                )
            }
        }
    }

    fun setTagFilter(tag: String?) {
        _uiState.update { state ->
            val same = state.selectedTagFilter != null && tag != null &&
                state.selectedTagFilter.equals(tag, ignoreCase = true)
            state.copy(selectedTagFilter = if (same) null else tag)
        }
    }

    fun enterSelectionMode(entryId: Int) {
        _uiState.update {
            it.copy(
                isSelectionMode = true,
                selectedEntryIds = setOf(entryId),
                selectedEntryDetail = null,
                liveTotp = null
            )
        }
    }

    fun toggleEntrySelection(entryId: Int) {
        _uiState.update { state ->
            val updated = if (entryId in state.selectedEntryIds) {
                state.selectedEntryIds - entryId
            } else {
                state.selectedEntryIds + entryId
            }
            state.copy(
                selectedEntryIds = updated,
                isSelectionMode = updated.isNotEmpty()
            )
        }
    }

    fun toggleSelectAll(visibleIds: List<Int>) {
        if (visibleIds.isEmpty()) return
        _uiState.update { state ->
            val allSelected = visibleIds.all { it in state.selectedEntryIds }
            val updated = if (allSelected) {
                state.selectedEntryIds - visibleIds.toSet()
            } else {
                state.selectedEntryIds + visibleIds
            }
            state.copy(
                isSelectionMode = true,
                selectedEntryIds = updated
            )
        }
    }

    fun exitSelectionMode() {
        if (_uiState.value.bulkDeleteProgress != null) return
        _uiState.update {
            it.copy(
                isSelectionMode = false,
                selectedEntryIds = emptySet(),
                tagSheetOpen = false
            )
        }
    }

    fun togglePinSelected() {
        val ids = _uiState.value.selectedEntryIds.toList()
        if (ids.isEmpty()) return
        val shouldPin = !ids.all { id -> sessionState.value.entries.firstOrNull { it.id == id }?.pinned == true }
        updateSelectedEntriesMetadata(
            ids = ids,
            actionLabel = if (shouldPin) "Pinning" else "Unpinning",
            doneMessage = { count ->
                val noun = if (count == 1) "entry" else "entries"
                if (shouldPin) "Pinned $count $noun (encrypted on dongle)" else "Unpinned $count $noun"
            },
            transform = { detail ->
                UpsertEntryRequest(
                    id = detail.id,
                    title = detail.title,
                    user = detail.user,
                    pass = detail.pass,
                    domain = detail.domain,
                    pkg = detail.pkg,
                    tag = detail.tag,
                    pinned = shouldPin,
                    totpSecret = null
                )
            }
        )
    }

    fun openTagSheet() {
        if (_uiState.value.selectedEntryIds.isEmpty()) return
        _uiState.update { it.copy(tagSheetOpen = true) }
    }

    fun closeTagSheet() {
        _uiState.update { it.copy(tagSheetOpen = false) }
    }

    fun createAndAssignTag(rawName: String): Boolean {
        val clean = VaultOrganization.normalizeTagName(rawName)
        if (clean.isEmpty()) return false
        val known = (preferences.value.customTags + sessionState.value.entries.map { it.tag })
            .filter { it.isNotBlank() }
        if (known.any { it.equals(clean, ignoreCase = true) }) {
            return false
        }
        val ids = _uiState.value.selectedEntryIds.toList()
        viewModelScope.launch {
            preferencesRepository.registerSuggestedTags(listOf(clean))
        }
        if (ids.isEmpty()) {
            _uiState.update { it.copy(statusBanner = "Created tag $clean") }
            return true
        }
        assignTagToSelected(clean)
        return true
    }

    fun deleteCustomTag(tagName: String) {
        viewModelScope.launch {
            preferencesRepository.deleteCustomTag(tagName)
            val affectedIds = sessionState.value.entries
                .filter { it.tag.equals(tagName, ignoreCase = true) }
                .map { it.id }
            if (affectedIds.isNotEmpty() && sessionState.value.isUnlocked) {
                updateSelectedEntriesMetadata(
                    ids = affectedIds,
                    actionLabel = "Removing tag",
                    doneMessage = { "Deleted tag $tagName from vault" },
                    transform = { detail ->
                        UpsertEntryRequest(
                            id = detail.id,
                            title = detail.title,
                            user = detail.user,
                            pass = detail.pass,
                            domain = detail.domain,
                            pkg = detail.pkg,
                            tag = "",
                            pinned = detail.pinned,
                            totpSecret = null
                        )
                    }
                )
            } else {
                _uiState.update { state ->
                    val clearFilter = state.selectedTagFilter?.equals(tagName, ignoreCase = true) == true
                    state.copy(
                        selectedTagFilter = if (clearFilter) null else state.selectedTagFilter,
                        statusBanner = "Deleted tag $tagName"
                    )
                }
            }
        }
    }

    fun assignTagToSelected(tag: String?) {
        val ids = _uiState.value.selectedEntryIds.toList()
        if (ids.isEmpty()) return
        val normalized = tag?.let { VaultOrganization.normalizeTagName(it) }.orEmpty()
        updateSelectedEntriesMetadata(
            ids = ids,
            actionLabel = "Updating tag",
            doneMessage = { count ->
                val noun = if (count == 1) "entry" else "entries"
                if (normalized.isEmpty()) "Cleared tag on $count $noun" else "Tagged $count $noun as $normalized"
            },
            transform = { detail ->
                UpsertEntryRequest(
                    id = detail.id,
                    title = detail.title,
                    user = detail.user,
                    pass = detail.pass,
                    domain = detail.domain,
                    pkg = detail.pkg,
                    tag = normalized,
                    pinned = detail.pinned,
                    totpSecret = null
                )
            }
        )
    }

    private fun updateSelectedEntriesMetadata(
        ids: List<Int>,
        actionLabel: String,
        doneMessage: (Int) -> String,
        transform: (VaultEntryDetail) -> UpsertEntryRequest
    ) {
        if (_uiState.value.isBusy) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    tagSheetOpen = false,
                    statusBanner = "$actionLabel (${ids.size})...",
                    errorBanner = null
                )
            }
            var updatedCount = 0
            try {
                for (id in ids) {
                    val detail = sessionManager.getEntryDetail(id)
                    sessionManager.upsertEntry(transform(detail))
                    updatedCount++
                }
                val activeTags = VaultOrganization.activeTagsFromEntries(
                    sessionState.value.entries,
                    preferences.value.customTags
                )
                _uiState.update { state ->
                    state.copy(
                        isBusy = false,
                        isSelectionMode = false,
                        selectedEntryIds = emptySet(),
                        selectedTagFilter = state.selectedTagFilter?.takeIf { sel ->
                            activeTags.any { it.equals(sel, ignoreCase = true) }
                        },
                        statusBanner = doneMessage(updatedCount)
                    )
                }
            } catch (err: Throwable) {
                runCatching { sessionManager.refreshEntries() }
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        errorBanner = formatProtocolError(err)
                    )
                }
            }
        }
    }

    fun bulkDeleteSelected() {
        if (_uiState.value.bulkDeleteProgress != null) return
        val ids = _uiState.value.selectedEntryIds.toList()
        if (ids.isEmpty()) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    bulkDeleteProgress = 0 to ids.size,
                    statusBanner = null,
                    errorBanner = null
                )
            }
            val deletedIds = mutableListOf<Int>()
            try {
                VaultOrganization.bulkDeleteSequentially(
                    ids = ids,
                    deleteOne = { id ->
                        sessionManager.deleteEntry(id, refreshAfter = false)
                        deletedIds.add(id)
                    },
                    onProgress = { done, total ->
                        _uiState.update { it.copy(bulkDeleteProgress = done to total) }
                    }
                )
                if (deletedIds.isNotEmpty()) {
                    preferencesRepository.removeMetadataForIds(deletedIds)
                }
                val refreshed = runCatching { sessionManager.refreshEntries() }
                    .getOrDefault(sessionState.value.entries.filterNot { it.id in deletedIds })
                val activeTags = VaultOrganization.activeTagsFromEntries(
                    refreshed,
                    preferences.value.customTags
                )
                val noun = if (deletedIds.size == 1) "entry" else "entries"
                _uiState.update { state ->
                    state.copy(
                        bulkDeleteProgress = null,
                        isSelectionMode = false,
                        selectedEntryIds = emptySet(),
                        selectedTagFilter = state.selectedTagFilter?.takeIf { sel ->
                            activeTags.any { it.equals(sel, ignoreCase = true) }
                        },
                        statusBanner = "Deleted ${deletedIds.size} $noun"
                    )
                }
            } catch (err: Throwable) {
                if (deletedIds.isNotEmpty()) {
                    preferencesRepository.removeMetadataForIds(deletedIds)
                    runCatching { sessionManager.refreshEntries() }
                }
                _uiState.update {
                    it.copy(
                        bulkDeleteProgress = null,
                        selectedEntryIds = it.selectedEntryIds - deletedIds.toSet(),
                        isSelectionMode = (it.selectedEntryIds - deletedIds.toSet()).isNotEmpty(),
                        errorBanner = formatProtocolError(err)
                    )
                }
            }
        }
    }

    fun prepareEncryptedExport(onReadyToSaveFile: () -> Unit) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    backupState = BackupTransferState(
                        inProgress = true,
                        isImport = false,
                        progress = 0f,
                        statusText = "Exporting encrypted vault chunks from ESP32-S3..."
                    ),
                    errorBanner = null
                )
            }
            runCatching {
                sessionManager.exportEncryptedVault { progress ->
                    _uiState.update {
                        it.copy(backupState = it.backupState.copy(progress = progress))
                    }
                }
            }.onSuccess { (bytes, sha256) ->
                if (!sessionState.value.isUnlocked) {
                    CryptoPrimitives.zeroize(bytes)
                    _uiState.update { it.copy(backupState = BackupTransferState(inProgress = false)) }
                    return@onSuccess
                }
                _uiState.update {
                    it.copy(
                        pendingExportBytes = bytes,
                        backupState = BackupTransferState(
                            inProgress = false,
                            isImport = false,
                            progress = 1f,
                            statusText = "Verified ${bytes.size} bytes • Choose destination file",
                            lastVerifiedSha256 = sha256
                        )
                    )
                }
                onReadyToSaveFile()
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        backupState = BackupTransferState(inProgress = false),
                        errorBanner = formatProtocolError(err)
                    )
                }
            }
        }
    }

    fun clearPendingExport(cancelledByUser: Boolean = false) {
        var previous: ByteArray? = null
        _uiState.update { state ->
            previous = state.pendingExportBytes
            val isStaleExportPrompt = !state.backupState.inProgress &&
                !state.backupState.isImport &&
                state.backupState.statusText?.contains("Choose destination file") == true
            val nextBackupState = when {
                cancelledByUser -> BackupTransferState(
                    inProgress = false,
                    isImport = false,
                    progress = 0f,
                    statusText = "Export cancelled",
                    lastVerifiedSha256 = null
                )
                isStaleExportPrompt -> BackupTransferState(inProgress = false)
                else -> state.backupState
            }
            if (state.pendingExportBytes != null || nextBackupState != state.backupState) {
                state.copy(
                    pendingExportBytes = null,
                    backupState = nextBackupState
                )
            } else {
                state
            }
        }
        CryptoPrimitives.zeroize(previous)
    }

    fun writePendingExportToUri(uri: Uri) {
        var bytes: ByteArray? = null
        _uiState.update { state ->
            bytes = state.pendingExportBytes
            state.copy(pendingExportBytes = null)
        }
        val payload = bytes ?: return
        viewModelScope.launch {
            try {
                runCatching {
                    withContext(Dispatchers.IO) {
                        app.contentResolver.openOutputStream(uri)?.use { stream ->
                            stream.write(payload)
                            stream.flush()
                        } ?: error("Unable to open output stream")
                    }
                }.onSuccess {
                    _uiState.update {
                        it.copy(
                            statusBanner = "Encrypted backup saved (${payload.size} bytes) • Ready to clone to Unit 2"
                        )
                    }
                }.onFailure { err ->
                    _uiState.update {
                        it.copy(
                            errorBanner = err.message ?: "Failed to save backup file"
                        )
                    }
                }
            } finally {
                CryptoPrimitives.zeroize(payload)
            }
        }
    }

    fun importEncryptedBackupFromUri(uri: Uri) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    backupState = BackupTransferState(
                        inProgress = true,
                        isImport = true,
                        progress = 0f,
                        statusText = "Reading encrypted backup file..."
                    ),
                    errorBanner = null
                )
            }
            runCatching {
                val blob = withContext(Dispatchers.IO) {
                    app.contentResolver.openInputStream(uri)?.use { readBoundedBackupBytes(it) }
                        ?: error("Unable to read selected backup file")
                }
                _uiState.update {
                    it.copy(
                        backupState = it.backupState.copy(
                            statusText = "Streaming ${blob.size} encrypted bytes to ESP32-S3..."
                        )
                    )
                }
                sessionManager.importEncryptedVault(blob) { progress ->
                    _uiState.update {
                        it.copy(backupState = it.backupState.copy(progress = progress))
                    }
                }
            }.onSuccess { sha256 ->
                _uiState.update {
                    it.copy(
                        backupState = BackupTransferState(
                            inProgress = false,
                            isImport = true,
                            progress = 1f,
                            statusText = "SHA-256 verified & atomic vault swap complete",
                            lastVerifiedSha256 = sha256
                        ),
                        statusBanner = "Encrypted vault imported onto dongle"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        backupState = BackupTransferState(inProgress = false),
                        errorBanner = formatProtocolError(err)
                    )
                }
            }
        }
    }

    fun setAutoLockMinutes(minutes: Int) {
        viewModelScope.launch {
            preferencesRepository.setAutoLockMinutes(minutes)
            sessionManager.resetAutoLockTimer()
        }
    }

    fun setRequireTouchForAutoType(requireTouch: Boolean) {
        viewModelScope.launch {
            preferencesRepository.setRequireTouchForAutoType(requireTouch)
        }
    }

    fun setDisconnectUsbInBackground(enabled: Boolean) {
        viewModelScope.launch {
            preferencesRepository.setDisconnectUsbInBackground(enabled)
        }
    }

    fun setWinAltAutoType(enabled: Boolean) {
        viewModelScope.launch {
            preferencesRepository.setWinAltAutoType(enabled)
        }
    }

    fun setThemeMode(mode: ThemeMode) {
        viewModelScope.launch {
            preferencesRepository.setThemeMode(mode)
        }
    }

    fun generateSecurePassword(length: Int = 20): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%^&*-_=+"
        val rng = SecureRandom()
        return buildString(length) {
            repeat(length) {
                append(alphabet[rng.nextInt(alphabet.length)])
            }
        }
    }

    private fun runBusyAction(loadingHint: String, block: suspend () -> Unit) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(isBusy = true, statusBanner = loadingHint, errorBanner = null)
            }
            runCatching { block() }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            statusBanner = null,
                            errorBanner = formatProtocolError(err)
                        )
                    }
                }
            _uiState.update { it.copy(isBusy = false) }
        }
    }

    private fun formatProtocolError(error: Throwable): String {
        return when (error) {
            is SessionDesyncException -> {
                error.message ?: "Session encryption lost sync. Please reconnect to your dongle."
            }
            is DongleProtocolException -> {
                when (error.statusCode) {
                    StatusCode.ERR_BAD_PASSWORD -> {
                        if (error.retryAfterSec > 0) {
                            "Incorrect master password. Hardware rate limit active (${error.retryAfterSec}s)."
                        } else {
                            "Incorrect master password."
                        }
                    }
                    StatusCode.ERR_RATE_LIMITED -> {
                        "Hardware brute-force lockout active. Retry in ${error.retryAfterSec}s."
                    }
                    else -> error.message ?: error.statusCode.defaultMessage
                }
            }
            else -> error.message ?: "Unexpected communication error"
        }
    }

    override fun onCleared() {
        stopBleScan()
        entryLoadJob?.cancel()
        cardTotpLoopJob?.cancel()
        clearPendingExport()
        super.onCleared()
    }
}
