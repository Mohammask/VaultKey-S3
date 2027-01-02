package com.vaultkey.s3.ui

import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BluetoothConnected
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.outlined.Bluetooth
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaultkey.s3.R
import com.vaultkey.s3.ui.theme.VaultKeyTheme
import com.vaultkey.s3.data.ThemeMode
import com.vaultkey.s3.ui.components.ChangeMasterPasswordSheet
import com.vaultkey.s3.ui.components.ClipboardClearBanner
import com.vaultkey.s3.ui.components.ConnectionStatusBadge
import com.vaultkey.s3.ui.components.FidoPinSheet
import com.vaultkey.s3.ui.screens.ConnectScreen
import com.vaultkey.s3.ui.screens.EntryEditorSheet
import com.vaultkey.s3.ui.screens.PasskeysScreen
import com.vaultkey.s3.ui.screens.SettingsBackupScreen
import com.vaultkey.s3.ui.screens.UnlockScreen
import com.vaultkey.s3.ui.screens.VaultScreen
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultKeyApp(
    viewModel: VaultViewModel,
    hostActivity: FragmentActivity
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val session by viewModel.sessionState.collectAsStateWithLifecycle()
    val preferences by viewModel.preferences.collectAsStateWithLifecycle()
    val clipboardCountdown by viewModel.clipboardCountdown.collectAsStateWithLifecycle()

    val darkTheme = when (preferences.themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }

    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    // Pause background TOTP fetches when app isn't visible; refresh Autofill/USB on resume
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> viewModel.setUiActive(true)
                Lifecycle.Event.ON_STOP -> viewModel.setUiActive(false)
                Lifecycle.Event.ON_RESUME -> {
                    viewModel.clipboardHelper.onAppForeground()
                    viewModel.onAppForeground()
                    viewModel.refreshAutofillStatus()
                    viewModel.refreshUsbDevice()
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val exportDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        viewModel.clearSystemPickerFlag()
        if (uri != null) {
            viewModel.writePendingExportToUri(uri)
        } else {
            viewModel.clearPendingExport(cancelledByUser = true)
        }
    }

    val importDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        viewModel.clearSystemPickerFlag()
        if (uri != null) {
            viewModel.importEncryptedBackupFromUri(uri)
        }
    }

    fun launchBiometricUnlockPrompt() {
        val wrapped = preferences.biometricWrappedSecret ?: return
        val cipher = runCatching {
            viewModel.biometricManager.createDecryptCipher(wrapped.ivBase64)
        }.getOrElse {
            viewModel.disableBiometricQuickUnlock()
            return
        }
        viewModel.biometricManager.authenticateForCipher(
            activity = hostActivity,
            cipher = cipher,
            title = context.getString(R.string.biometric_prompt_title),
            subtitle = context.getString(R.string.biometric_prompt_subtitle),
            negativeButtonText = context.getString(R.string.biometric_prompt_negative),
            onSuccess = { authedCipher ->
                viewModel.unlockWithBiometricCipher(authedCipher)
            },
            onError = { /* User falls back to master password */ }
        )
    }

    fun launchBiometricEnrollmentPrompt(masterPassword: String) {
        val cipher = runCatching { viewModel.biometricManager.createEncryptCipher() }.getOrNull() ?: return
        viewModel.biometricManager.authenticateForCipher(
            activity = hostActivity,
            cipher = cipher,
            title = "Enable Biometric Unlock",
            subtitle = "Confirm biometrics to protect your unlock key in Android Keystore",
            negativeButtonText = "Skip",
            onSuccess = { authedCipher ->
                viewModel.saveBiometricWrappedPassword(authedCipher, masterPassword)
            },
            onError = { /* User skipped enrollment */ }
        )
    }

    fun openAndroidAutofillSettings(isAlreadyEnabled: Boolean) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val candidates = if (isAlreadyEnabled) {
            // Android treats ACTION_REQUEST_SET_AUTOFILL_SERVICE with our own package as a silent
            // no-op when already active, so open the system Autofill picker/settings directly.
            listOf(
                Intent().setComponent(
                    ComponentName("com.android.settings", "com.android.settings.Settings\$AutofillPickerActivity")
                ),
                Intent(Settings.ACTION_INPUT_METHOD_SETTINGS),
                Intent(Settings.ACTION_SETTINGS)
            )
        } else {
            listOf(
                Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                    data = Uri.parse("package:${context.packageName}")
                },
                Intent(Settings.ACTION_INPUT_METHOD_SETTINGS),
                Intent(Settings.ACTION_SETTINGS)
            )
        }
        for (intent in candidates) {
            if (runCatching { context.startActivity(intent) }.isSuccess) {
                return
            }
        }
    }

    VaultKeyTheme(darkTheme = darkTheme) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useNavigationRail = maxWidth >= 600.dp

            Scaffold(
                contentWindowInsets = WindowInsets.safeDrawing,
                topBar = {
                    Column {
                        TopAppBar(
                            title = {
                                Text(
                                    text = "VaultKey-S3",
                                    style = MaterialTheme.typography.titleLarge,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
                            actions = {
                                ConnectionStatusBadge(
                                    session = session,
                                    modifier = Modifier.padding(end = 12.dp)
                                )
                            },
                            colors = TopAppBarDefaults.topAppBarColors(
                                containerColor = MaterialTheme.colorScheme.background,
                                titleContentColor = MaterialTheme.colorScheme.onBackground
                            )
                        )
                        HorizontalDivider(
                            color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f)
                        )
                    }
                },
                bottomBar = {
                    if (!useNavigationRail) {
                        Column {
                            HorizontalDivider(
                                color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f)
                            )
                            NavigationBar(
                                containerColor = MaterialTheme.colorScheme.surface,
                                tonalElevation = 0.dp
                            ) {
                                AppTab.entries.forEach { tab ->
                                    val selected = uiState.selectedTab == tab
                                    NavigationBarItem(
                                        selected = selected,
                                        onClick = { viewModel.selectTab(tab) },
                                        icon = { TabIcon(tab = tab, selected = selected) },
                                        label = {
                                            Text(
                                                text = tab.label,
                                                maxLines = 1,
                                                softWrap = false,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        },
                                        modifier = Modifier.testTag("nav_tab_${tab.name.lowercase()}")
                                    )
                                }
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (useNavigationRail) {
                        NavigationRail(
                            containerColor = MaterialTheme.colorScheme.surface
                        ) {
                            AppTab.entries.forEach { tab ->
                                val selected = uiState.selectedTab == tab
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { viewModel.selectTab(tab) },
                                    icon = { TabIcon(tab = tab, selected = selected) },
                                    label = {
                                        Text(
                                            text = tab.label,
                                            maxLines = 1,
                                            softWrap = false,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    modifier = Modifier.testTag("rail_tab_${tab.name.lowercase()}")
                                )
                            }
                        }
                    }

                    Column(modifier = Modifier.weight(1f)) {
                        ClipboardClearBanner(
                            countdown = clipboardCountdown,
                            onClearNow = { viewModel.clipboardHelper.clearNow() }
                        )

                        AnimatedVisibility(visible = uiState.errorBanner != null || uiState.statusBanner != null) {
                            val isError = uiState.errorBanner != null
                            val message = uiState.errorBanner ?: uiState.statusBanner.orEmpty()
                            val bg = if (isError) {
                                MaterialTheme.colorScheme.errorContainer
                            } else {
                                MaterialTheme.colorScheme.primaryContainer
                            }
                            val fg = if (isError) {
                                MaterialTheme.colorScheme.onErrorContainer
                            } else {
                                MaterialTheme.colorScheme.onPrimaryContainer
                            }
                            val borderColor = if (isError) {
                                MaterialTheme.colorScheme.error.copy(alpha = 0.4f)
                            } else {
                                MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)
                            }
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 6.dp)
                                    .border(1.dp, borderColor, RoundedCornerShape(12.dp))
                                    .testTag(if (isError) "error_banner" else "status_banner"),
                                shape = RoundedCornerShape(12.dp),
                                color = bg
                            ) {
                                Row(
                                    modifier = Modifier.padding(start = 12.dp, end = 2.dp, top = 2.dp, bottom = 2.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = message,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = fg,
                                        maxLines = 3,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier
                                            .weight(1f)
                                            .padding(vertical = 8.dp)
                                    )
                                    IconButton(
                                        onClick = { viewModel.dismissMessages() },
                                        modifier = Modifier.size(48.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Close,
                                            contentDescription = "Dismiss message",
                                            tint = fg,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    }
                                }
                            }
                        }

                        when (uiState.selectedTab) {
                            AppTab.CONNECT -> {
                                ConnectScreen(
                                    session = session,
                                    isScanningBle = uiState.isScanningBle,
                                    showAllBleDevices = uiState.showAllBleDevices,
                                    discoveredDevices = uiState.discoveredBleDevices,
                                    detectedUsbDevice = uiState.detectedUsbDevice,
                                    isBusy = uiState.isBusy,
                                    onToggleShowAllBle = { viewModel.setShowAllBleDevices(it) },
                                    onStartBleScan = { viewModel.startBleScan() },
                                    onStopBleScan = { viewModel.stopBleScan() },
                                    onConnectBle = { viewModel.connectBle(it) },
                                    onRefreshUsb = { viewModel.refreshUsbDevice() },
                                    onConnectUsb = { viewModel.connectUsb() },
                                    onConnectDebugMock = { viewModel.connectDebugMock(it) },
                                    onDisconnect = { viewModel.disconnect() },
                                    onGoToVault = { viewModel.selectTab(AppTab.VAULT) },
                                    modifier = Modifier.weight(1f)
                                )
                            }

                            AppTab.VAULT -> {
                                when {
                                    !session.isConnected -> {
                                        ConnectScreen(
                                            session = session,
                                            isScanningBle = uiState.isScanningBle,
                                            showAllBleDevices = uiState.showAllBleDevices,
                                            discoveredDevices = uiState.discoveredBleDevices,
                                            detectedUsbDevice = uiState.detectedUsbDevice,
                                            isBusy = uiState.isBusy,
                                            onToggleShowAllBle = { viewModel.setShowAllBleDevices(it) },
                                            onStartBleScan = { viewModel.startBleScan() },
                                            onStopBleScan = { viewModel.stopBleScan() },
                                            onConnectBle = { viewModel.connectBle(it) },
                                            onRefreshUsb = { viewModel.refreshUsbDevice() },
                                            onConnectUsb = { viewModel.connectUsb() },
                                            onConnectDebugMock = { viewModel.connectDebugMock(it) },
                                            onDisconnect = { viewModel.disconnect() },
                                            onGoToVault = { viewModel.selectTab(AppTab.VAULT) },
                                            modifier = Modifier.weight(1f)
                                        )
                                    }

                                    !session.isUnlocked -> {
                                        UnlockScreen(
                                            session = session,
                                            isBusy = uiState.isBusy,
                                            biometricEnrolled = preferences.biometricEnabled,
                                            canUseBiometrics = uiState.canUseBiometrics,
                                            onInitVault = { viewModel.initVault(it) },
                                            onUnlock = { password, enrollBiometric ->
                                                viewModel.unlock(password) {
                                                    if (enrollBiometric && uiState.canUseBiometrics) {
                                                        launchBiometricEnrollmentPrompt(password)
                                                    }
                                                }
                                            },
                                            onBiometricUnlockClick = { launchBiometricUnlockPrompt() },
                                            onDisconnect = { viewModel.disconnect() },
                                            modifier = Modifier.weight(1f)
                                        )
                                    }

                                    else -> {
                                        VaultScreen(
                                            session = session,
                                            searchQuery = uiState.searchQuery,
                                            filterOnly2fa = uiState.filterOnly2fa,
                                            selectedTagFilter = uiState.selectedTagFilter,
                                            customTags = preferences.customTags,
                                            isSelectionMode = uiState.isSelectionMode,
                                            selectedEntryIds = uiState.selectedEntryIds,
                                            bulkDeleteProgress = uiState.bulkDeleteProgress,
                                            tagSheetOpen = uiState.tagSheetOpen,
                                            totpByEntryId = uiState.totpByEntryId,
                                            copyingEntryId = uiState.copyingEntryId,
                                            selectedDetail = uiState.selectedEntryDetail,
                                            liveTotp = uiState.liveTotp,
                                            isLoadingDetail = uiState.isLoadingDetail,
                                            requireTouchDefault = preferences.requireTouchForAutoType,
                                            winAltAutoType = preferences.winAltAutoType,
                                            onToggleWinAltAutoType = {
                                                viewModel.setWinAltAutoType(!preferences.winAltAutoType)
                                            },
                                            onSearchChange = { viewModel.updateSearchQuery(it) },
                                            onToggle2faFilter = { viewModel.toggle2faFilter() },
                                            onTagFilterSelect = { viewModel.setTagFilter(it) },
                                            onEntryClick = { viewModel.openEntryDetail(it) },
                                            onEntryLongPress = { viewModel.enterSelectionMode(it.id) },
                                            onToggleEntrySelection = { viewModel.toggleEntrySelection(it.id) },
                                            onToggleSelectAll = { viewModel.toggleSelectAll(it) },
                                            onExitSelectionMode = { viewModel.exitSelectionMode() },
                                            onPinSelected = { viewModel.togglePinSelected() },
                                            onOpenTagSheet = { viewModel.openTagSheet() },
                                            onDismissTagSheet = { viewModel.closeTagSheet() },
                                            onCreateAndAssignTag = { viewModel.createAndAssignTag(it) },
                                            onDeleteCustomTag = { viewModel.deleteCustomTag(it) },
                                            onAssignTag = { viewModel.assignTagToSelected(it) },
                                            onBulkDeleteConfirm = { viewModel.bulkDeleteSelected() },
                                            onCloseDetail = { viewModel.closeEntryDetail() },
                                            onAddEntryClick = { viewModel.openAddEntryEditor() },
                                            onEditEntryClick = { viewModel.openEditEntryEditor(it) },
                                            onDeleteEntry = { viewModel.deleteEntry(it) },
                                            onCopyEntryPassword = { viewModel.copyEntryPassword(it) },
                                            onCopyEntryTotp = { id -> viewModel.copyEntryTotp(id) },
                                            onCopySensitive = { label, value -> viewModel.copySensitive(label, value) },
                                            onTriggerAutoType = { id, mode, requireTouch ->
                                                viewModel.triggerAutoType(id, mode, requireTouch)
                                            },
                                            onLockVault = { viewModel.lockVault() },
                                            modifier = Modifier.weight(1f)
                                        )
                                    }
                                }
                            }

                            AppTab.PASSKEYS -> {
                                PasskeysScreen(
                                    session = session,
                                    searchQuery = uiState.passkeySearchQuery,
                                    isSelectionMode = uiState.isPasskeySelectionMode,
                                    selectedIds = uiState.selectedPasskeyIds,
                                    bulkDeleteProgress = uiState.passkeyBulkDeleteProgress,
                                    onSearchChange = { viewModel.updatePasskeySearchQuery(it) },
                                    onRefresh = { viewModel.refreshPasskeysAsync() },
                                    onOpenPinSheet = { viewModel.openFidoPinSheet() },
                                    onGoToConnect = { viewModel.selectTab(AppTab.CONNECT) },
                                    onGoToVaultUnlock = { viewModel.selectTab(AppTab.VAULT) },
                                    onPasskeyLongPress = { viewModel.enterPasskeySelectionMode(it.id) },
                                    onToggleSelect = { viewModel.togglePasskeySelection(it.id) },
                                    onToggleSelectAll = { viewModel.togglePasskeySelectAll(it) },
                                    onExitSelectionMode = { viewModel.exitPasskeySelectionMode() },
                                    onDeletePasskey = { viewModel.deletePasskey(it) },
                                    onBulkDeleteConfirm = { viewModel.bulkDeleteSelectedPasskeys() },
                                    modifier = Modifier.weight(1f)
                                )
                            }

                            AppTab.SETTINGS -> {
                                SettingsBackupScreen(
                                    session = session,
                                    preferences = preferences,
                                    backupState = uiState.backupState,
                                    isAutofillEnabled = uiState.isAutofillServiceEnabled,
                                    onExportBackupClick = {
                                        viewModel.prepareEncryptedExport {
                                            viewModel.markLaunchingSystemPicker()
                                            val stamp = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date())
                                            exportDocumentLauncher.launch("vaultkey-s3-$stamp.vkbackup")
                                        }
                                    },
                                    onImportBackupClick = {
                                        viewModel.markLaunchingSystemPicker()
                                        importDocumentLauncher.launch(arrayOf("*/*"))
                                    },
                                    onOpenAutofillSettings = { openAndroidAutofillSettings(uiState.isAutofillServiceEnabled) },
                                    onSetAutoLockMinutes = { viewModel.setAutoLockMinutes(it) },
                                    onSetRequireTouchDefault = { viewModel.setRequireTouchForAutoType(it) },
                                    onSetDisconnectUsbInBackground = { viewModel.setDisconnectUsbInBackground(it) },
                                    onSetWinAltAutoType = { viewModel.setWinAltAutoType(it) },
                                    onOpenChangePasswordSheet = { viewModel.openChangePasswordSheet() },
                                    onOpenFidoPinSheet = { viewModel.openFidoPinSheet() },
                                    onDisableBiometrics = { viewModel.disableBiometricQuickUnlock() },
                                    onSyncTimeNow = { viewModel.syncTimeNow() },
                                    onSetThemeMode = { viewModel.setThemeMode(it) },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                }
            }

            if (uiState.editorOpen) {
                val suggestedTags = (preferences.customTags + session.entries.map { it.tag })
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .distinctBy { it.lowercase() }
                EntryEditorSheet(
                    editingEntry = uiState.editingEntry,
                    suggestedTags = suggestedTags,
                    isBusy = uiState.isBusy,
                    isSaving = uiState.isSavingEntry,
                    onGeneratePassword = { viewModel.generateSecurePassword() },
                    onSave = { viewModel.saveEntry(it) },
                    onDismiss = { viewModel.closeEditor() }
                )
            }

            if (uiState.changePasswordSheetOpen) {
                ChangeMasterPasswordSheet(
                    isUpdating = uiState.isUpdatingSecurityCredential,
                    errorText = uiState.securitySheetError,
                    onClearError = { viewModel.clearSecuritySheetError() },
                    onSubmit = { currentPw, newPw -> viewModel.changeMasterPassword(currentPw, newPw) },
                    onDismiss = { viewModel.closeChangePasswordSheet() }
                )
            }

            if (uiState.fidoPinSheetOpen) {
                val fido = session.fidoStatus
                FidoPinSheet(
                    pinAlreadySet = fido?.pinSet == true,
                    retriesRemaining = fido?.retriesRemaining ?: 8,
                    maxRetries = fido?.maxRetries ?: 8,
                    isBlocked = fido?.isBlocked == true,
                    isUpdating = uiState.isUpdatingSecurityCredential,
                    errorText = uiState.securitySheetError,
                    onClearError = { viewModel.clearSecuritySheetError() },
                    onSubmit = { currentPin, newPin, masterPassword, maxRetries ->
                        viewModel.setFidoPin(
                            currentPin = currentPin,
                            newPin = newPin,
                            masterPassword = masterPassword,
                            maxRetries = maxRetries
                        )
                    },
                    onDismiss = { viewModel.closeFidoPinSheet() }
                )
            }
        }
    }
}

@Composable
private fun TabIcon(tab: AppTab, selected: Boolean) {
    val icon = when (tab) {
        AppTab.CONNECT -> if (selected) Icons.Rounded.BluetoothConnected else Icons.Outlined.Bluetooth
        AppTab.VAULT -> if (selected) Icons.Rounded.Key else Icons.Outlined.Key
        AppTab.PASSKEYS -> if (selected) Icons.Rounded.Fingerprint else Icons.Outlined.Fingerprint
        AppTab.SETTINGS -> if (selected) Icons.Rounded.Settings else Icons.Outlined.Settings
    }
    Icon(imageVector = icon, contentDescription = tab.label)
}
