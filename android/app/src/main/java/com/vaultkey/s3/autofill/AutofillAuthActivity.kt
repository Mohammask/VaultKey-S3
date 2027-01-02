package com.vaultkey.s3.autofill

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaultkey.s3.BuildConfig
import com.vaultkey.s3.data.AppPreferences
import com.vaultkey.s3.data.ThemeMode
import com.vaultkey.s3.ui.theme.VaultKeyTheme
import com.vaultkey.s3.VaultKeyApplication
import com.vaultkey.s3.protocol.VaultEntryDetail
import com.vaultkey.s3.protocol.VaultEntrySummary
import kotlinx.coroutines.launch

/**
 * Handles on-demand credential fetching and optional quick-unlock for [VaultKeyAutofillService].
 */
class AutofillAuthActivity : FragmentActivity() {

    private val app by lazy { application as VaultKeyApplication }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!BuildConfig.DEBUG) {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        }
        enableEdgeToEdge()

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }

        val entryId = intent.getIntExtra(EXTRA_ENTRY_ID, -1)
        val rawWebDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        val pkgName = intent.getStringExtra(EXTRA_PACKAGE_NAME)
        val trustedBrowser = intent.getBooleanExtra(EXTRA_IS_TRUSTED_BROWSER, false) &&
            TrustedBrowserVerifier.isTrustedBrowser(this, pkgName)
        val webDomain = if (trustedBrowser) rawWebDomain else null
        val matchPackage = if (trustedBrowser) null else pkgName
        val usernameId = intent.getParcelableExtraCompat<AutofillId>(EXTRA_USERNAME_ID)
        val passwordId = intent.getParcelableExtraCompat<AutofillId>(EXTRA_PASSWORD_ID)

        setContent {
            val prefs by app.preferencesRepository.preferences.collectAsStateWithLifecycle(
                initialValue = AppPreferences()
            )
            val darkTheme = when (prefs.themeMode) {
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
            }
            VaultKeyTheme(darkTheme = darkTheme) {
                AutofillPickerContent(
                    requestedEntryId = entryId,
                    webDomain = webDomain,
                    pkgName = pkgName,
                    matchPackage = matchPackage,
                    isTrustedBrowser = trustedBrowser,
                    onCredentialFetched = { detail ->
                        returnAutofillDataset(detail, usernameId, passwordId)
                    },
                    onCancel = {
                        setResult(RESULT_CANCELED)
                        finish()
                    }
                )
            }
        }
    }

    @Suppress("DEPRECATION")
    @RequiresApi(Build.VERSION_CODES.O)
    private fun returnAutofillDataset(
        detail: VaultEntryDetail,
        usernameId: AutofillId?,
        passwordId: AutofillId?
    ) {
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, detail.title)
        }
        val builder = Dataset.Builder(presentation)
        usernameId?.let { builder.setValue(it, AutofillValue.forText(detail.user)) }
        passwordId?.let { builder.setValue(it, AutofillValue.forText(detail.pass)) }
        val resultIntent = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build())
        }
        setResult(RESULT_OK, resultIntent)
        finish()
    }

    @Composable
    private fun AutofillPickerContent(
        requestedEntryId: Int,
        webDomain: String?,
        pkgName: String?,
        matchPackage: String?,
        isTrustedBrowser: Boolean,
        onCredentialFetched: (VaultEntryDetail) -> Unit,
        onCancel: () -> Unit
    ) {
        val session by app.sessionManager.session.collectAsStateWithLifecycle()
        val scope = rememberCoroutineScope()
        var passwordInput by remember { mutableStateOf("") }
        var isBusy by remember { mutableStateOf(false) }
        var errorMessage by remember { mutableStateOf<String?>(null) }
        var showAllUnmatched by remember { mutableStateOf(false) }

        // If the user already selected a specific unlocked entry from the Autofill dropdown/inline chip,
        // re-verify it still matches this request before fetching and returning credentials.
        LaunchedEffect(requestedEntryId, session.isUnlocked) {
            if (requestedEntryId > 0 && session.isUnlocked) {
                val currentMatches = app.sessionManager.findAutofillMatches(
                    webDomain = webDomain,
                    packageName = matchPackage,
                    isTrustedBrowser = isTrustedBrowser
                )
                if (!canAutoFetchRequestedEntry(requestedEntryId, currentMatches)) {
                    return@LaunchedEffect
                }
                isBusy = true
                runCatching { app.sessionManager.getEntryDetail(requestedEntryId) }
                    .onSuccess { detail ->
                        if (matchesEntryTarget(detail.domain, detail.pkg, webDomain, matchPackage, isTrustedBrowser)) {
                            onCredentialFetched(detail)
                        } else {
                            isBusy = false
                        }
                    }
                    .onFailure {
                        isBusy = false
                        errorMessage = it.message ?: "Failed to fetch credential from VaultKey-S3"
                    }
            }
        }

        Scaffold { padding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .imePadding()
                    .padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Text(
                    text = "VaultKey-S3 Autofill",
                    style = MaterialTheme.typography.headlineSmall
                )
                val targetLabel = webDomain?.takeIf { it.isNotBlank() } ?: pkgName ?: "Selected app"
                Text(
                    text = "Autofill request for $targetLabel",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )

                if (errorMessage != null) {
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = errorMessage.orEmpty(),
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }

                when {
                    isBusy -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                            Text("Communicating with VaultKey-S3...", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                        }
                    }

                    !session.isConnected -> {
                        Text(
                            text = "Connect your dongle over USB-OTG, or open VaultKey-S3 to connect via Bluetooth LE.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Button(
                            onClick = {
                                scope.launch {
                                    isBusy = true
                                    errorMessage = null
                                    runCatching { app.sessionManager.connectUsb() }
                                        .onFailure { errorMessage = it.message }
                                    isBusy = false
                                }
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 50.dp)
                        ) {
                            Icon(Icons.Rounded.Usb, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Connect USB Dongle", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                        }
                        if (BuildConfig.DEBUG) {
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        isBusy = true
                                        errorMessage = null
                                        runCatching { app.sessionManager.connectDebugMock() }
                                            .onFailure { errorMessage = it.message }
                                        isBusy = false
                                    }
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp)
                            ) {
                                Text("Connect Virtual Dongle", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }

                    !session.isUnlocked -> {
                        OutlinedTextField(
                            value = passwordInput,
                            onValueChange = { passwordInput = it },
                            label = { Text("Master password") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            onClick = {
                                scope.launch {
                                    isBusy = true
                                    errorMessage = null
                                    runCatching {
                                        app.sessionManager.unlock(passwordInput)
                                        app.sessionManager.refreshEntries()
                                    }.onFailure { errorMessage = it.message }
                                    passwordInput = ""
                                    isBusy = false
                                }
                            },
                            enabled = passwordInput.isNotEmpty(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 50.dp)
                        ) {
                            Icon(Icons.Rounded.LockOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Unlock Vault", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                        }
                    }

                    else -> {
                        val matches: List<VaultEntrySummary> = remember(session.entries, webDomain, matchPackage, isTrustedBrowser) {
                            app.sessionManager.findAutofillMatches(
                                webDomain = webDomain,
                                packageName = matchPackage,
                                isTrustedBrowser = isTrustedBrowser
                            )
                        }
                        val entriesToShow = if (matches.isNotEmpty()) {
                            matches
                        } else if (showAllUnmatched) {
                            session.entries
                        } else {
                            emptyList()
                        }

                        if (matches.isEmpty()) {
                            Surface(
                                shape = MaterialTheme.shapes.medium,
                                color = MaterialTheme.colorScheme.errorContainer,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = if (showAllUnmatched) {
                                        "Warning: $targetLabel did not match any saved entry. Only fill if you trust this site or app."
                                    } else {
                                        "No matching entry for $targetLabel"
                                    },
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(14.dp)
                                )
                            }
                            if (!showAllUnmatched && session.entries.isNotEmpty()) {
                                OutlinedButton(
                                    onClick = { showAllUnmatched = true },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 48.dp)
                                ) {
                                    Text("Show all entries anyway", maxLines = 1, softWrap = false, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }

                        LazyColumn(
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            items(entriesToShow, key = { it.id }) { entry ->
                                Card(
                                    colors = CardDefaults.cardColors(
                                        containerColor = MaterialTheme.colorScheme.surfaceContainer
                                    ),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(min = 56.dp)
                                        .clickable {
                                            scope.launch {
                                                isBusy = true
                                                errorMessage = null
                                                runCatching { app.sessionManager.getEntryDetail(entry.id) }
                                                    .onSuccess(onCredentialFetched)
                                                    .onFailure {
                                                        errorMessage = it.message
                                                        isBusy = false
                                                    }
                                            }
                                        }
                                ) {
                                    Row(
                                        modifier = Modifier.padding(16.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        Icon(Icons.Rounded.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                entry.title,
                                                style = MaterialTheme.typography.titleMedium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Text(
                                                entry.user,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                OutlinedButton(
                    onClick = onCancel,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                ) {
                    Text("Cancel", maxLines = 1, softWrap = false)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private inline fun <reified T> Intent.getParcelableExtraCompat(key: String): T? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getParcelableExtra(key, T::class.java)
        } else {
            getParcelableExtra(key)
        }
    }

    companion object {
        const val EXTRA_ENTRY_ID = "extra_entry_id"
        const val EXTRA_WEB_DOMAIN = "extra_web_domain"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_IS_TRUSTED_BROWSER = "extra_is_trusted_browser"
        const val EXTRA_USERNAME_ID = "extra_username_id"
        const val EXTRA_PASSWORD_ID = "extra_password_id"

        internal fun canAutoFetchRequestedEntry(
            requestedEntryId: Int,
            matches: List<VaultEntrySummary>
        ): Boolean = requestedEntryId > 0 && matches.any { it.id == requestedEntryId }

        internal fun matchesEntryTarget(
            entryDomain: String,
            entryPkg: String,
            webDomain: String?,
            packageName: String?,
            isTrustedBrowser: Boolean
        ): Boolean {
            return if (isTrustedBrowser) {
                !webDomain.isNullOrBlank() &&
                    DomainMatcher.matchesDomain(targetRaw = webDomain, entryRaw = entryDomain)
            } else {
                val normalizedPkg = packageName?.lowercase()?.trim().orEmpty()
                val normalizedEntryPkg = entryPkg.lowercase().trim()
                normalizedPkg.isNotEmpty() &&
                    normalizedEntryPkg.isNotEmpty() &&
                    normalizedPkg == normalizedEntryPkg
            }
        }
    }
}
