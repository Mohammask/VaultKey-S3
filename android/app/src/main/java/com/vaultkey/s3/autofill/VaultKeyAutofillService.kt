package com.vaultkey.s3.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import com.vaultkey.s3.R
import com.vaultkey.s3.VaultKeyApplication
import com.vaultkey.s3.protocol.VaultEntrySummary

/**
 * Real Android AutofillService backed by the live VaultKey-S3 hardware dongle.
 *
 * Security model:
 * - Zero secrets stored on disk.
 * - Matches webDomain / Android packageName against volatile in-memory entry summaries when unlocked.
 * - Actual passwords are NEVER pre-fetched into the FillResponse; tapping a suggestion invokes
 *   [AutofillAuthActivity] which fetches the selected password on demand from the ESP32-S3 via
 *   CMD_GET_ENTRY (0x21).
 */
@RequiresApi(Build.VERSION_CODES.O)
class VaultKeyAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val latestContext = request.fillContexts.lastOrNull()
        val structure = latestContext?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = AssistStructureParser.parse(structure)
        if (!parsed.hasFillableFields) {
            callback.onSuccess(null)
            return
        }

        val sessionManager = (application as VaultKeyApplication).sessionManager
        val snapshot = sessionManager.session.value
        val responseBuilder = FillResponse.Builder()

        val isTrustedBrowser = TrustedBrowserVerifier.isTrustedBrowser(this, parsed.packageName)
        val verifiedWebDomain = if (isTrustedBrowser) parsed.effectiveWebTarget else null
        val matchPackage = if (isTrustedBrowser) null else parsed.packageName

        val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.inlinePresentationSpecs.orEmpty()
        } else {
            emptyList()
        }

        if (snapshot.isUnlocked) {
            val matches = sessionManager.findAutofillMatches(
                webDomain = verifiedWebDomain,
                packageName = matchPackage,
                isTrustedBrowser = isTrustedBrowser
            )
            if (matches.isEmpty()) {
                callback.onSuccess(null)
                return
            }

            matches.forEachIndexed { index, entry ->
                val dataset = buildOnDemandDataset(
                    entry = entry,
                    parsed = parsed,
                    verifiedWebDomain = verifiedWebDomain,
                    isTrustedBrowser = isTrustedBrowser,
                    requestCode = 1000 + entry.id,
                    inlineSpec = inlineSpecs.getOrNull(index)
                )
                if (dataset != null) {
                    responseBuilder.addDataset(dataset)
                }
            }
        } else {
            // Dongle is disconnected or locked: offer a single unlock-and-fill dataset
            val unlockDataset = buildUnlockDataset(
                parsed = parsed,
                verifiedWebDomain = verifiedWebDomain,
                isTrustedBrowser = isTrustedBrowser,
                inlineSpec = inlineSpecs.firstOrNull()
            )
            if (unlockDataset != null) {
                responseBuilder.addDataset(unlockDataset)
            }
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Credentials are authored strictly through the encrypted companion app session to ESP32-S3.
        callback.onSuccess()
    }

    @Suppress("DEPRECATION")
    private fun buildOnDemandDataset(
        entry: VaultEntrySummary,
        parsed: ParsedAutofillRequest,
        verifiedWebDomain: String?,
        isTrustedBrowser: Boolean,
        requestCode: Int,
        inlineSpec: android.widget.inline.InlinePresentationSpec?
    ): Dataset? {
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
            setTextViewText(android.R.id.text1, entry.title)
            setTextViewText(android.R.id.text2, "${entry.user} • VaultKey-S3")
        }

        val authIntent = Intent(this, AutofillAuthActivity::class.java).apply {
            putExtra(AutofillAuthActivity.EXTRA_ENTRY_ID, entry.id)
            putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, verifiedWebDomain)
            putExtra(AutofillAuthActivity.EXTRA_PACKAGE_NAME, parsed.packageName)
            putExtra(AutofillAuthActivity.EXTRA_IS_TRUSTED_BROWSER, isTrustedBrowser)
            putExtra(AutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
            putExtra(AutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
        }
        val sender = PendingIntent.getActivity(
            this,
            requestCode,
            authIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        ).intentSender

        val builder = Dataset.Builder(presentation)
        builder.setAuthentication(sender)

        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlineSpec != null) {
            createInlinePresentation(
                title = entry.title,
                subtitle = entry.user,
                spec = inlineSpec,
                requestCode = requestCode + 5000
            )
        } else {
            null
        }

        parsed.usernameId?.let { id ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                builder.setValue(id, AutofillValue.forText(entry.user), presentation, inlinePresentation)
            } else {
                builder.setValue(id, AutofillValue.forText(entry.user))
            }
        }
        parsed.passwordId?.let { id ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                builder.setValue(id, AutofillValue.forText(""), presentation, inlinePresentation)
            } else {
                builder.setValue(id, AutofillValue.forText(""))
            }
        }

        return runCatching { builder.build() }.getOrNull()
    }

    @Suppress("DEPRECATION")
    private fun buildUnlockDataset(
        parsed: ParsedAutofillRequest,
        verifiedWebDomain: String?,
        isTrustedBrowser: Boolean,
        inlineSpec: android.widget.inline.InlinePresentationSpec?
    ): Dataset? {
        val title = getString(R.string.autofill_unlock_title)
        val subtitle = getString(R.string.autofill_unlock_subtitle)
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
            setTextViewText(android.R.id.text1, title)
            setTextViewText(android.R.id.text2, subtitle)
        }

        val authIntent = Intent(this, AutofillAuthActivity::class.java).apply {
            putExtra(AutofillAuthActivity.EXTRA_ENTRY_ID, -1)
            putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, verifiedWebDomain)
            putExtra(AutofillAuthActivity.EXTRA_PACKAGE_NAME, parsed.packageName)
            putExtra(AutofillAuthActivity.EXTRA_IS_TRUSTED_BROWSER, isTrustedBrowser)
            putExtra(AutofillAuthActivity.EXTRA_USERNAME_ID, parsed.usernameId)
            putExtra(AutofillAuthActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
        }
        val sender = PendingIntent.getActivity(
            this,
            9001,
            authIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        ).intentSender

        val builder = Dataset.Builder(presentation)
        builder.setAuthentication(sender)

        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlineSpec != null) {
            createInlinePresentation(
                title = title,
                subtitle = "Hardware Vault",
                spec = inlineSpec,
                requestCode = 9002
            )
        } else {
            null
        }

        val anchorId = parsed.usernameId ?: parsed.passwordId ?: return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
            builder.setValue(anchorId, AutofillValue.forText(""), presentation, inlinePresentation)
        } else {
            builder.setValue(anchorId, AutofillValue.forText(""))
        }
        return runCatching { builder.build() }.getOrNull()
    }

    @SuppressLint("RestrictedApi")
    @RequiresApi(Build.VERSION_CODES.R)
    private fun createInlinePresentation(
        title: String,
        subtitle: String,
        spec: android.widget.inline.InlinePresentationSpec,
        requestCode: Int
    ): InlinePresentation? {
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) {
            return null
        }
        val attribution = PendingIntent.getActivity(
            this,
            requestCode,
            Intent(this, AutofillAuthActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val icon = Icon.createWithResource(this, R.drawable.ic_vault_shield)
        val slice = InlineSuggestionUi.newContentBuilder(attribution)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setStartIcon(icon)
            .build()
            .slice
        return InlinePresentation(slice, spec, false)
    }
}
