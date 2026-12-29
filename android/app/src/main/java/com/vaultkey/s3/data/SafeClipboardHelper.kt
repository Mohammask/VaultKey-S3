package com.vaultkey.s3.data

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class ClipboardCountdownState(
    val label: String,
    val remainingSeconds: Int,
    val totalSeconds: Int = SafeClipboardHelper.CLEAR_DELAY_SECONDS
)

/**
 * Safe clipboard helper that marks sensitive data with ClipDescription.EXTRA_IS_SENSITIVE = true
 * (API 33+, plus compatibility extra key on older versions) and automatically clears the system
 * clipboard after 15 seconds.
 */
class SafeClipboardHelper internal constructor(
    context: Context,
    private val readClipText: (ClipboardManager) -> String?,
    private val clearClip: (ClipboardManager) -> Unit,
    private val elapsedRealtimeMs: () -> Long
) {
    constructor(context: Context) : this(
        context = context,
        readClipText = { cm ->
            cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        },
        clearClip = { cm ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        },
        elapsedRealtimeMs = { SystemClock.elapsedRealtime() }
    )

    private val clipboardManager =
        context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _countdown = MutableStateFlow<ClipboardCountdownState?>(null)
    val countdown: StateFlow<ClipboardCountdownState?> = _countdown.asStateFlow()

    private var clearJob: Job? = null
    private var lastCopiedDigestHex: String? = null
    private var clearDeadlineElapsedMs: Long? = null
    private var pendingClearOnForeground: Boolean = false

    fun copySensitive(label: String, secretValue: String) {
        val clip = ClipData.newPlainText(label, secretValue)
        val extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        clip.description.extras = extras
        clipboardManager.setPrimaryClip(clip)
        lastCopiedDigestHex = sha256Hex(secretValue)
        clearDeadlineElapsedMs = elapsedRealtimeMs() + CLEAR_DELAY_SECONDS * 1_000L
        pendingClearOnForeground = false

        clearJob?.cancel()
        clearJob = scope.launch {
            for (sec in CLEAR_DELAY_SECONDS downTo 1) {
                _countdown.value = ClipboardCountdownState(
                    label = label,
                    remainingSeconds = sec,
                    totalSeconds = CLEAR_DELAY_SECONDS
                )
                delay(1_000L)
            }
            clearIfUnchanged()
        }
    }

    /**
     * Re-checks any overdue clipboard clear when the app returns to foreground
     * (covers Doze-delayed timers or background clear restrictions on OEM builds).
     */
    fun onAppForeground() {
        val deadline = clearDeadlineElapsedMs ?: return
        if ((pendingClearOnForeground || lastCopiedDigestHex != null) &&
            elapsedRealtimeMs() >= deadline
        ) {
            clearIfUnchanged()
        }
    }

    internal fun clearIfUnchanged() {
        val expectedDigest = lastCopiedDigestHex
        if (expectedDigest == null) {
            resetTracking()
            return
        }

        // Android 10+ returns null (or throws on some OEM builds) when reading clipboard in background.
        // Only abort clearing if we can actually read a non-null clip whose content differs.
        val currentText = runCatching { readClipText(clipboardManager) }.getOrNull()

        if (currentText != null && sha256Hex(currentText) != expectedDigest) {
            resetTracking()
            return
        }

        if (clearPlatformClipboard()) {
            resetTracking()
        } else {
            clearJob?.cancel()
            clearJob = null
            pendingClearOnForeground = true
            _countdown.value = null
        }
    }

    fun clearNow() {
        clearPlatformClipboard()
        resetTracking()
    }

    private fun clearPlatformClipboard(): Boolean {
        return runCatching { clearClip(clipboardManager) }.isSuccess
    }

    private fun resetTracking() {
        clearJob?.cancel()
        clearJob = null
        lastCopiedDigestHex = null
        clearDeadlineElapsedMs = null
        pendingClearOnForeground = false
        _countdown.value = null
    }

    private fun sha256Hex(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    companion object {
        const val CLEAR_DELAY_SECONDS = 15
    }
}
