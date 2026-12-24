package com.vaultkey.s3.data

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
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
class SafeClipboardHelper(context: Context) {

    private val clipboardManager =
        context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    private val _countdown = MutableStateFlow<ClipboardCountdownState?>(null)
    val countdown: StateFlow<ClipboardCountdownState?> = _countdown.asStateFlow()

    private var clearJob: Job? = null
    private var lastCopiedSecret: String? = null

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
        lastCopiedSecret = secretValue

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

    private fun clearIfUnchanged() {
        val expected = lastCopiedSecret
        val current = runCatching {
            clipboardManager.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        }.getOrNull()
        if (expected != null && current == expected) {
            clearNow()
        } else {
            clearJob?.cancel()
            clearJob = null
            lastCopiedSecret = null
            _countdown.value = null
        }
    }

    fun clearNow() {
        clearJob?.cancel()
        clearJob = null
        lastCopiedSecret = null
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboardManager.clearPrimaryClip()
            } else {
                clipboardManager.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
        _countdown.value = null
    }

    companion object {
        const val CLEAR_DELAY_SECONDS = 15
    }
}
