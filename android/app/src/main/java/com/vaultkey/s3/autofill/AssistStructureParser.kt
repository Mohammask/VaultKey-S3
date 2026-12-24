package com.vaultkey.s3.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import androidx.annotation.RequiresApi

data class ParsedAutofillRequest(
    val packageName: String?,
    val webDomain: String?,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?
) {
    val hasFillableFields: Boolean
        get() = usernameId != null || passwordId != null
}

/**
 * Inspects Android [AssistStructure] nodes to detect web domains, Android package names,
 * and username/email/password autofill fields.
 */
@RequiresApi(Build.VERSION_CODES.O)
object AssistStructureParser {

    fun parse(structure: AssistStructure): ParsedAutofillRequest {
        var detectedPackage: String? = structure.activityComponent?.packageName
        var detectedDomain: String? = null
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null

        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
            traverse(root) { node ->
                if (detectedDomain.isNullOrBlank() && !node.webDomain.isNullOrBlank()) {
                    detectedDomain = node.webDomain
                }
                if (detectedPackage.isNullOrBlank() && !node.idPackage.isNullOrBlank()) {
                    detectedPackage = node.idPackage
                }

                val autofillId = node.autofillId ?: return@traverse
                if (passwordId == null && isPasswordNode(node)) {
                    passwordId = autofillId
                } else if (usernameId == null && isUsernameNode(node)) {
                    usernameId = autofillId
                }
            }
        }

        return ParsedAutofillRequest(
            packageName = detectedPackage,
            webDomain = detectedDomain,
            usernameId = usernameId,
            passwordId = passwordId
        )
    }

    private fun traverse(node: AssistStructure.ViewNode, visitor: (AssistStructure.ViewNode) -> Unit) {
        visitor(node)
        for (i in 0 until node.childCount) {
            node.getChildAt(i)?.let { traverse(it, visitor) }
        }
    }

    private fun isPasswordNode(node: AssistStructure.ViewNode): Boolean {
        val hints = node.autofillHints.orEmpty().map { it.lowercase() }
        if (hints.any { it == View.AUTOFILL_HINT_PASSWORD || it.contains("password") }) {
            return true
        }
        val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        if (inputClass == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        ) {
            return true
        }
        val htmlType = node.htmlInfo?.attributes
            ?.firstOrNull { it.first.equals("type", ignoreCase = true) }
            ?.second
        if (htmlType.equals("password", ignoreCase = true)) {
            return true
        }
        val textSignals = listOfNotNull(node.idEntry, node.hint).joinToString(" ").lowercase()
        return textSignals.contains("password") || textSignals.contains("passcode")
    }

    private fun isUsernameNode(node: AssistStructure.ViewNode): Boolean {
        val hints = node.autofillHints.orEmpty().map { it.lowercase() }
        if (hints.any {
                it == View.AUTOFILL_HINT_USERNAME ||
                    it == View.AUTOFILL_HINT_EMAIL_ADDRESS ||
                    it.contains("username") ||
                    it.contains("email")
            }
        ) {
            return true
        }
        val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        if (inputClass == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)
        ) {
            return true
        }
        val htmlType = node.htmlInfo?.attributes
            ?.firstOrNull { it.first.equals("type", ignoreCase = true) }
            ?.second
        if (htmlType.equals("email", ignoreCase = true)) {
            return true
        }
        val textSignals = listOfNotNull(node.idEntry, node.hint).joinToString(" ").lowercase()
        return (node.autofillType == View.AUTOFILL_TYPE_TEXT) &&
            (textSignals.contains("user") ||
                textSignals.contains("email") ||
                textSignals.contains("login") ||
                textSignals.contains("account"))
    }
}
