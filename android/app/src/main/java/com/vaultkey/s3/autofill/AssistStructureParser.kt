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
    val webScheme: String? = null,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?
) {
    val hasFillableFields: Boolean
        get() = usernameId != null || passwordId != null

    val effectiveWebTarget: String?
        get() = DomainMatcher.formatTargetDomain(webDomain, webScheme)
}

/**
 * Inspects Android [AssistStructure] nodes to detect username/email/password autofill fields
 * and the web domain scoped strictly to the target input node's ancestor chain.
 */
@RequiresApi(Build.VERSION_CODES.O)
object AssistStructureParser {

    private data class CandidateNode(
        val id: AutofillId,
        val windowIndex: Int,
        val webDomain: String?,
        val webScheme: String?,
        val isFocused: Boolean
    )

    fun parse(structure: AssistStructure): ParsedAutofillRequest {
        val activityPackage = structure.activityComponent?.packageName
        val passwordCandidates = mutableListOf<CandidateNode>()
        val usernameCandidates = mutableListOf<CandidateNode>()

        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
            traverse(root, windowIndex = i, inheritedDomain = null, inheritedScheme = null) { node, domain, scheme ->
                val autofillId = node.autofillId ?: return@traverse
                val candidate = CandidateNode(
                    id = autofillId,
                    windowIndex = i,
                    webDomain = domain,
                    webScheme = scheme,
                    isFocused = node.isFocused
                )
                if (isPasswordNode(node)) {
                    passwordCandidates.add(candidate)
                } else if (isUsernameNode(node)) {
                    usernameCandidates.add(candidate)
                }
            }
        }

        val chosenPassword = passwordCandidates.firstOrNull { it.isFocused }
            ?: passwordCandidates.firstOrNull()
        val chosenUsername = if (chosenPassword != null) {
            usernameCandidates.firstOrNull { it.windowIndex == chosenPassword.windowIndex && it.isFocused }
                ?: usernameCandidates.firstOrNull { it.windowIndex == chosenPassword.windowIndex }
        } else {
            usernameCandidates.firstOrNull { it.isFocused }
                ?: usernameCandidates.firstOrNull()
        }

        // Password node's ancestor domain is authoritative; never borrow a sibling or domainless field.
        val targetDomain: String?
        val targetScheme: String?
        val finalUsernameId: AutofillId?
        if (chosenPassword != null) {
            targetDomain = chosenPassword.webDomain
            targetScheme = chosenPassword.webScheme
            finalUsernameId = if (
                chosenUsername != null &&
                !isUsernameTargetCompatible(
                    passwordDomain = chosenPassword.webDomain,
                    passwordScheme = chosenPassword.webScheme,
                    usernameDomain = chosenUsername.webDomain,
                    usernameScheme = chosenUsername.webScheme
                )
            ) {
                null
            } else {
                chosenUsername?.id
            }
        } else {
            targetDomain = chosenUsername?.webDomain
            targetScheme = chosenUsername?.webScheme
            finalUsernameId = chosenUsername?.id
        }

        return ParsedAutofillRequest(
            packageName = activityPackage,
            webDomain = targetDomain,
            webScheme = targetScheme,
            usernameId = finalUsernameId,
            passwordId = chosenPassword?.id
        )
    }

    internal fun isUsernameTargetCompatible(
        passwordDomain: String?,
        passwordScheme: String?,
        usernameDomain: String?,
        usernameScheme: String?
    ): Boolean {
        if (passwordDomain == null && usernameDomain == null) return true
        val pwdParsed = DomainMatcher.parseDomain(passwordDomain, passwordScheme) ?: return false
        val userParsed = DomainMatcher.parseDomain(usernameDomain, usernameScheme) ?: return false
        return DomainMatcher.sameTarget(pwdParsed, userParsed)
    }

    private fun traverse(
        node: AssistStructure.ViewNode,
        windowIndex: Int,
        inheritedDomain: String?,
        inheritedScheme: String?,
        visitor: (AssistStructure.ViewNode, String?, String?) -> Unit
    ) {
        val nodeDomain = node.webDomain?.trim()?.takeIf { it.isNotBlank() }
        val nodeScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            node.webScheme?.trim()?.lowercase()?.takeIf { it == "http" || it == "https" }
        } else {
            null
        }
        val effectiveDomain = nodeDomain ?: inheritedDomain
        // Do not carry an outer ancestor's scheme across a new nested webDomain.
        val effectiveScheme = if (nodeDomain != null) nodeScheme else (nodeScheme ?: inheritedScheme)

        visitor(node, effectiveDomain, effectiveScheme)
        for (i in 0 until node.childCount) {
            node.getChildAt(i)?.let { child ->
                traverse(child, windowIndex, effectiveDomain, effectiveScheme, visitor)
            }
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
