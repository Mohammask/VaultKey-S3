package com.vaultkey.s3.autofill

import java.net.URI

data class ParsedDomain(
    val scheme: String?,
    val host: String,
    val port: Int?
)

/**
 * Pure-Kotlin domain parser and matcher for Autofill.
 *
 * Rules:
 * - Rejects malformed inputs, non-http(s) schemes, and userinfo-bearing URIs.
 * - Normalizes a single leading "www." label only when at least two labels remain.
 * - Allows exact matches and parent-entry-to-subdomain matches (e.g., entry "example.com"
 *   matches "login.example.com"), for multi-label non-IP hosts.
 * - Blocks subdomain-to-parent leakage (entry "login.example.com" does NOT match "example.com")
 *   and sibling subdomain matches ("a.example.com" does NOT match "b.example.com").
 * - Enforces explicit scheme mismatches (when both sides know scheme) and port constraints.
 */
object DomainMatcher {

    private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    fun formatTargetDomain(webDomain: String?, webScheme: String? = null): String? {
        val trimmed = webDomain?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (trimmed.contains("://")) return trimmed
        val normalizedScheme = webScheme?.trim()?.lowercase()
        return if (normalizedScheme == "http" || normalizedScheme == "https") {
            "$normalizedScheme://$trimmed"
        } else {
            trimmed
        }
    }

    fun parseDomain(raw: String?, fallbackScheme: String? = null): ParsedDomain? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (trimmed.contains('\\') || trimmed.any { it.isWhitespace() || it.code < 0x20 }) {
            return null
        }

        val cleanFallback = fallbackScheme?.trim()?.lowercase()
            ?.takeIf { it == "http" || it == "https" }
        val hasExplicitScheme = trimmed.contains("://")
        val uriText = if (hasExplicitScheme) {
            trimmed
        } else {
            "${cleanFallback ?: "https"}://$trimmed"
        }

        val uri = runCatching { URI(uriText) }.getOrNull() ?: return null
        val parsedScheme = uri.scheme?.lowercase()
        if (parsedScheme != "http" && parsedScheme != "https") return null
        if (uri.rawUserInfo != null) return null

        val rawHost = uri.host?.lowercase()?.trimEnd('.')?.takeIf { it.isNotEmpty() } ?: return null
        val normalizedHost = normalizeHost(rawHost)
        if (normalizedHost.isEmpty()) return null

        val port = uri.port.takeIf { it in 1..65535 }
        val effectiveScheme = if (hasExplicitScheme) parsedScheme else cleanFallback
        return ParsedDomain(scheme = effectiveScheme, host = normalizedHost, port = port)
    }

    fun matchesDomain(
        targetRaw: String?,
        entryRaw: String?,
        targetFallbackScheme: String? = null
    ): Boolean {
        val target = parseDomain(targetRaw, targetFallbackScheme) ?: return false
        val entry = parseDomain(entryRaw) ?: return false

        // Enforce explicit scheme when both sides specify one (blocks https:// entry on http:// page).
        if (entry.scheme != null && target.scheme != null && entry.scheme != target.scheme) {
            return false
        }

        // Enforce port matching.
        val targetEffectivePort = target.port ?: defaultPort(target.scheme)
        if (entry.port != null) {
            if (targetEffectivePort == null || targetEffectivePort != entry.port) {
                return false
            }
        } else if (target.port != null && !isDefaultPortForScheme(target.port, target.scheme)) {
            return false
        }

        if (target.host == entry.host) return true
        return isSubdomainMatchAllowed(entry.host) && target.host.endsWith(".${entry.host}")
    }

    fun sameTarget(a: ParsedDomain?, b: ParsedDomain?): Boolean {
        if (a == null || b == null) return a == b
        if (a.host != b.host) return false
        if (a.scheme != null && b.scheme != null && a.scheme != b.scheme) return false
        val portA = a.port ?: defaultPort(a.scheme)
        val portB = b.port ?: defaultPort(b.scheme)
        return portA == portB
    }

    private fun normalizeHost(host: String): String {
        if (host.startsWith("www.")) {
            val stripped = host.removePrefix("www.")
            if (stripped.contains('.') && !isIpLiteral(stripped)) {
                return stripped
            }
        }
        return host
    }

    private fun isSubdomainMatchAllowed(host: String): Boolean {
        if (isIpLiteral(host)) return false
        val labels = host.split('.')
        return labels.size >= 2 && labels.all { it.isNotEmpty() }
    }

    private fun isIpLiteral(host: String): Boolean {
        return host.startsWith('[') || host.contains(':') || IPV4_REGEX.matches(host)
    }

    private fun defaultPort(scheme: String?): Int? = when (scheme) {
        "http" -> 80
        "https" -> 443
        else -> null
    }

    private fun isDefaultPortForScheme(port: Int, scheme: String?): Boolean = when (scheme) {
        "http" -> port == 80
        "https" -> port == 443
        null -> port == 80 || port == 443
        else -> false
    }
}
