package com.vaultkey.s3.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

/**
 * Validates that a calling package is a known browser by both package name and
 * SHA-256 signing certificate digest. Multi-signer APKs are rejected.
 *
 * Vanadium (app.vanadium.browser) is intentionally omitted until an official
 * signing certificate digest is verified directly from a release build.
 */
object TrustedBrowserVerifier {

    private const val CHROME_GOOGLE_DIGEST =
        "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"
    private const val CHROME_BETA_DIGEST =
        "DA633D34B69E63AE2103B49D53CE052FC5F7F3C53AAB94FDC2A208BDFD14249C"
    private const val MOZILLA_RELEASE_DIGEST =
        "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04"
    private const val FENNEC_FDROID_DIGEST =
        "06665358EFD8BA05BE236A47A12CB0958D7D75DD939D77C2B31F5398537EBDC5"
    private const val BRAVE_DIGEST =
        "9C2DB70513515FDBFBBC585B3EDF3D7123D4DC67C94FFD306361C1D79BBF18AC"
    private const val EDGE_DIGEST =
        "F6A17139956BE7C7DD0E537710025DD21690AE805B20B619EED9D6678AC46B28"
    private const val OPERA_DIGEST =
        "5D6AFBF87F652AF04647ADA0DF634CF22370900B164B09D50BD23AA2CB5285B8"
    private const val VIVALDI_DIGEST =
        "E8A78544655BA8C09817F732768F5689B1662EC4B2BC5A0BC0EC138D33CA3D1E"
    private const val DUCKDUCKGO_DIGEST =
        "BB7BB31C573C46A1DA7FC5C528A6ACF432108456FEEC50810C7F33694EB3D2D4"
    private const val SAMSUNG_INTERNET_DIGEST =
        "34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42"
    private const val CROMITE_DIGEST =
        "633FA41D8211D6D0916A819B89668C6DE92E64232DA67F9D16FD81C3B7E923FF"

    internal val ALLOWED_BROWSER_CERTS: Map<String, Set<String>> = mapOf(
        "com.android.chrome" to setOf(CHROME_GOOGLE_DIGEST),
        "com.chrome.beta" to setOf(CHROME_BETA_DIGEST),
        "org.mozilla.firefox" to setOf(MOZILLA_RELEASE_DIGEST),
        "org.mozilla.firefox_beta" to setOf(MOZILLA_RELEASE_DIGEST),
        "org.mozilla.fenix" to setOf(MOZILLA_RELEASE_DIGEST),
        "org.mozilla.fennec_fdroid" to setOf(FENNEC_FDROID_DIGEST),
        "com.brave.browser" to setOf(BRAVE_DIGEST),
        "com.microsoft.emmx" to setOf(EDGE_DIGEST),
        "com.opera.browser" to setOf(OPERA_DIGEST),
        "com.vivaldi.browser" to setOf(VIVALDI_DIGEST),
        "com.duckduckgo.mobile.android" to setOf(DUCKDUCKGO_DIGEST),
        "com.sec.android.app.sbrowser" to setOf(SAMSUNG_INTERNET_DIGEST),
        "org.cromite.cromite" to setOf(CROMITE_DIGEST)
    )

    @Suppress("DEPRECATION")
    fun isTrustedBrowser(context: Context, packageName: String?): Boolean {
        val pkg = packageName?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        if (!ALLOWED_BROWSER_CERTS.containsKey(pkg)) return false

        val pm = context.packageManager
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo ?: return@runCatching false
                if (signingInfo.hasMultipleSigners()) return@runCatching false
                val signers = signingInfo.apkContentsSigners ?: return@runCatching false
                val digests = signers.map { sha256Hex(it.toByteArray()) }
                matchesAllowedDigest(pkg, digests, hasMultipleSigners = false)
            } else {
                val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
                val sigs = info.signatures ?: return@runCatching false
                val digests = sigs.map { sha256Hex(it.toByteArray()) }
                matchesAllowedDigest(pkg, digests, hasMultipleSigners = sigs.size > 1)
            }
        }.getOrDefault(false)
    }

    internal fun matchesAllowedDigest(
        packageName: String?,
        certDigestsHex: List<String>,
        hasMultipleSigners: Boolean = false
    ): Boolean {
        if (hasMultipleSigners || certDigestsHex.size != 1) return false
        val allowed = ALLOWED_BROWSER_CERTS[packageName?.trim()] ?: return false
        val candidate = certDigestsHex.first().replace(":", "").uppercase()
        return candidate in allowed
    }

    internal fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val out = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            out.append(HEX_CHARS[v ushr 4])
            out.append(HEX_CHARS[v and 0x0F])
        }
        return out.toString()
    }

    private const val HEX_CHARS = "0123456789ABCDEF"
}
