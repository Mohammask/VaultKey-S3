package com.vaultkey.s3.crypto

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.pow

/**
 * Pure RFC 6238 / RFC 4226 TOTP engine.
 * Used by unit tests and debug simulators to mirror the ESP32-S3 hardware TOTP
 * generator. On real hardware, TOTP seeds never leave the ESP32-S3.
 */
object TotpEngine {
    fun generateTotp(
        base32Secret: String,
        unixTimeSeconds: Long,
        digits: Int = 6,
        periodSeconds: Int = 30
    ): Pair<String, Int> {
        val key = decodeBase32(base32Secret)
        require(key.isNotEmpty()) { "Invalid Base32 TOTP secret" }
        val step = unixTimeSeconds / periodSeconds
        val remaining = (periodSeconds - (unixTimeSeconds % periodSeconds)).toInt()

        val msg = ByteBuffer.allocate(8).putLong(step).array()
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        val hash = mac.doFinal(msg)

        val offset = hash[hash.size - 1].toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        val modulo = 10.0.pow(digits.coerceIn(6, 8)).toInt()
        val otp = (binary % modulo).toString().padStart(digits.coerceIn(6, 8), '0')
        return otp to remaining
    }

    fun isValidBase32(input: String): Boolean {
        val cleaned = input.trim().uppercase().replace(" ", "").replace("-", "").trimEnd('=')
        if (cleaned.isEmpty()) return false
        return cleaned.all { it in 'A'..'Z' || it in '2'..'7' }
    }

    private fun decodeBase32(input: String): ByteArray {
        val cleaned = input.trim().uppercase().replace(" ", "").replace("-", "").trimEnd('=')
        if (cleaned.isEmpty()) return ByteArray(0)
        val out = ByteArray((cleaned.length * 5) / 8)
        var buffer = 0
        var bitsLeft = 0
        var outIndex = 0
        for (ch in cleaned) {
            val value = when (ch) {
                in 'A'..'Z' -> ch - 'A'
                in '2'..'7' -> ch - '2' + 26
                else -> throw IllegalArgumentException("Invalid Base32 character: $ch")
            }
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                if (outIndex < out.size) {
                    out[outIndex++] = ((buffer ushr bitsLeft) and 0xFF).toByte()
                }
            }
        }
        return out.copyOf(outIndex)
    }
}
