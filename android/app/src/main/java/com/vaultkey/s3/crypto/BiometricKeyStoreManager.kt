package com.vaultkey.s3.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore wrapper for optional Biometric Quick-Unlock.
 *
 * Security model:
 * - Master password is NEVER stored in plaintext on Android.
 * - If the user explicitly enables Biometric Quick-Unlock, a strong-biometric-bound AES-256-GCM
 *   key is created inside Android Keystore (TEE/StrongBox) and used with BiometricPrompt.CryptoObject
 *   to wrap the unlock secret.
 * - Any biometric enrollment change invalidates the Keystore key automatically.
 */
class BiometricKeyStoreManager(private val context: Context) {

    data class WrappedSecret(
        val ciphertextBase64: String,
        val ivBase64: String
    )

    fun canUseBiometrics(): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun hasKey(): Boolean {
        return runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.containsAlias(KEY_ALIAS)
        }.getOrDefault(false)
    }

    fun deleteKey() {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }

    fun createEncryptCipher(): Cipher {
        val secretKey = getOrCreateKey()
        return try {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, secretKey)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteKey()
            throw e
        }
    }

    fun createDecryptCipher(ivBase64: String): Cipher {
        val secretKey = getExistingKey() ?: error("Biometric Keystore key is unavailable or invalidated")
        val iv = Base64.decode(ivBase64, Base64.NO_WRAP)
        return try {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteKey()
            throw e
        }
    }

    fun encryptWithAuthenticatedCipher(cipher: Cipher, masterPassword: String): WrappedSecret {
        val plaintext = masterPassword.toByteArray(Charsets.UTF_8)
        try {
            val encrypted = cipher.doFinal(plaintext)
            return WrappedSecret(
                ciphertextBase64 = Base64.encodeToString(encrypted, Base64.NO_WRAP),
                ivBase64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
            )
        } finally {
            CryptoPrimitives.zeroize(plaintext)
        }
    }

    fun decryptWithAuthenticatedCipher(cipher: Cipher, wrapped: WrappedSecret): String {
        val encrypted = Base64.decode(wrapped.ciphertextBase64, Base64.NO_WRAP)
        val decrypted = cipher.doFinal(encrypted)
        return try {
            decrypted.toString(Charsets.UTF_8)
        } finally {
            CryptoPrimitives.zeroize(decrypted)
        }
    }

    fun authenticateForCipher(
        activity: FragmentActivity,
        cipher: Cipher,
        title: String,
        subtitle: String,
        negativeButtonText: String,
        onSuccess: (Cipher) -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher
                    if (authedCipher != null) {
                        onSuccess(authedCipher)
                    } else {
                        onError("Hardware cryptographic object missing after biometric auth")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    // System prompt remains visible for retry
                }
            }
        )

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText(negativeButtonText)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
    }

    private fun getExistingKey(): SecretKey? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return ks.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateKey(): SecretKey {
        getExistingKey()?.let { return it }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0, // Require per-use authentication for CryptoObject
                KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "vaultkey_s3_quick_unlock_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
