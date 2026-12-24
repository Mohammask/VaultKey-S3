package com.vaultkey.s3

import android.app.Application
import com.vaultkey.s3.crypto.BiometricKeyStoreManager
import com.vaultkey.s3.data.AppPreferencesRepository
import com.vaultkey.s3.data.SafeClipboardHelper
import com.vaultkey.s3.data.VaultSessionManager

class VaultKeyApplication : Application() {

    lateinit var preferencesRepository: AppPreferencesRepository
        private set

    lateinit var clipboardHelper: SafeClipboardHelper
        private set

    lateinit var biometricKeyStoreManager: BiometricKeyStoreManager
        private set

    lateinit var sessionManager: VaultSessionManager
        private set

    override fun onCreate() {
        super.onCreate()
        preferencesRepository = AppPreferencesRepository(this)
        clipboardHelper = SafeClipboardHelper(this)
        biometricKeyStoreManager = BiometricKeyStoreManager(this)
        sessionManager = VaultSessionManager(
            context = this,
            preferencesRepository = preferencesRepository,
            clipboardHelper = clipboardHelper
        )
    }
}
