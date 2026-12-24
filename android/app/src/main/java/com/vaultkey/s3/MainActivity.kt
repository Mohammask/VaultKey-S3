package com.vaultkey.s3

import android.content.Intent
import android.hardware.usb.UsbManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.fragment.app.FragmentActivity
import com.vaultkey.s3.transport.UsbOtgTransport.Companion.getUsbDeviceCompat
import com.vaultkey.s3.ui.VaultKeyApp
import com.vaultkey.s3.ui.VaultViewModel

/**
 * Main entry point extending [FragmentActivity] so [androidx.biometric.BiometricPrompt] works
 * seamlessly with Android Keystore [androidx.biometric.BiometricPrompt.CryptoObject].
 */
class MainActivity : FragmentActivity() {

    private val viewModel: VaultViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Block screenshots and recents previews in release builds; allow screenshots in debug for visual QA
        if (!BuildConfig.DEBUG) {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        }
        enableEdgeToEdge()

        handleUsbIntent(intent)

        setContent {
            VaultKeyApp(
                viewModel = viewModel,
                hostActivity = this
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleUsbIntent(intent)
    }

    private fun handleUsbIntent(intent: Intent?) {
        // Do not auto-claim USB on attach so Chrome/GmsCore retain clean access to the FIDO2 interface
        if (intent?.action == UsbManager.ACTION_USB_DEVICE_ATTACHED) {
            viewModel.refreshUsbDevice()
        }
    }
}
