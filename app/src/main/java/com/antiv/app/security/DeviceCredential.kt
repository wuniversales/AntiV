package com.antiv.app.security

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.antiv.app.R

/**
 * Confirmación de la credencial del dispositivo (PIN, patrón, contraseña o
 * biometría) para desbloquear AntiV.
 *
 *  - Android 10 (API 29): BiometricPrompt no admite DEVICE_CREDENTIAL, así que
 *    se usa KeyguardManager.createConfirmDeviceCredentialIntent.
 *  - Android 11+ (API 30+): BiometricPrompt con BIOMETRIC_WEAK o
 *    DEVICE_CREDENTIAL.
 */
object DeviceCredential {

    fun isDeviceSecure(context: Context): Boolean {
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        return keyguard.isDeviceSecure
    }

    /** Intent para API 29 (devuelve null si no hay credencial configurada). */
    fun createApi29Intent(context: Context, title: String, description: String): Intent? {
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        if (!keyguard.isDeviceSecure) return null
        return keyguard.createConfirmDeviceCredentialIntent(title, description)
    }

    /** Flujo BiometricPrompt para API 30+ con los textos del bloqueo de la app. */
    fun authenticate(activity: FragmentActivity, onSuccess: () -> Unit, onError: (String?) -> Unit) =
        authenticate(
            activity,
            activity.getString(R.string.lock_title),
            activity.getString(R.string.lock_subtitle),
            onSuccess, onError
        )

    /** v1.4.1: mismo flujo con título y descripción propios (p. ej. mostrar clave). */
    fun authenticate(
        activity: FragmentActivity,
        title: String,
        description: String,
        onSuccess: () -> Unit,
        onError: (String?) -> Unit
    ) {
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onSuccess()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                    errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON
                onError(if (cancelled) null else errString.toString())
            }
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setDescription(description)
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_WEAK or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .build()
        prompt.authenticate(info)
    }
}
