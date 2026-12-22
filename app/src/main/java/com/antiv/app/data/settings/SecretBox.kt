package com.antiv.app.data.settings

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Cifra secretos (claves de API) con AES-GCM y una clave del Android Keystore
 * que no sale del dispositivo. Formato guardado: "enc1:" + base64(iv + cifrado).
 * Los valores antiguos en texto plano se siguen leyendo y se cifran al guardar.
 */
object SecretBox {
    private const val ALIAS = "antiv_secret_key"
    private const val PREFIX = "enc1:"

    @Volatile private var cachedKey: SecretKey? = null

    private fun key(): SecretKey {
        cachedKey?.let { return it }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { cachedKey = it; return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey().also { cachedKey = it }
    }

    fun encrypt(plain: String): String {
        if (plain.isEmpty()) return ""
        return runCatching {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, key())
            val out = c.iv + c.doFinal(plain.toByteArray(Charsets.UTF_8))
            PREFIX + Base64.encodeToString(out, Base64.NO_WRAP)
        }.onFailure {
            // RONDA 2: no caer a texto claro en silencio
            Log.w("AntiV", "SecretBox: no se pudo cifrar, se guarda en claro", it)
        }.getOrDefault(plain) // si el Keystore falla, no se pierde la clave
    }

    fun decrypt(stored: String): String = decryptOrNull(stored) ?: ""

    /** null = había un secreto cifrado y NO se pudo leer (no confundir con «sin clave»). */
    fun decryptOrNull(stored: String): String? {
        if (!stored.startsWith(PREFIX)) return stored // valor antiguo en claro
        return runCatching {
            val raw = Base64.decode(stored.removePrefix(PREFIX), Base64.NO_WRAP)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw, 0, 12))
            String(c.doFinal(raw, 12, raw.size - 12), Charsets.UTF_8)
        }.onFailure {
            Log.w("AntiV", "SecretBox: no se pudo descifrar un secreto guardado", it)
        }.getOrNull()
    }
}
