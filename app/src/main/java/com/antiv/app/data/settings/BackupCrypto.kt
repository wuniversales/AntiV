package com.antiv.app.data.settings

import android.util.Base64
import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * v1.4.1: cifrado del archivo de copia de seguridad con una contraseña del
 * usuario. PBKDF2-HMAC-SHA256 (210 000 iteraciones, sal aleatoria de 16 bytes)
 * deriva una clave AES-256; AES-GCM con IV aleatorio cifra y autentica.
 * Contenedor JSON: {"app":"AntiV-backup","format":1,"kdf":...,"iter":...,"salt":...,"iv":...,"ct":...}
 */
object BackupCrypto {
    const val FORMAT = 1
    private const val ITERATIONS = 210_000

    class BadPassword : Exception()
    class BadFile : Exception()
    class NewerFormat : Exception()

    private fun derive(password: CharArray, salt: ByteArray, iter: Int): SecretKeySpec {
        val spec = PBEKeySpec(password, salt, iter, 256)
        val key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        spec.clearPassword()
        return SecretKeySpec(key, "AES")
    }

    /** true si el archivo es un contenedor cifrado; false si parece JSON de ajustes sin cifrar. */
    fun isEncrypted(file: ByteArray): Boolean = try {
        JSONObject(String(file, Charsets.UTF_8)).optString("app") == "AntiV-backup"
    } catch (e: Exception) { false }

    fun encrypt(plain: String, password: CharArray): ByteArray {
        val rnd = SecureRandom()
        val salt = ByteArray(16).also { rnd.nextBytes(it) }
        val iv = ByteArray(12).also { rnd.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, derive(password, salt, ITERATIONS), GCMParameterSpec(128, iv))
        val ct = c.doFinal(plain.toByteArray(Charsets.UTF_8))
        return JSONObject()
            .put("app", "AntiV-backup")
            .put("format", FORMAT)
            .put("kdf", "PBKDF2-HMAC-SHA256")
            .put("iter", ITERATIONS)
            .put("salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            .put("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
            .put("ct", Base64.encodeToString(ct, Base64.NO_WRAP))
            .toString().toByteArray(Charsets.UTF_8)
    }

    fun decrypt(file: ByteArray, password: CharArray): String {
        val o = try { JSONObject(String(file, Charsets.UTF_8)) } catch (e: Exception) { throw BadFile() }
        if (o.optString("app") != "AntiV-backup") throw BadFile()
        val format = o.optInt("format", 0)
        if (format > FORMAT) throw NewerFormat()
        if (format < 1) throw BadFile()
        val iter = o.optInt("iter", 0)
        if (iter < 10_000 || iter > 5_000_000) throw BadFile()
        return try {
            val salt = Base64.decode(o.getString("salt"), Base64.NO_WRAP)
            val iv = Base64.decode(o.getString("iv"), Base64.NO_WRAP)
            val ct = Base64.decode(o.getString("ct"), Base64.NO_WRAP)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, derive(password, salt, iter), GCMParameterSpec(128, iv))
            String(c.doFinal(ct), Charsets.UTF_8)
        } catch (e: javax.crypto.AEADBadTagException) {
            throw BadPassword()
        } catch (e: Exception) {
            throw BadFile()
        }
    }
}
