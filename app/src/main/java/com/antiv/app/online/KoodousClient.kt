package com.antiv.app.online

import com.antiv.app.data.db.EngineIds
import com.antiv.app.engine.Detection
import com.antiv.app.engine.OnlineConfig
import com.antiv.app.engine.Severity
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/** Cliente de la API de Koodous (https://docs.koodous.com/api). */
class KoodousClient(private val token: String) {

    sealed class Outcome {
        data object Clean : Outcome()
        data class Detected(val rating: String) : Outcome()
        data object NotFound : Outcome()
        data object RateLimited : Outcome()
        data class Error(val message: String) : Outcome()
    }

    private val client = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .callTimeout(45, TimeUnit.SECONDS)
        .build()

    fun checkSha256(sha256: String): Outcome {
        if (token.isBlank()) return Outcome.Error("sin-token")
        return try {
            val request = okhttp3.Request.Builder()
                .url("https://developer.koodous.com/apks/$sha256")
                .header("Authorization", "Token $token")
                .get()
                .build()
            client.newCall(request).execute().use { response ->
                when (response.code) {
                    200 -> {
                        val json = JSONObject(response.body?.string() ?: "{}")
                        if (json.optBoolean("is_detected", false) || json.optBoolean("detected", false)) {
                            val rating = json.optString("rating", "").ifBlank {
                                if (json.optString("analyst_verdict", "") == "MALICIOUS") "malicious" else "detected"
                            }
                            Outcome.Detected(rating)
                        } else {
                            Outcome.Clean
                        }
                    }
                    404 -> Outcome.NotFound
                    429 -> Outcome.RateLimited
                    401, 403 -> Outcome.Error("credenciales-invalidas")
                    else -> Outcome.Error("http-${response.code}")
                }
            }
        } catch (e: Exception) {
            Outcome.Error(e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * Subida de un APK (API de Koodous, formato SIN verificar en un dispositivo):
     * GET /apks/{sha256}/get_upload_url/ devuelve un enlace de subida (válido 1 h)
     * y el archivo se envía a ese enlace. Soporta respuesta {"upload_url"|"url"}
     * con PUT, o con "fields" (POST multipart tipo S3).
     */
    fun upload(file: java.io.File, sha256: String): UploadResult {
        if (token.isBlank()) return UploadResult.Failed
        return try {
            val req = okhttp3.Request.Builder()
                .url("https://developer.koodous.com/apks/$sha256/get_upload_url/")
                .header("Authorization", "Token $token").get().build()
            val (code, text) = client.newCall(req).execute().use { it.code to (it.body?.string() ?: "") }
            when (code) {
                429 -> return UploadResult.RateLimited
                401, 403 -> return UploadResult.Failed
                200 -> Unit
                else -> return UploadResult.Failed
            }
            val trimmed = text.trim()
            var url = ""
            var fields: JSONObject? = null
            if (trimmed.startsWith("{")) {
                val j = JSONObject(trimmed)
                url = j.optString("upload_url").ifBlank { j.optString("url") }
                fields = j.optJSONObject("fields")
            } else {
                url = trimmed.trim('"')
            }
            if (!url.startsWith("https://")) return UploadResult.Failed
            val media = "application/octet-stream".toMediaTypeOrNull()
            val upReq = if (fields != null) {
                val mb = okhttp3.MultipartBody.Builder().setType(okhttp3.MultipartBody.FORM)
                fields.keys().forEach { k -> mb.addFormDataPart(k, fields.optString(k)) }
                mb.addFormDataPart("file", file.name, okhttp3.RequestBody.create(media, file))
                okhttp3.Request.Builder().url(url).post(mb.build()).build()
            } else {
                okhttp3.Request.Builder().url(url)
                    .put(okhttp3.RequestBody.create(media, file)).build()
            }
            uploadClient.newCall(upReq).execute().use { r ->
                if (r.isSuccessful) UploadResult.Uploaded
                else if (r.code == 429) UploadResult.RateLimited
                else UploadResult.Failed
            }
        } catch (e: Exception) {
            UploadResult.Failed
        }
    }

    private val uploadClient = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(120, TimeUnit.SECONDS)
        .callTimeout(180, TimeUnit.SECONDS)
        .build()

    /** Convierte un resultado Koodous en una detección (si lo hay). */
    fun toDetection(outcome: Outcome, packageName: String?, appLabel: String, apkPath: String, sha256: String): Detection? =
        when (outcome) {
            is Outcome.Detected -> Detection(
                packageName = packageName,
                appLabel = appLabel,
                apkPath = apkPath,
                sha256 = sha256,
                engine = EngineIds.KOODOUS,
                signature = "Koodous detected (${outcome.rating})",
                severity = Severity.forSignature(outcome.rating)
            )
            else -> null
        }

    companion object {
        fun fromConfig(config: OnlineConfig): KoodousClient? =
            if (config.koodousEnabled && config.koodousToken.isNotBlank()) KoodousClient(config.koodousToken) else null
    }
}
