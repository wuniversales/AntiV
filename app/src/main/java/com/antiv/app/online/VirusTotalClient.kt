package com.antiv.app.online

import com.antiv.app.data.db.EngineIds
import com.antiv.app.engine.Detection
import com.antiv.app.engine.OnlineConfig
import com.antiv.app.engine.Severity
import okhttp3.OkHttpClient
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Cliente de la API v3 de VirusTotal (https://docs.virustotal.com/reference).
 * Informe de archivo por SHA-256 con cabecera `x-apikey`.
 * Clave gratuita: 4 peticiones/minuto → se detiene el uso al recibir 429.
 */
class VirusTotalClient(private val apiKey: String) {

    sealed class Outcome {
        data class Detected(val malicious: Int, val engines: Int) : Outcome()
        data object Clean : Outcome()
        data object NotFound : Outcome()
        data object RateLimited : Outcome()
        // v1.2.5: resultado de la subida del archivo para análisis
        data object Uploaded : Outcome()
        data object TooLarge : Outcome()
        data class Error(val message: String) : Outcome()
    }

    private val client = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .callTimeout(45, TimeUnit.SECONDS)
        .build()

    // v1.2.5: cliente de subida con tiempos más largos (32 MB por móvil)
    private val uploadClient = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(120, TimeUnit.SECONDS)
        .callTimeout(180, TimeUnit.SECONDS)
        .build()

    fun checkSha256(sha256: String): Outcome {
        if (apiKey.isBlank()) return Outcome.Error("sin-clave")
        return try {
            val request = okhttp3.Request.Builder()
                .url("https://www.virustotal.com/api/v3/files/$sha256")
                .header("x-apikey", apiKey)
                .get()
                .build()
            client.newCall(request).execute().use { response ->
                when (response.code) {
                    200 -> {
                        val json = JSONObject(response.body?.string() ?: "{}")
                        val stats = json.optJSONObject("data")
                            ?.optJSONObject("attributes")
                            ?.optJSONObject("last_analysis_stats")
                        if (stats == null) {
                            Outcome.Error("respuesta-invalida")
                        } else {
                            val malicious = stats.optInt("malicious", 0) + stats.optInt("suspicious", 0)
                            val engines = malicious + stats.optInt("harmless", 0) + stats.optInt("undetected", 0)
                            if (stats.optInt("malicious", 0) > 0) {
                                Outcome.Detected(malicious, engines)
                            } else {
                                Outcome.Clean
                            }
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
     * v1.2.5: sube el archivo para análisis (POST /api/v3/files, multipart).
     * Límite de la API pública gratuita: 32 MB por archivo y 4 peticiones por
     * minuto (compartidas con las consultas por hash) → el llamador respeta
     * el flag rateLimited y comprueba el tamaño ANTES de llamar.
     */
    fun upload(file: File): Outcome {
        if (apiKey.isBlank()) return Outcome.Error("sin-clave")
        return try {
            val body = okhttp3.MultipartBody.Builder()
                .setType(okhttp3.MultipartBody.FORM)
                .addFormDataPart(
                    "file",
                    file.name,
                    okhttp3.RequestBody.create(
                        "application/octet-stream".toMediaTypeOrNull(), file
                    )
                )
                .build()
            val request = okhttp3.Request.Builder()
                .url("https://www.virustotal.com/api/v3/files")
                .header("x-apikey", apiKey)
                .post(body)
                .build()
            uploadClient.newCall(request).execute().use { response ->
                when (response.code) {
                    200 -> Outcome.Uploaded
                    413 -> Outcome.TooLarge
                    429 -> Outcome.RateLimited
                    401, 403 -> Outcome.Error("credenciales-invalidas")
                    else -> Outcome.Error("http-${response.code}")
                }
            }
        } catch (e: Exception) {
            Outcome.Error(e.message ?: e.javaClass.simpleName)
        }
    }

    fun toDetection(outcome: Outcome, packageName: String?, appLabel: String, apkPath: String, sha256: String): Detection? =
        when (outcome) {
            is Outcome.Detected -> Detection(
                packageName = packageName,
                appLabel = appLabel,
                apkPath = apkPath,
                sha256 = sha256,
                engine = EngineIds.VIRUSTOTAL,
                signature = "VirusTotal: ${outcome.malicious}/${outcome.engines} engines flagged",
                severity = Severity.forVirusTotal(outcome.malicious)
            )
            else -> null
        }

    companion object {
        fun fromConfig(config: OnlineConfig): VirusTotalClient? =
            if (config.virusTotalEnabled && config.virusTotalApiKey.isNotBlank()) {
                VirusTotalClient(config.virusTotalApiKey)
            } else {
                null
            }
    }
}
