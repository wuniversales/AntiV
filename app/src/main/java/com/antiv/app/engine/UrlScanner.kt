package com.antiv.app.engine

import android.content.Context
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.history.HistoryRepository
import com.antiv.app.data.settings.SettingsRepository
import com.antiv.app.util.Formatters
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * FIX v1.1.17: análisis de una URL introducida por el usuario (pestaña
 * Escanear). Combina tres fuentes:
 *  1. URLhaus (abuse.ch) — base pública de URLs maliciosas, sin clave;
 *  2. descarga del contenido (hasta 20 MB) y análisis local con el motor
 *     ClamAV de las bases instaladas;
 *  3. VirusTotal (solo si el usuario lo activó): envía la URL y consulta
 *     el resultado del análisis (mejor esfuerzo, sin esperas largas).
 * v1.4.2: + Google Safe Browsing, MetaDefender y Kaspersky OpenTIP (si el
 * usuario configuró sus claves) y SecureZZ (inspector de enlaces, sin clave).
 * Cada análisis se guarda en el Historial como sesión de tipo URL.
 */
class UrlScanner(
    private val context: Context,
    private val scanner: HybridScanner,
    private val settingsRepository: SettingsRepository,
    private val externalScope: CoroutineScope
) {

    data class SourceResult(
        val engine: String,
        val malicious: Boolean,
        val detail: String,
        // FIX: una fuente que no pudo evaluarse (descarga fallida, VT en cola,
        // error) NO es "sin amenazas" — la UI la muestra como sin información
        val inconclusive: Boolean = false
    )

    data class State(
        val running: Boolean = false,
        val url: String = "",
        val progress: String = "",
        val finished: Boolean = false,
        val detected: Boolean = false,
        val sources: List<SourceResult> = emptyList(),
        val error: String = ""
    )

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state.asStateFlow()

    private var job: Job? = null

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(45, TimeUnit.SECONDS)
        .build()

    companion object {
        private const val URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"
        private const val VT_URL_API = "https://www.virustotal.com/api/v3/urls"
        private const val MAX_DOWNLOAD_BYTES = 20L * 1024 * 1024
        // v1.3.3: VT tarda 10-60 s en analizar una URL NUEVA; con 3 intentos
        // de 2,5 s el resultado casi siempre era "en cola" → "Sin información"
        private const val VT_POLL_ATTEMPTS = 8
        private const val VT_POLL_DELAY_MS = 3000L
    }

    /** Lanza el análisis (normaliza la URL y valida el esquema). */
    fun scan(input: String) {
        if (_state.value.running) return
        var url = input.trim()
        if (url.isNotEmpty() && !url.startsWith("http://") && !url.startsWith("https://")) {
            url = "https://$url"
        }
        val parsed = android.net.Uri.parse(url)
        val valid = (parsed.scheme == "http" || parsed.scheme == "https") &&
            !parsed.host.isNullOrBlank()
        if (!valid) {
            _state.value = State(error = context.getString(R.string.url_scan_invalid))
            return
        }
        job = externalScope.launch(Dispatchers.IO) {
            _state.value = State(running = true, url = url)
            val sources = ArrayList<SourceResult>()
            var detected = false

            // 1) URLhaus (abuse.ch) — gratuita y sin clave
            runCatching { urlhausCheck(url) }.onSuccess { src ->
                sources += src
                detected = detected || src.malicious
            }.onFailure { e ->
                sources += SourceResult(
                    context.getString(R.string.url_scan_src_urlhaus),
                    false,
                    e.message ?: "error",
                    inconclusive = true
                )
            }

            // 2) descarga + ClamAV local
            val settings = settingsRepository.settings.first()
            val file = runCatching { download(url) }.getOrNull()
            if (file != null && file.length() > 0) {
                val size = Formatters.compactCount(file.length())
                sources += SourceResult(
                    context.getString(R.string.url_scan_src_download),
                    false,
                    context.getString(R.string.url_scan_downloading_fmt, size)
                )
                val result = runCatching {
                    scanner.scanApp(
                        AppTarget(
                            packageName = "url-scan",
                            label = parsed.host ?: url,
                            apkPaths = listOf(file.absolutePath)
                        ),
                        online = null
                    )
                }.getOrNull()
                if (result != null) {
                    val local = when {
                        result.isDetected -> SourceResult(
                            context.getString(R.string.url_scan_src_local),
                            true,
                            result.detections.joinToString(" · ") { it.signature }
                        )
                        !result.error.isNullOrBlank() -> SourceResult(
                            context.getString(R.string.url_scan_src_local),
                            false,
                            result.error,
                            inconclusive = true
                        )
                        else -> SourceResult(
                            context.getString(R.string.url_scan_src_local),
                            false,
                            ""
                        )
                    }
                    sources += local
                    detected = detected || local.malicious
                }
                file.delete()
            } else {
                sources += SourceResult(
                    context.getString(R.string.url_scan_src_download),
                    false,
                    context.getString(R.string.url_scan_no_content),
                    inconclusive = true
                )
            }

            // 3) VirusTotal (opcional, si el usuario configuró la clave)
            if (settings.virusTotalEnabled && settings.virusTotalApiKey.isNotBlank()) {
                runCatching { virusTotalCheck(url, settings.virusTotalApiKey) }.onSuccess { src ->
                    sources += src
                    detected = detected || src.malicious
                }.onFailure { e ->
                    sources += SourceResult(
                        context.getString(R.string.url_scan_src_vt),
                        false,
                        e.message ?: "error",
                        inconclusive = true
                    )
                }
            }

            // 4) Google Safe Browsing (opcional, con clave propia)
            if (settings.safeBrowsingEnabled && settings.safeBrowsingKey.isNotBlank()) {
                runCatching { safeBrowsingCheck(url, settings.safeBrowsingKey) }.onSuccess { src ->
                    sources += src
                    detected = detected || src.malicious
                }.onFailure { e ->
                    sources += SourceResult(
                        context.getString(R.string.url_scan_src_sb),
                        false,
                        e.message ?: "error",
                        inconclusive = true
                    )
                }
            }

            // 5) MetaDefender (OPSWAT, opcional, con clave)
            if (settings.metaDefenderEnabled && settings.metaDefenderKey.isNotBlank()) {
                runCatching { metaDefenderCheck(url, settings.metaDefenderKey) }.onSuccess { src ->
                    sources += src
                    detected = detected || src.malicious
                }.onFailure { e ->
                    sources += SourceResult(
                        context.getString(R.string.url_scan_src_metadefender),
                        false,
                        e.message ?: "error",
                        inconclusive = true
                    )
                }
            }

            // 6) Kaspersky OpenTIP (opcional, con clave)
            if (settings.kasperskyEnabled && settings.kasperskyKey.isNotBlank()) {
                runCatching { kasperskyCheck(url, settings.kasperskyKey) }.onSuccess { src ->
                    sources += src
                    detected = detected || src.malicious
                }.onFailure { e ->
                    sources += SourceResult(
                        context.getString(R.string.url_scan_src_kaspersky),
                        false,
                        e.message ?: "error",
                        inconclusive = true
                    )
                }
            }

            // 7) SecureZZ: inspector de enlaces (sin clave; mismo endpoint que
            // usa su web https://securezz.com/es/link-guard)
            runCatching { securezzCheck(url) }.onSuccess { src ->
                sources += src
                detected = detected || src.malicious
            }.onFailure { e ->
                sources += SourceResult(
                    context.getString(R.string.url_scan_src_securezz),
                    false,
                    e.message ?: "error",
                    inconclusive = true
                )
            }

            // v1.4.2: guarda el análisis en el Historial (una fila por servicio)
            val localNames = setOf(
                context.getString(R.string.url_scan_src_local),
                context.getString(R.string.url_scan_src_download)
            )
            ServiceLocator.historyRepository.saveUrlScan(
                url,
                sources.map {
                    HistoryRepository.UrlScanSource(
                        name = it.engine,
                        malicious = it.malicious,
                        detail = it.detail,
                        inconclusive = it.inconclusive,
                        local = it.engine in localNames
                    )
                }
            )

            _state.value = State(
                finished = true,
                url = url,
                detected = detected,
                sources = sources
            )
        }
    }

    /** Safe Browsing v4 threatMatches:find (clave gratuita de Google Cloud). */
    private fun safeBrowsingCheck(url: String, key: String): SourceResult {
        val name = context.getString(R.string.url_scan_src_sb)
        val payload = org.json.JSONObject().apply {
            put("client", org.json.JSONObject().put("clientId", "antiv").put("clientVersion", "1.4"))
            put("threatInfo", org.json.JSONObject().apply {
                put("threatTypes", org.json.JSONArray(listOf(
                    "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
                )))
                put("platformTypes", org.json.JSONArray(listOf("ANY_PLATFORM")))
                put("threatEntryTypes", org.json.JSONArray(listOf("URL")))
                put("threatEntries", org.json.JSONArray().put(org.json.JSONObject().put("url", url)))
            })
        }
        val request = Request.Builder()
            .url("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + android.net.Uri.encode(key))
            .post(payload.toString().toRequestBody("application/json".toMediaType()))
            .build()
        client.newCall(request).execute().use { r ->
            if (!r.isSuccessful) return SourceResult(name, false, "http-${r.code}", inconclusive = true)
            val json = org.json.JSONObject(r.body?.string() ?: "{}")
            val matches = json.optJSONArray("matches")
            return if (matches != null && matches.length() > 0) {
                SourceResult(name, true, matches.optJSONObject(0)?.optString("threatType") ?: "")
            } else {
                SourceResult(name, false, "")
            }
        }
    }

    /** Cancela el análisis en marcha. */
    fun cancel() {
        job?.cancel()
        job = null
        _state.value = State(error = context.getString(R.string.url_scan_cancelled))
    }

    /** Consulta exacta de la URL en la base pública de URLhaus. */
    private fun urlhausCheck(url: String): SourceResult {
        val body = "url=${android.net.Uri.encode(url, "")}"
            .toRequestBody("application/x-www-form-urlencoded".toMediaType())
        val request = Request.Builder()
            .url(URLHAUS_API)
            .post(body)
            .header("User-Agent", "AntiV/1.1.17 (Android; URL scan)")
            .build()
        client.newCall(request).execute().use { response ->
            val json = JSONObject(response.body?.string().orEmpty())
            return when (json.optString("query_status")) {
                "ok" -> {
                    val detail = buildList {
                        json.optString("threat").takeIf { it.isNotBlank() }?.let { add(it) }
                        json.optString("malware_type").takeIf { it.isNotBlank() }?.let { add(it) }
                    }.joinToString(", ")
                    SourceResult(
                        context.getString(R.string.url_scan_src_urlhaus),
                        true,
                        detail.ifBlank { context.getString(R.string.url_scan_src_listed) }
                    )
                }
                else -> SourceResult(
                    context.getString(R.string.url_scan_src_urlhaus),
                    false,
                    ""
                )
            }
        }
    }

    /** Descarga el contenido de la URL con límite de tamaño. */
    private fun download(url: String): File? {
        val dir = File(context.cacheDir, "url_scan").apply {
            deleteRecursively()
            mkdirs()
        }
        val host = android.net.Uri.parse(url).host ?: "url"
        val name = host.replace(Regex("[^A-Za-z0-9._-]"), "_").take(60) + "_" +
            System.currentTimeMillis() + ".bin"
        val dest = File(dir, name)
        val request = Request.Builder()
            .url(url)
            .header("User-Agent", "AntiV/1.1.17 (Android; URL scan)")
            .build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw IllegalStateException("HTTP ${response.code}")
            }
            val input = response.body?.byteStream() ?: return null
            dest.outputStream().use { out ->
                val buffer = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    total += read
                    if (total > MAX_DOWNLOAD_BYTES) break
                    out.write(buffer, 0, read)
                }
            }
        }
        return if (dest.length() > 0) dest else null
    }

    /** VirusTotal: consulta el veredicto de la URL (mejor esfuerzo).
     *  v1.3.3: ANTES de enviar el análisis se consulta el informe directo de
     *  la URL (`GET /urls/{id}`, id = base64url de la URL sin relleno): casi
     *  todas las URLs ya están en la base de VT y el veredicto llega al
     *  instante — antes se enviaba SIEMPRE un análisis nuevo y solo se
     *  esperaban 7,5 s, con lo que el resultado era siempre "Sin información
     *  (en cola)". Si la URL no está (404) se envía y se espera más. */
    private fun virusTotalCheck(url: String, apiKey: String): SourceResult {
        val urlId = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString(url.toByteArray(Charsets.UTF_8))

        // 1) informe directo: la URL ya es conocida por VirusTotal
        val known = runCatching {
            val request = Request.Builder()
                .url("$VT_URL_API/$urlId")
                .header("x-apikey", apiKey)
                .build()
            client.newCall(request).execute().use { response ->
                if (response.code == 404) return@use null // URL desconocida
                if (!response.isSuccessful) {
                    throw IllegalStateException("HTTP ${response.code}")
                }
                val attrs = JSONObject(response.body?.string().orEmpty())
                    .optJSONObject("data")?.optJSONObject("attributes")
                attrs?.optJSONObject("last_analysis_stats")?.let { statsFrom(it) }
            }
        }.getOrNull()
        if (known != null) return known

        // 2) URL nueva: se envía y se espera el análisis (más paciencia)
        val body = "url=${android.net.Uri.encode(url, "")}"
            .toRequestBody("application/x-www-form-urlencoded".toMediaType())
        val submit = Request.Builder()
            .url(VT_URL_API)
            .post(body)
            .header("x-apikey", apiKey)
            .build()
        val id = client.newCall(submit).execute().use { response ->
            if (!response.isSuccessful) {
                throw IllegalStateException("HTTP ${response.code}")
            }
            JSONObject(response.body?.string().orEmpty())
                .optJSONObject("data")?.optString("id").orEmpty()
        }
        if (id.isBlank()) {
            throw IllegalStateException("sin id de análisis")
        }
        repeat(VT_POLL_ATTEMPTS) {
            val analysis = Request.Builder()
                .url("https://www.virustotal.com/api/v3/analyses/$id")
                .header("x-apikey", apiKey)
                .build()
            client.newCall(analysis).execute().use { response ->
                if (response.isSuccessful) {
                    val attrs = JSONObject(response.body?.string().orEmpty())
                        .optJSONObject("data")?.optJSONObject("attributes")
                    if (attrs?.optString("status") == "completed") {
                        val stats = attrs.optJSONObject("stats")
                        val malicious = stats?.optInt("malicious", 0) ?: 0
                        return SourceResult(
                            context.getString(R.string.url_scan_src_vt),
                            malicious > 0,
                            "$malicious/${stats?.optInt("suspicious", 0) ?: 0} " +
                                context.getString(R.string.url_scan_src_engines)
                        )
                    }
                }
            }
            Thread.sleep(VT_POLL_DELAY_MS)
        }
        return SourceResult(
            context.getString(R.string.url_scan_src_vt),
            false,
            context.getString(R.string.url_scan_src_pending),
            inconclusive = true
        )
    }

    /** Convierte last_analysis_stats de VT en el resultado para la UI. */
    /** MetaDefender Cloud (OPSWAT): reputación de la URL.
     *  Doc: GET https://api.metadefender.com/v4/url/{url-codificada}, header
     *  `apikey`; `lookup_results.detected_by` > 0 = detectada. */
    private fun metaDefenderCheck(url: String, apiKey: String): SourceResult {
        val name = context.getString(R.string.url_scan_src_metadefender)
        val encoded = java.net.URLEncoder.encode(url, "UTF-8")
        val req = Request.Builder()
            .url("https://api.metadefender.com/v4/url/$encoded")
            .header("apikey", apiKey)
            .get().build()
        client.newCall(req).execute().use { r ->
            if (!r.isSuccessful) return SourceResult(name, false, "http-${r.code}", inconclusive = true)
            val json = JSONObject(r.body?.string() ?: "{}")
            val lookup = json.optJSONObject("lookup_results")
                ?: return SourceResult(name, false, "", inconclusive = true)
            val detectedBy = lookup.optInt("detected_by", 0)
            if (detectedBy <= 0) return SourceResult(name, false, "")
            val srcs = lookup.optJSONArray("sources")
            val providers = (0 until (srcs?.length() ?: 0))
                .mapNotNull { srcs?.optJSONObject(it)?.optString("provider", "") }
                .filter { it.isNotBlank() }.distinct().take(3)
            return SourceResult(name, true, providers.joinToString(", ").ifBlank { "detected_by=$detectedBy" })
        }
    }

    /** Kaspersky OpenTIP: reputación de la URL por zonas.
     *  Doc: GET https://opentip.kaspersky.com/api/v1/search/url?request=<url>,
     *  header `x-api-key`; Zone: Red/Orange = peligrosa, Yellow = adware,
     *  Green = limpia, Grey = sin datos. */
    private fun kasperskyCheck(url: String, apiKey: String): SourceResult {
        val name = context.getString(R.string.url_scan_src_kaspersky)
        val req = Request.Builder()
            .url("https://opentip.kaspersky.com/api/v1/search/url?request=" +
                java.net.URLEncoder.encode(url, "UTF-8"))
            .header("x-api-key", apiKey)
            .get().build()
        client.newCall(req).execute().use { r ->
            if (!r.isSuccessful) return SourceResult(name, false, "http-${r.code}", inconclusive = true)
            val json = JSONObject(r.body?.string() ?: "{}")
            return when (json.optString("Zone", "")) {
                "Red" -> SourceResult(name, true, "Red")
                "Orange" -> SourceResult(name, true, "Orange")
                "Yellow" -> SourceResult(name, false, "adware/warez (Yellow)")
                "Green" -> SourceResult(name, false, "")
                // Grey (sin datos) u otra: sin información
                else -> SourceResult(name, false, "", inconclusive = true)
            }
        }
    }

    /** SecureZZ: inspector de enlaces. Endpoint verificado en el JS de su web
     *  (https://securezz.com/es/link-guard): POST /api/scan-url {"url": ...}.
     *  Su propia web marca como no seguro cuando la heurística no es "Seguro",
     *  la base lo contiene (database.encontrado) o una blocklist lo detecta. */
    private fun securezzCheck(url: String): SourceResult {
        val name = context.getString(R.string.url_scan_src_securezz)
        val body = JSONObject().put("url", url).toString()
            .toRequestBody("application/json".toMediaType())
        val req = Request.Builder()
            .url("https://securezz.com/api/scan-url")
            .header("origin", "https://securezz.com")
            .header("referer", "https://securezz.com/es/link-guard")
            .header("User-Agent", "AntiV-Android")
            .post(body).build()
        client.newCall(req).execute().use { r ->
            if (!r.isSuccessful) return SourceResult(name, false, "http-${r.code}", inconclusive = true)
            val json = JSONObject(r.body?.string() ?: "{}")
            val err = json.optString("error", "")
            if (err.isNotBlank()) return SourceResult(name, false, err, inconclusive = true)
            val db = json.optJSONObject("database")
            val heur = json.optJSONObject("heuristica")
            val block = json.optJSONObject("blocklist")
            val dbHit = db?.optBoolean("encontrado", false) == true
            val blockHit = block?.optBoolean("detected", false) == true
            val heurBad = heur != null && heur.optString("status") != "Seguro"
            val detail = when {
                dbHit -> db!!.optString("detalles", "")
                blockHit -> block!!.optJSONArray("categories")?.let { cats ->
                    (0 until cats.length()).joinToString(", ") { cats.optString(it) }
                } ?: ""
                heurBad -> heur!!.optString("status") + ": " + heur.optString("motivo")
                else -> ""
            }
            return SourceResult(name, dbHit || blockHit || heurBad, detail.take(200))
        }
    }

    private fun statsFrom(stats: JSONObject): SourceResult {
        val malicious = stats.optInt("malicious", 0)
        val suspicious = stats.optInt("suspicious", 0)
        return SourceResult(
            context.getString(R.string.url_scan_src_vt),
            malicious > 0,
            "$malicious/$suspicious " + context.getString(R.string.url_scan_src_engines)
        )
    }
}
