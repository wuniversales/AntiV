package com.antiv.app.online

import android.content.Context
import com.antiv.app.data.db.EngineIds
import com.antiv.app.engine.Detection
import com.antiv.app.engine.OnlineConfig
import com.antiv.app.engine.EngineOutcome
import com.antiv.app.engine.OnlineNote
import com.antiv.app.engine.Severity
import com.antiv.app.engine.VerdictProvenance
import com.antiv.app.engine.VerdictSource
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/** Resultado normalizado de la consulta de un hash a un servicio. */
sealed class HashVerdict {
    data class Malicious(val label: String, val severity: Severity) : HashVerdict()
    data object Clean : HashVerdict()
    data object NotFound : HashVerdict()
    data object RateLimited : HashVerdict()
    data class Failed(val reason: String) : HashVerdict()
}

/** Resultado normalizado de subir un archivo a un servicio. */
enum class UploadResult { Uploaded, RateLimited, Failed }

/** MetaDefender Cloud: GET /v4/hash/{sha256}, cabecera apikey. */
class MetaDefenderClient(private val apiKey: String) {
    private val client = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(30, TimeUnit.SECONDS)
        .callTimeout(45, TimeUnit.SECONDS).build()

    private val uploadClient = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(120, TimeUnit.SECONDS)
        .callTimeout(180, TimeUnit.SECONDS).build()

    /** POST /v4/file (binario, cabeceras apikey y filename). Límite gratuito documentado: 140 MB. */
    fun upload(file: File): UploadResult = try {
        val body = okhttp3.RequestBody.create(
            "application/octet-stream".toMediaTypeOrNull(), file
        )
        val req = okhttp3.Request.Builder()
            .url("https://api.metadefender.com/v4/file")
            .header("apikey", apiKey)
            .header("filename", file.name)
            .post(body).build()
        uploadClient.newCall(req).execute().use { r ->
            when {
                r.isSuccessful -> UploadResult.Uploaded
                r.code == 429 -> UploadResult.RateLimited
                else -> UploadResult.Failed
            }
        }
    } catch (e: Exception) {
        UploadResult.Failed
    }

    fun check(sha256: String): HashVerdict = try {
        val req = okhttp3.Request.Builder()
            .url("https://api.metadefender.com/v4/hash/$sha256")
            .header("apikey", apiKey).get().build()
        client.newCall(req).execute().use { r ->
            when (r.code) {
                200 -> {
                    val json = JSONObject(r.body?.string() ?: "{}")
                    if (json.has("error")) {
                        HashVerdict.NotFound
                    } else {
                        val sr = json.optJSONObject("scan_results")
                        if (sr == null) {
                            HashVerdict.NotFound
                        } else {
                            val det = sr.optInt("total_detected_avs", 0)
                            val total = sr.optInt("total_avs", 0)
                            if (det > 0) {
                                HashVerdict.Malicious(
                                    "MetaDefender: $det/$total engines flagged",
                                    Severity.forVirusTotal(det)
                                )
                            } else if (total > 0) HashVerdict.Clean else HashVerdict.NotFound
                        }
                    }
                }
                404 -> HashVerdict.NotFound
                429 -> HashVerdict.RateLimited
                401, 403 -> HashVerdict.Failed("credenciales-invalidas")
                else -> HashVerdict.Failed("http-${r.code}")
            }
        }
    } catch (e: Exception) {
        HashVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }
}

/**
 * Kaspersky OpenTIP (https://opentip.kaspersky.com/Help/Doc_data/en-US/HashLookupAPI.htm):
 * GET /api/v1/search/hash?request=, POST /api/v1/scan/file (sandbox). Cabecera x-api-key.
 */
class KasperskyClient(private val apiKey: String) {
    private val client = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(30, TimeUnit.SECONDS)
        .callTimeout(45, TimeUnit.SECONDS).build()
    private val uploadClient = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(120, TimeUnit.SECONDS)
        .callTimeout(180, TimeUnit.SECONDS).build()

    fun check(sha256: String): HashVerdict = try {
        val req = okhttp3.Request.Builder()
            .url("https://opentip.kaspersky.com/api/v1/search/hash?request=$sha256")
            .header("x-api-key", apiKey).get().build()
        client.newCall(req).execute().use { r ->
            when (r.code) {
                200 -> {
                    val json = JSONObject(r.body?.string() ?: "{}")
                    when (json.optString("Zone")) {
                        "Red" -> {
                            val name = json.optJSONArray("DetectionsInfo")?.optJSONObject(0)
                                ?.optString("DetectionName", "")?.takeIf { it.isNotBlank() }
                            HashVerdict.Malicious("Kaspersky: ${name ?: "Malware"}", Severity.HIGH)
                        }
                        "Yellow", "Orange" -> {
                            val name = json.optJSONArray("DetectionsInfo")?.optJSONObject(0)
                                ?.optString("DetectionName", "")?.takeIf { it.isNotBlank() }
                            HashVerdict.Malicious("Kaspersky: ${name ?: "Adware and other"}", Severity.MEDIUM)
                        }
                        "Green" -> HashVerdict.Clean
                        else -> HashVerdict.NotFound
                    }
                }
                404 -> HashVerdict.NotFound
                429 -> HashVerdict.RateLimited
                401, 403 -> HashVerdict.Failed("credenciales-invalidas")
                else -> HashVerdict.Failed("http-${r.code}")
            }
        }
    } catch (e: Exception) {
        HashVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }

    /** Envío al sandbox de Kaspersky (máx. 256 MB según su documentación). */
    fun upload(file: File): UploadResult = try {
        val body = okhttp3.RequestBody.create("application/octet-stream".toMediaTypeOrNull(), file)
        val name = java.net.URLEncoder.encode(file.name, "UTF-8")
        val req = okhttp3.Request.Builder()
            .url("https://opentip.kaspersky.com/api/v1/scan/file?filename=$name")
            .header("x-api-key", apiKey).post(body).build()
        uploadClient.newCall(req).execute().use { r ->
            when {
                r.isSuccessful -> UploadResult.Uploaded
                r.code == 429 -> UploadResult.RateLimited
                else -> UploadResult.Failed
            }
        }
    } catch (e: Exception) {
        UploadResult.Failed
    }
}

/** MalwareBazaar (abuse.ch): POST get_info. Solo conoce malware: "no encontrado" no implica limpio. */
class MalwareBazaarClient(private val authKey: String) {
    private val client = OkHttpClient.Builder()
        .dns(com.antiv.app.data.FallbackDns)
        .connectTimeout(15, TimeUnit.SECONDS).readTimeout(30, TimeUnit.SECONDS)
        .callTimeout(45, TimeUnit.SECONDS).build()

    fun check(sha256: String): HashVerdict = try {
        val body = FormBody.Builder().add("query", "get_info").add("hash", sha256).build()
        val req = okhttp3.Request.Builder()
            .url("https://mb-api.abuse.ch/api/v1/")
            .header("Auth-Key", authKey).post(body).build()
        client.newCall(req).execute().use { r ->
            when (r.code) {
                200 -> {
                    val json = JSONObject(r.body?.string() ?: "{}")
                    when (json.optString("query_status")) {
                        "ok" -> {
                            val sig = json.optJSONArray("data")?.optJSONObject(0)
                                ?.optString("signature", "")?.takeIf { it.isNotBlank() && it != "null" }
                            HashVerdict.Malicious(
                                "MalwareBazaar: ${sig ?: "known malware sample"}", Severity.HIGH
                            )
                        }
                        "hash_not_found", "no_results" -> HashVerdict.NotFound
                        "unknown_auth_key", "user_blacklisted", "unauthorized" ->
                            HashVerdict.Failed("credenciales-invalidas")
                        else -> HashVerdict.Failed("respuesta-invalida")
                    }
                }
                429 -> HashVerdict.RateLimited
                401, 403 -> HashVerdict.Failed("credenciales-invalidas")
                else -> HashVerdict.Failed("http-${r.code}")
            }
        }
    } catch (e: Exception) {
        HashVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }
}

/**
 * Caché por hash, contadores diarios por motor y registro de subidas en
 * cola pendientes de re-consulta (SharedPreferences "antiv_cloud").
 */
class CloudCache(context: Context) {
    val appContext: Context = context.applicationContext
    private val prefs = appContext.getSharedPreferences("antiv_cloud", Context.MODE_PRIVATE)

    /** Veredicto cacheado con su procedencia (motor + instante de guardado). */
    data class CachedVerdict(val engineId: String, val verdict: HashVerdict, val storedAtMs: Long)

    /**
     * Devuelve el veredicto cacheado o null. Formato v2 con fecha de
     * guardado; las entradas v1 (sin fecha) se leen derivándola de la
     * caducidad — ver [CacheEntryCodec].
     */
    @Synchronized
    fun get(sha256: String): CachedVerdict? {
        val entry = CacheEntryCodec.decode(
            prefs.getString("h:$sha256", null), System.currentTimeMillis()
        ) ?: return null
        val v = when (entry.code) {
            "M" -> HashVerdict.Malicious(
                entry.label,
                runCatching { Severity.valueOf(entry.severityName) }.getOrDefault(Severity.MEDIUM)
            )
            "C" -> HashVerdict.Clean
            else -> HashVerdict.NotFound
        }
        return CachedVerdict(entry.engineId, v, entry.storedAtMs)
    }

    /** Guarda el veredicto y devuelve su instante de guardado (procedencia). */
    @Synchronized
    fun put(sha256: String, engine: String, v: HashVerdict): Long {
        val now = System.currentTimeMillis()
        val (code, label, sev) = when (v) {
            is HashVerdict.Malicious -> Triple("M", v.label, v.severity.name)
            HashVerdict.Clean -> Triple("C", "", "")
            HashVerdict.NotFound -> Triple("N", "", "")
            else -> return now
        }
        val entry = CacheEntry(
            code = code, engineId = engine, label = label, severityName = sev,
            storedAtMs = now, expiresAtMs = now + CacheEntryCodec.ttlFor(code)
        )
        prefs.edit().putString("h:$sha256", CacheEntryCodec.encode(entry)).apply()
        trim()
        return now
    }

    @Synchronized
    private fun trim() {
        val all = prefs.all.keys.filter { it.startsWith("h:") }
        if (all.size > 4000) {
            val e = prefs.edit()
            all.take(all.size - 3000).forEach { e.remove(it) }
            e.apply()
        }
    }

    @Synchronized
    fun wasUploaded(sha256: String): Boolean = prefs.contains("u:$sha256")

    @Synchronized
    fun markUploaded(sha256: String) { prefs.edit().putLong("u:$sha256", System.currentTimeMillis()).apply() }

    /** Instante de la subida registrada, o 0 si no consta. */
    @Synchronized
    fun uploadedAt(sha256: String): Long = prefs.getLong("u:$sha256", 0L)

    // ---- Subidas en cola pendientes de re-consulta (clave p:<sha256>) ----

    /**
     * Registra (o fusiona con el existente) un pendiente y programa su
     * re-consulta. También marca la subida para que la caché NotFound no
     * bloquee recoger el veredicto en un reescaneo.
     */
    @Synchronized
    fun registerPending(entry: PendingUpload) {
        val existing = pendingFor(entry.sha256)
        val merged = existing?.mergedWith(entry) ?: entry
        val e = prefs.edit().putString("p:${entry.sha256}", merged.encode())
        if (!prefs.contains("u:${entry.sha256}")) {
            e.putLong("u:${entry.sha256}", merged.queuedAtMs)
        }
        e.apply()
        trimPending()
        com.antiv.app.work.PendingRecheckScheduler.schedule(appContext)
    }

    @Synchronized
    fun pendingFor(sha256: String): PendingUpload? =
        PendingUpload.decode(prefs.getString("p:$sha256", null))

    @Synchronized
    fun pendingUploads(): List<PendingUpload> =
        prefs.all.entries.asSequence()
            .filter { it.key.startsWith("p:") }
            .mapNotNull { PendingUpload.decode(it.value as? String) }
            .sortedBy { it.nextDueMs }
            .toList()

    @Synchronized
    fun updatePending(entry: PendingUpload) {
        prefs.edit().putString("p:${entry.sha256}", entry.encode()).apply()
    }

    @Synchronized
    fun removePending(sha256: String) {
        prefs.edit().remove("p:$sha256").apply()
    }

    /** Próxima re-consulta debida entre los pendientes, o null si no hay. */
    fun nextPendingDueMs(): Long? = pendingUploads().firstOrNull()?.nextDueMs

    @Synchronized
    private fun trimPending() {
        val all = pendingUploads()
        if (all.size > MAX_PENDING) {
            val e = prefs.edit()
            // Se conservan los más recientes; los viejos caducarían igualmente
            all.sortedBy { it.queuedAtMs }.take(all.size - MAX_PENDING)
                .forEach { e.remove("p:${it.sha256}") }
            e.apply()
        }
    }

    private fun dayKey(engine: String) = "q:$engine:" + (System.currentTimeMillis() / DAY)

    @Synchronized
    fun used(engine: String): Int = prefs.getInt(dayKey(engine), 0)

    @Synchronized
    fun addUse(engine: String) {
        val k = dayKey(engine)
        prefs.edit().putInt(k, prefs.getInt(k, 0) + 1).apply()
    }

    /** Marca el motor como agotado hasta el día siguiente (tras un 429 diario). */
    @Synchronized
    fun exhaust(engine: String, forMillis: Long) {
        prefs.edit().putLong("x:$engine", System.currentTimeMillis() + forMillis).apply()
    }

    @Synchronized
    fun isExhausted(engine: String): Boolean = System.currentTimeMillis() < prefs.getLong("x:$engine", 0)

    companion object {
        const val HOUR = 3_600_000L
        const val DAY = 24 * HOUR

        /** Tope del registro de pendientes (los más viejos se descartan). */
        const val MAX_PENDING = 200
    }
}

/**
 * Cadena de consulta por hash en orden fijo: Koodous → VirusTotal →
 * MetaDefender → MalwareBazaar. Salta al siguiente si falta la clave, se agota
 * el cupo (diario o por minuto) o hay error. Se detiene en el primer
 * veredicto (malicioso o conocido-limpio).
 */
class CloudScanner(
    private val config: OnlineConfig,
    private val cache: CloudCache,
    private val uploadAllowed: Boolean
) {
    class Result(
        val detection: HashVerdict.Malicious?,
        val detectionEngine: String?,
        val clean: Boolean,
        val reputationUnknown: Boolean,
        val notes: List<OnlineNote>,
        // v1.4.2: resultado de cada motor consultado (informe detallado)
        val engines: List<EngineOutcome> = emptyList(),
        // Procedencia del veredicto que resolvió (detección o limpio):
        // motor, instante y si vino de la caché o de consulta nueva
        val provenance: VerdictProvenance? = null
    )

    private val koodous = KoodousClient.fromConfig(config)
    private val vt = VirusTotalClient.fromConfig(config)
    private val md = if (config.metaDefenderEnabled && config.metaDefenderKey.isNotBlank())
        MetaDefenderClient(config.metaDefenderKey) else null
    private val kas = if (config.kasperskyEnabled && config.kasperskyKey.isNotBlank())
        KasperskyClient(config.kasperskyKey) else null
    private val mb = if (config.malwareBazaarEnabled && config.malwareBazaarKey.isNotBlank())
        MalwareBazaarClient(config.malwareBazaarKey) else null
    // v1.4.1: motores sin clave (NordVPN hash; el resto sube el archivo)
    private val nordVpn = if (config.nordVpnEnabled) NordVpnClient() else null
    private val jotti = if (config.jottiEnabled) JottiClient() else null
    private val drWeb = if (config.drWebEnabled) DrWebClient() else null
    private val garyshood = if (config.clamAvOnlineEnabled) GaryshoodClient() else null
    private val securezz = if (config.securezzEnabled) SecurezzClient(config.securezzEmail, config.securezzPass) else null

    val hasEngines: Boolean get() = koodous != null || vt != null || md != null || kas != null ||
        mb != null || nordVpn != null || jotti != null || drWeb != null || garyshood != null ||
        securezz != null

    private data class Slot(val id: String, val name: String, val dailyCap: Int, val minGapMs: Long)

    // v1.4.2: nombre visible de un motor a partir de su id (p. ej. en caché)
    private fun displayName(id: String): String = when (id) {
        EngineIds.KOODOUS -> "Koodous"
        EngineIds.VIRUSTOTAL -> "VirusTotal"
        EngineIds.METADEFENDER -> "MetaDefender"
        EngineIds.KASPERSKY -> "Kaspersky"
        EngineIds.MALWAREBAZAAR -> "MalwareBazaar"
        EngineIds.NORDVPN -> "NordVPN"
        EngineIds.JOTTI -> "Jotti"
        EngineIds.DRWEB -> "Dr.Web"
        EngineIds.CLAMAVONLINE -> "ClamAV online"
        EngineIds.SECUREZZ -> "SecureZZ"
        else -> "Online"
    }

    private fun provenance(engineId: String, atMs: Long, source: VerdictSource) =
        VerdictProvenance(engineId, displayName(engineId), atMs, source)

    /**
     * Deja constancia de una subida en cola para re-consultarla después
     * (worker) en vez de perder el veredicto si nadie reescanea.
     */
    private fun registerPending(
        sha256: String, engineId: String, resumeToken: String,
        file: File?, label: String, packageName: String?
    ) {
        val now = System.currentTimeMillis()
        cache.registerPending(
            PendingUpload(
                sha256 = sha256,
                engineId = engineId,
                queuedAtMs = now,
                nextDueMs = RecheckPolicy.initialNextDue(now),
                resumeToken = resumeToken,
                label = label.ifBlank { file?.name ?: "" }.take(80),
                apkPath = file?.absolutePath ?: "",
                packageName = packageName ?: ""
            )
        )
    }

    private suspend fun paced(slot: Slot): Boolean {
        if (cache.isExhausted(slot.id)) return false
        if (slot.dailyCap > 0 && cache.used(slot.id) >= slot.dailyCap) return false
        val m = locks.getOrPut(slot.id) { Mutex() }
        m.withLock {
            val wait = (lastCall[slot.id] ?: 0L) + slot.minGapMs - System.currentTimeMillis()
            if (wait > 0) delay(wait)
            lastCall[slot.id] = System.currentTimeMillis()
        }
        cache.addUse(slot.id)
        return true
    }

    // v1.4.1: file siempre llega si existe en disco; hashOnly marca archivos
    // personales, que NUNCA se suben a los motores con clave (los motores sin
    // clave de subida sí los admiten: el usuario los activó para cualquier tipo)
    suspend fun check(
        sha256: String, file: File?, hashOnly: Boolean, isCancelled: () -> Boolean,
        // Datos de presentación para el registro de pendientes (recheck):
        // sin ellos la detección tardía no sabría qué archivo era
        label: String = "", packageName: String? = null
    ): Result? {
        val notes = ArrayList<OnlineNote>()
        val engineOutcomes = ArrayList<EngineOutcome>()
        // RONDA 2: un NotFound cacheado no debe impedir recoger el
        // veredicto de una muestra ya subida
        cache.get(sha256)?.takeUnless { it.verdict == HashVerdict.NotFound && cache.wasUploaded(sha256) }?.let { cached ->
            val eng = cached.engineId
            val v = cached.verdict
            val prov = provenance(eng, cached.storedAtMs, VerdictSource.CACHE)
            when (v) {
                is HashVerdict.Malicious ->
                    engineOutcomes += EngineOutcome(prov.engineName, EngineOutcome.Kind.DETECTED, v.label, prov)
                HashVerdict.Clean ->
                    engineOutcomes += EngineOutcome(prov.engineName, EngineOutcome.Kind.CLEAN, "", prov)
                else ->
                    engineOutcomes += EngineOutcome(prov.engineName, EngineOutcome.Kind.NOT_FOUND, "", prov)
            }
            // Un veredicto firme (de caché o fresco) resuelve cualquier
            // subida en cola de este hash: ya no hay nada que re-consultar
            if (v is HashVerdict.Malicious || v == HashVerdict.Clean) cache.removePending(sha256)
            return when (v) {
                is HashVerdict.Malicious -> Result(v, eng, false, false, notes, engineOutcomes, prov)
                HashVerdict.Clean -> Result(null, null, true, false, notes, engineOutcomes, prov)
                else -> Result(null, null, false, true, notes, engineOutcomes)
            }
        }
        var answered = false
        var vtNotFound = false
        var anyNotFound = false
        var anyFailure = false

        suspend fun step(slot: Slot, enabled: Boolean, query: () -> HashVerdict): Result? {
            if (!enabled || answered) return null
            if (isCancelled()) return null
            if (!paced(slot)) {
                engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.RATE_LIMITED)
                return null
            }
            val v = query()
            if (isCancelled()) return null
            // Procedencia fresca: el instante en que el motor respondió
            val prov = provenance(slot.id, System.currentTimeMillis(), VerdictSource.FRESH)
            when (v) {
                is HashVerdict.Malicious -> {
                    cache.put(sha256, slot.id, v)
                    cache.removePending(sha256)
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.DETECTED, v.label, prov)
                    answered = true
                    return Result(v, slot.id, false, false, notes, engineOutcomes.toList(), prov)
                }
                HashVerdict.Clean -> {
                    cache.put(sha256, slot.id, v)
                    cache.removePending(sha256)
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.CLEAN, "", prov)
                    answered = true
                    return Result(null, null, true, false, notes, engineOutcomes.toList(), prov)
                }
                HashVerdict.NotFound -> {
                    anyNotFound = true
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.NOT_FOUND, "", prov)
                    if (slot.id == EngineIds.VIRUSTOTAL) vtNotFound = true
                }
                HashVerdict.RateLimited -> {
                    anyFailure = true
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.RATE_LIMITED)
                    // por minuto: pausa corta; el diario se detecta por contador
                    cache.exhaust(slot.id, if (slot.minGapMs >= 10_000) 60_000L else CloudCache.HOUR)
                }
                is HashVerdict.Failed -> {
                    anyFailure = true
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.FAILED, v.reason)
                    if (v.reason == "credenciales-invalidas") cache.exhaust(slot.id, CloudCache.HOUR)
                }
            }
            return null
        }

        step(Slot(EngineIds.NORDVPN, "NordVPN", 0, 1_000), nordVpn != null) { nordVpn!!.check(sha256) }?.let { return it }
        step(Slot(EngineIds.KOODOUS, "Koodous", 0, 1_000), koodous != null) {
            when (val o = koodous!!.checkSha256(sha256)) {
                is KoodousClient.Outcome.Detected ->
                    HashVerdict.Malicious("Koodous detected (${o.rating})", Severity.forSignature(o.rating))
                KoodousClient.Outcome.Clean -> HashVerdict.Clean
                KoodousClient.Outcome.NotFound -> HashVerdict.NotFound
                KoodousClient.Outcome.RateLimited -> HashVerdict.RateLimited
                is KoodousClient.Outcome.Error -> HashVerdict.Failed(o.message)
            }
        }?.let { return it }
        step(Slot(EngineIds.VIRUSTOTAL, "VirusTotal", 480, 15_500), vt != null) {
            when (val o = vt!!.checkSha256(sha256)) {
                is VirusTotalClient.Outcome.Detected ->
                    HashVerdict.Malicious("VirusTotal: ${o.malicious}/${o.engines} engines flagged", Severity.forVirusTotal(o.malicious))
                VirusTotalClient.Outcome.Clean -> HashVerdict.Clean
                VirusTotalClient.Outcome.NotFound -> HashVerdict.NotFound
                VirusTotalClient.Outcome.RateLimited -> HashVerdict.RateLimited
                is VirusTotalClient.Outcome.Error -> HashVerdict.Failed(o.message)
                else -> HashVerdict.Failed("inesperado")
            }
        }?.let { return it }
        step(Slot(EngineIds.METADEFENDER, "MetaDefender", 480, 1_500), md != null) { md!!.check(sha256) }?.let { return it }
        step(Slot(EngineIds.KASPERSKY, "Kaspersky", 0, 1_000), kas != null) {
            kas!!.check(sha256)
        }?.let { return it }
        step(Slot(EngineIds.MALWAREBAZAAR, "MalwareBazaar", 0, 1_000), mb != null) { mb!!.check(sha256) }?.let { return it }

        if (isCancelled()) return null
        // Nadie lo conoce: reputación desconocida. RONDA 2: solo se
        // cachea NotFound si algún motor respondió eso y ninguno falló;
        // «no se pudo preguntar» no es «no encontrado» durante 6 h.
        if (anyNotFound && !anyFailure) cache.put(sha256, "", HashVerdict.NotFound)
        // v1.4.1: motores sin clave que SUBEN el archivo y devuelven veredicto
        // (Jotti, Dr.Web, ClamAV online, SecureZZ). Cualquier tipo de archivo
        // (también personal si el usuario los activó). Si el archivo supera el
        // tope de un servicio se anota y se salta; se para en el primero que
        // acepte el archivo (veredicto o cola).
        var acceptedByNoKey = false
        if (uploadAllowed && file != null && file.exists()) {
            class NoKeyTarget(val slot: Slot, val maxBytes: Long, val run: suspend () -> UploadScanVerdict)
            val noKeyTargets = ArrayList<NoKeyTarget>()
            if (jotti != null) noKeyTargets += NoKeyTarget(
                Slot(EngineIds.JOTTI, "Jotti", 0, 5_000), JOTTI_MAX_BYTES
            ) { jotti.scan(file) }
            if (drWeb != null) noKeyTargets += NoKeyTarget(
                Slot(EngineIds.DRWEB, "Dr.Web", 0, 3_000), DRWEB_MAX_BYTES
            ) { drWeb.scan(file) }
            if (garyshood != null) noKeyTargets += NoKeyTarget(
                Slot(EngineIds.CLAMAVONLINE, "ClamAV online", 0, 3_000), GARYSHOOD_MAX_BYTES
            ) { garyshood.scan(file) }
            if (securezz != null) noKeyTargets += NoKeyTarget(
                Slot(EngineIds.SECUREZZ, "SecureZZ", 0, 3_000), SECUREZZ_MAX_BYTES
            ) { securezz.scan(file) }
            for (t in noKeyTargets) {
                if (isCancelled()) break
                if (file.length() > t.maxBytes) {
                    // aviso claro en el informe, no un error
                    notes += OnlineNote(t.slot.name, OnlineNote.TOO_LARGE)
                    engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.TOO_LARGE)
                    continue
                }
                if (!paced(t.slot)) {
                    engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.RATE_LIMITED)
                    continue
                }
                when (val v = t.run()) {
                    is UploadScanVerdict.Malicious -> {
                        val hv = HashVerdict.Malicious(v.label, v.severity)
                        val prov = provenance(t.slot.id, cache.put(sha256, t.slot.id, hv), VerdictSource.FRESH)
                        cache.markUploaded(sha256)
                        cache.removePending(sha256)
                        notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.DETECTED, v.label, prov)
                        return Result(hv, t.slot.id, false, false, notes, engineOutcomes.toList(), prov)
                    }
                    UploadScanVerdict.Clean -> {
                        val prov = provenance(
                            t.slot.id, cache.put(sha256, t.slot.id, HashVerdict.Clean), VerdictSource.FRESH
                        )
                        cache.markUploaded(sha256)
                        cache.removePending(sha256)
                        notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.CLEAN, "", prov)
                        return Result(null, null, true, false, notes, engineOutcomes.toList(), prov)
                    }
                    is UploadScanVerdict.Queued -> {
                        cache.markUploaded(sha256)
                        // En cola: queda registrado con su token de sondeo
                        // para re-consultar después sin re-subir el archivo
                        registerPending(sha256, t.slot.id, v.resumeToken, file, label, packageName)
                        notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                        notes += OnlineNote(t.slot.name, OnlineNote.PENDING)
                        engineOutcomes += EngineOutcome(
                            t.slot.name, EngineOutcome.Kind.PENDING, "",
                            provenance(t.slot.id, System.currentTimeMillis(), VerdictSource.FRESH)
                        )
                        acceptedByNoKey = true
                    }
                    UploadScanVerdict.RateLimited -> {
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.RATE_LIMITED)
                        cache.exhaust(t.slot.id, CloudCache.HOUR)
                    }
                    is UploadScanVerdict.Failed ->
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.FAILED, v.reason)
                }
                if (acceptedByNoKey) break
            }
        }
        // v1.4.1: subida con respaldo. Orden: Koodous, VirusTotal, MetaDefender;
        // solo servicios con clave; se salta el que esté agotado o supere su
        // límite de tamaño; se para en el primero que acepte el archivo.
        // Los archivos personales (hashOnly) NUNCA se suben a estos motores.
        if (!acceptedByNoKey && !hashOnly && uploadAllowed && file != null && file.exists()) {
            if (cache.wasUploaded(sha256)) {
                notes += OnlineNote("Online", OnlineNote.UPLOADED)
                // Ya subido y aún sin veredicto: el informe lo dice como
                // «en cola desde <fecha>» con el motor que lo aceptó (si
                // consta en el registro; subidas de versiones anteriores
                // solo guardaban la fecha)
                val pending = cache.pendingFor(sha256)
                val queuedAt = pending?.queuedAtMs ?: cache.uploadedAt(sha256)
                if (queuedAt > 0) {
                    val engId = pending?.engineId ?: ""
                    notes += OnlineNote(displayName(engId), OnlineNote.PENDING)
                    engineOutcomes += EngineOutcome(
                        displayName(engId), EngineOutcome.Kind.PENDING, "",
                        provenance(engId, queuedAt, VerdictSource.FRESH)
                    )
                }
            } else {
                class Target(val slot: Slot, val maxBytes: Long, val send: () -> UploadResult)
                val targets = ArrayList<Target>()
                if (koodous != null) targets += Target(
                    Slot(EngineIds.KOODOUS, "Koodous", 0, 1_000), KOODOUS_MAX_UPLOAD_BYTES
                ) { koodous.upload(file, sha256) }
                if (vt != null) targets += Target(
                    Slot(EngineIds.VIRUSTOTAL, "VirusTotal", 480, 15_500), MAX_UPLOAD_BYTES
                ) {
                    when (vt.upload(file)) {
                        VirusTotalClient.Outcome.Uploaded -> UploadResult.Uploaded
                        VirusTotalClient.Outcome.RateLimited -> UploadResult.RateLimited
                        else -> UploadResult.Failed
                    }
                }
                if (md != null) targets += Target(
                    Slot(EngineIds.METADEFENDER, "MetaDefender", 480, 1_500), MD_MAX_UPLOAD_BYTES
                ) { md.upload(file) }
                if (kas != null) targets += Target(
                    Slot(EngineIds.KASPERSKY, "Kaspersky", 0, 1_000), KAS_MAX_UPLOAD_BYTES
                ) { kas.upload(file) }
                var tooLarge = false
                var done = false
                for (t in targets) {
                    if (isCancelled()) break
                    if (file.length() > t.maxBytes) {
                        tooLarge = true
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.TOO_LARGE)
                        continue
                    }
                    if (!paced(t.slot)) {
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.RATE_LIMITED)
                        continue
                    }
                    when (t.send()) {
                        UploadResult.Uploaded -> {
                            cache.markUploaded(sha256)
                            // Muestra enviada: pendiente de re-consulta por
                            // hash (estos motores no dan token de sondeo)
                            registerPending(sha256, t.slot.id, "", file, label, packageName)
                            notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                            engineOutcomes += EngineOutcome(
                                t.slot.name, EngineOutcome.Kind.UPLOADED, "",
                                provenance(t.slot.id, System.currentTimeMillis(), VerdictSource.FRESH)
                            )
                            done = true
                        }
                        UploadResult.RateLimited -> {
                            engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.RATE_LIMITED)
                            cache.exhaust(t.slot.id, if (t.slot.minGapMs >= 10_000) 60_000L else CloudCache.HOUR)
                        }
                        UploadResult.Failed ->
                            engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.FAILED, "")
                    }
                    if (done) break
                }
                if (!done && tooLarge) notes += OnlineNote("Online", OnlineNote.TOO_LARGE)
            }
        }
        return Result(null, null, false, true, notes, engineOutcomes.toList())
    }

    /**
     * Re-consulta las subidas en cola ya debidas y actualiza su estado.
     * Orden por entrada: si hay token de sondeo (Jotti / ClamAV online) se
     * retoma en el mismo servicio sin re-subir; si no, cadena por hash
     * (nunca se re-sube el archivo: check va sin file). Un veredicto firme
     * cierra el pendiente; sin veredicto se reprograma con backoff y se
     * abandona al caducar ([RecheckPolicy]). Devuelve la próxima fecha
     * debida entre los pendientes que queden, o null si no queda ninguno.
     *
     * Limitación honesta: Dr.Web y SecureZZ no dejan token ni consulta
     * por hash; si su análisis quedara en cola (hoy responden en la misma
     * subida o fallan), la re-consulta dependería de que otro motor de la
     * cadena conozca ya el hash.
     */
    suspend fun recheckDue(
        nowMs: Long = System.currentTimeMillis(),
        isTrusted: suspend (String) -> Boolean,
        onDetection: suspend (PendingUpload, HashVerdict.Malicious, VerdictProvenance) -> Unit
    ): Long? {
        // Tope por pasada: la cadena por hash respeta los ritmos por motor
        // (VirusTotal: 15,5 s entre consultas) y el worker no debe eternizarse
        val due = cache.pendingUploads()
            .filter { RecheckPolicy.isDue(it, nowMs) || RecheckPolicy.isExpired(it, nowMs) }
            .take(MAX_RECHECK_PER_RUN)
        for (entry in due) {
            if (RecheckPolicy.isExpired(entry, nowMs)) {
                cache.removePending(entry.sha256)
                continue
            }
            if (isTrusted(entry.sha256)) {
                cache.removePending(entry.sha256)
                continue
            }
            val resumeClient: ((String) -> UploadScanVerdict)? = when {
                entry.resumeToken.isBlank() -> null
                entry.engineId == EngineIds.JOTTI && jotti != null -> jotti::resume
                entry.engineId == EngineIds.CLAMAVONLINE && garyshood != null -> garyshood::resume
                else -> null
            }
            // Sin forma de preguntar (motores desactivados): no se quema el
            // intento; el worker reprogramará y se probará más tarde
            if (resumeClient == null && !hasEngines) continue

            var malicious: HashVerdict.Malicious? = null
            var prov: VerdictProvenance? = null
            val outcome: RecheckOutcome
            if (resumeClient != null) {
                outcome = when (val v = resumeClient(entry.resumeToken)) {
                    is UploadScanVerdict.Malicious -> {
                        malicious = HashVerdict.Malicious(v.label, v.severity)
                        prov = provenance(
                            entry.engineId,
                            cache.put(entry.sha256, entry.engineId, malicious),
                            VerdictSource.FRESH
                        )
                        RecheckOutcome.DETECTED
                    }
                    UploadScanVerdict.Clean -> {
                        cache.put(entry.sha256, entry.engineId, HashVerdict.Clean)
                        RecheckOutcome.CLEAN
                    }
                    is UploadScanVerdict.Queued -> RecheckOutcome.STILL_PENDING
                    UploadScanVerdict.RateLimited, is UploadScanVerdict.Failed ->
                        RecheckOutcome.FAILED
                }
            } else {
                val r = check(
                    entry.sha256, null, hashOnly = true, isCancelled = { false },
                    label = entry.label,
                    packageName = entry.packageName.ifBlank { null }
                )
                outcome = when {
                    r?.detection != null -> {
                        malicious = r.detection
                        prov = r.provenance ?: provenance(
                            r.detectionEngine ?: entry.engineId,
                            System.currentTimeMillis(), VerdictSource.FRESH
                        )
                        RecheckOutcome.DETECTED
                    }
                    r?.clean == true -> RecheckOutcome.CLEAN
                    else -> RecheckOutcome.STILL_PENDING
                }
            }
            if (outcome == RecheckOutcome.DETECTED && malicious != null && prov != null) {
                onDetection(entry, malicious, prov)
            }
            when (val t = RecheckPolicy.onOutcome(entry, outcome, System.currentTimeMillis())) {
                RecheckTransition.Resolved, RecheckTransition.Dropped ->
                    cache.removePending(entry.sha256)
                is RecheckTransition.Retry -> cache.updatePending(t.entry)
            }
        }
        return cache.nextPendingDueMs()
    }

    fun toDetection(
        r: HashVerdict.Malicious, engine: String, pkg: String?, label: String,
        apkPath: String, sha256: String, provenance: VerdictProvenance? = null
    ) = Detection(pkg, label, apkPath, sha256, engine, r.label, r.severity, provenance)

    companion object {
        const val MAX_UPLOAD_BYTES = 32L * 1024 * 1024
        const val KAS_MAX_UPLOAD_BYTES = 256L * 1024 * 1024
        const val MD_MAX_UPLOAD_BYTES = 140L * 1024 * 1024
        // Koodous no documenta un límite: tope prudente propio
        const val KOODOUS_MAX_UPLOAD_BYTES = 100L * 1024 * 1024
        // v1.4.1: topes por servicio según el .desktop de referencia
        const val JOTTI_MAX_BYTES = 250L * 1000 * 1000
        const val DRWEB_MAX_BYTES = 10L * 1000 * 1000
        const val GARYSHOOD_MAX_BYTES = 100L * 1000 * 1000
        const val SECUREZZ_MAX_BYTES = 100L * 1000 * 1000
        /** Pendientes re-consultados por pasada del worker. */
        const val MAX_RECHECK_PER_RUN = 20
        private val locks = java.util.concurrent.ConcurrentHashMap<String, Mutex>()
        private val lastCall = java.util.concurrent.ConcurrentHashMap<String, Long>()
    }
}
