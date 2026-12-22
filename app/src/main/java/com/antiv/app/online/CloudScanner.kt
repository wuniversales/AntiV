package com.antiv.app.online

import android.content.Context
import com.antiv.app.data.db.EngineIds
import com.antiv.app.engine.Detection
import com.antiv.app.engine.OnlineConfig
import com.antiv.app.engine.EngineOutcome
import com.antiv.app.engine.OnlineNote
import com.antiv.app.engine.Severity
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

/** Caché por hash y contadores diarios por motor (SharedPreferences "antiv_cloud"). */
class CloudCache(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("antiv_cloud", Context.MODE_PRIVATE)

    /** Devuelve el veredicto cacheado o null. Formato: "tipo|expira|etiqueta|sev". */
    @Synchronized
    fun get(sha256: String): Pair<String, HashVerdict>? {
        val raw = prefs.getString("h:$sha256", null) ?: return null
        val p = raw.split('|', limit = 5)
        if (p.size < 5) return null
        if (System.currentTimeMillis() > (p[1].toLongOrNull() ?: 0)) return null
        val v = when (p[0]) {
            "M" -> HashVerdict.Malicious(p[3], runCatching { Severity.valueOf(p[4]) }.getOrDefault(Severity.MEDIUM))
            "C" -> HashVerdict.Clean
            "N" -> HashVerdict.NotFound
            else -> return null
        }
        return p[2] to v
    }

    @Synchronized
    fun put(sha256: String, engine: String, v: HashVerdict) {
        val (code, ttl, label, sev) = when (v) {
            is HashVerdict.Malicious -> listOf("M", 7 * DAY, v.label.replace('|', '/'), v.severity.name)
            HashVerdict.Clean -> listOf("C", 3 * DAY, "", "")
            HashVerdict.NotFound -> listOf("N", 6 * HOUR, "", "")
            else -> return
        }
        val exp = System.currentTimeMillis() + (ttl as Long)
        prefs.edit().putString("h:$sha256", "$code|$exp|$engine|$label|$sev").apply()
        trim()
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
        val engines: List<EngineOutcome> = emptyList()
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
    suspend fun check(sha256: String, file: File?, hashOnly: Boolean, isCancelled: () -> Boolean): Result? {
        val notes = ArrayList<OnlineNote>()
        val engineOutcomes = ArrayList<EngineOutcome>()
        // RONDA 2: un NotFound cacheado no debe impedir recoger el
        // veredicto de una muestra ya subida
        cache.get(sha256)?.takeUnless { it.second == HashVerdict.NotFound && cache.wasUploaded(sha256) }?.let { (eng, v) ->
            val cachedName = displayName(eng)
            when (v) {
                is HashVerdict.Malicious ->
                    engineOutcomes += EngineOutcome(cachedName, EngineOutcome.Kind.DETECTED, v.label)
                HashVerdict.Clean ->
                    engineOutcomes += EngineOutcome(cachedName, EngineOutcome.Kind.CLEAN)
                else ->
                    engineOutcomes += EngineOutcome(cachedName, EngineOutcome.Kind.NOT_FOUND)
            }
            return when (v) {
                is HashVerdict.Malicious -> Result(v, eng, false, false, notes, engineOutcomes)
                HashVerdict.Clean -> Result(null, null, true, false, notes, engineOutcomes)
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
            when (v) {
                is HashVerdict.Malicious -> {
                    cache.put(sha256, slot.id, v)
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.DETECTED, v.label)
                    answered = true
                    return Result(v, slot.id, false, false, notes, engineOutcomes.toList())
                }
                HashVerdict.Clean -> {
                    cache.put(sha256, slot.id, v)
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.CLEAN)
                    answered = true
                    return Result(null, null, true, false, notes, engineOutcomes.toList())
                }
                HashVerdict.NotFound -> {
                    anyNotFound = true
                    engineOutcomes += EngineOutcome(slot.name, EngineOutcome.Kind.NOT_FOUND)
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
                        cache.put(sha256, t.slot.id, hv)
                        cache.markUploaded(sha256)
                        notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.DETECTED, v.label)
                        return Result(hv, t.slot.id, false, false, notes, engineOutcomes.toList())
                    }
                    UploadScanVerdict.Clean -> {
                        cache.put(sha256, t.slot.id, HashVerdict.Clean)
                        cache.markUploaded(sha256)
                        notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.CLEAN)
                        return Result(null, null, true, false, notes, engineOutcomes.toList())
                    }
                    UploadScanVerdict.Queued -> {
                        cache.markUploaded(sha256)
                        notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                        notes += OnlineNote(t.slot.name, OnlineNote.PENDING)
                        engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.PENDING)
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
                            notes += OnlineNote(t.slot.name, OnlineNote.UPLOADED)
                            engineOutcomes += EngineOutcome(t.slot.name, EngineOutcome.Kind.UPLOADED)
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

    fun toDetection(r: HashVerdict.Malicious, engine: String, pkg: String?, label: String, apkPath: String, sha256: String) =
        Detection(pkg, label, apkPath, sha256, engine, r.label, r.severity)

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
        private val locks = java.util.concurrent.ConcurrentHashMap<String, Mutex>()
        private val lastCall = java.util.concurrent.ConcurrentHashMap<String, Long>()
    }
}
