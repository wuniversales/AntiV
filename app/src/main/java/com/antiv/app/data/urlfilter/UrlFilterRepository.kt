package com.antiv.app.data.urlfilter

import android.content.Context
import android.content.SharedPreferences
import com.antiv.app.CrashReporter
import com.antiv.app.R
import com.antiv.app.data.settings.SettingsRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * "Protección activa de URL": gestiona las listas de dominios inseguros.
 * Por defecto descarga https://small.oisd.nl; si el usuario activa el bloqueo
 * de pornografia añade https://nsfw-small.oisd.nl (apagado por defecto), y
 * admite filtros personalizados que el usuario puede añadir o quitar.
 * Las listas se descargan en formato Adblock y se guardan como caché en
 * archivos; el servicio VPN de filtrado DNS consulta [isBlocked] en caliente.
 */
class UrlFilterRepository(
    private val context: Context,
    private val settingsRepository: SettingsRepository
) {

    data class Stats(val blockedTotal: Int = 0, val recent: List<String> = emptyList())

    companion object {
        const val BASE_URL = "https://small.oisd.nl"
        const val PORN_URL = "https://nsfw-small.oisd.nl"
        const val BASE_URL_STRICT = "https://big.oisd.nl"
        const val PORN_URL_STRICT = "https://nsfw.oisd.nl"

        fun adsUrl(level: String) = if (level == "strict") BASE_URL_STRICT else BASE_URL
        fun pornUrl(level: String) = if (level == "strict") PORN_URL_STRICT else PORN_URL

        /** Nombre de host de la lista activa, para textos (small/big, nsfw-small/nsfw). */
        fun adsHost(level: String) = adsUrl(level).removePrefix("https://")
        fun pornHost(level: String) = pornUrl(level).removePrefix("https://")

        private val OISD_HOSTS = setOf("big.oisd.nl", "small.oisd.nl", "nsfw.oisd.nl", "nsfw-small.oisd.nl")

        /** v1.4.1: true si la URL (normalizada: esquema, www, barra final, mayúsculas) es una lista OISD propia. */
        fun isBuiltInOisd(url: String): Boolean {
            var u = url.trim().lowercase()
            u = u.removePrefix("https://").removePrefix("http://").removePrefix("www.")
            u = u.trimEnd('/')
            return u in OISD_HOSTS
        }

        /** Una lista sin refrescar durante 7 días se considera caducada. */
        private const val STALE_MS = 7L * 24 * 60 * 60 * 1000
        private const val MAX_RECENT = 20

        /** Tope de descarga de una lista de filtros (oisd big ronda los 10 MB). */
        private const val MAX_LIST_BYTES = 64L * 1024 * 1024
    }

    private val prefs: SharedPreferences =
        context.getSharedPreferences("urlfilter_stats", Context.MODE_PRIVATE)

    private val client = OkHttpClient.Builder()
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(120, TimeUnit.SECONDS)
        .build()

    // FIX v1.1.18: oisd.nl (Cloudflare) responde HTTP 503 a User-Agents
    // desconocidos en algunas horas y durante la regeneración horaria de la
    // lista; con un UA normal y reintentos con espera se supera la ventana
    private val listUserAgent =
        "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"

    /**
     * Descarga una lista con 3 intentos y espera creciente (2 s, 4 s).
     * Solo HTTPS: una lista por HTTP podría ser manipulada en tránsito
     * (incluidas excepciones @@ que desbloquean dominios) y el tamaño se
     * acota para que una URL personalizada enorme no agote la memoria.
     */
    private fun fetchList(url: String): String {
        require(url.startsWith("https://", ignoreCase = true)) {
            "solo se permiten listas https"
        }
        var lastError: Exception? = null
        repeat(3) { attempt ->
            try {
                val request = Request.Builder()
                    .url(url)
                    .header("User-Agent", listUserAgent)
                    .build()
                client.newCall(request).execute().use { response ->
                    if (!response.isSuccessful) {
                        throw java.io.IOException("HTTP ${response.code}")
                    }
                    val responseBody = response.body
                        ?: throw java.io.IOException("respuesta vacía")
                    if (responseBody.contentLength() > MAX_LIST_BYTES) {
                        throw java.io.IOException("lista demasiado grande")
                    }
                    val body = responseBody.byteStream().use { input ->
                        val out = java.io.ByteArrayOutputStream()
                        val buffer = ByteArray(64 * 1024)
                        var total = 0L
                        while (true) {
                            val n = input.read(buffer)
                            if (n < 0) break
                            total += n
                            if (total > MAX_LIST_BYTES) {
                                throw java.io.IOException("lista demasiado grande")
                            }
                            out.write(buffer, 0, n)
                        }
                        out.toString(Charsets.UTF_8.name())
                    }
                    if (body.isBlank()) {
                        throw java.io.IOException("respuesta vacía")
                    }
                    return body
                }
            } catch (e: Exception) {
                lastError = e
                if (attempt < 2) Thread.sleep(2000L * (attempt + 1))
            }
        }
        throw lastError ?: java.io.IOException("error desconocido")
    }

    private val lock = Mutex()

    @Volatile private var blocked: Set<String> = emptySet()
    @Volatile private var allowed: Set<String> = emptySet()
    @Volatile private var whitelist: Set<String> = emptySet()
    @Volatile private var blacklist: Set<String> = emptySet()

    private val _stats = MutableStateFlow(loadStats())
    val stats: StateFlow<Stats> = _stats

    /** v1.4.1: diagnóstico para saber si el DNS llega al filtro (modo en uso, consultas, dominios cargados). */
    data class Diag(val activeMode: String = "", val queries: Int = 0, val lastQueryAt: Long = 0L, val loadedDomains: Int = 0)

    private val _diag = MutableStateFlow(Diag())
    val diag: StateFlow<Diag> = _diag

    fun setActiveMode(mode: String) {
        _diag.value = Diag(mode, 0, 0L, blocked.size)
    }

    /** Cuenta una consulta DNS recibida por el filtro (aunque no se bloquee). */
    fun recordQuery() {
        val d = _diag.value
        _diag.value = d.copy(queries = d.queries + 1, lastQueryAt = System.currentTimeMillis(), loadedDomains = blocked.size)
    }

    private val _lastError = MutableStateFlow<String?>(null)

    /** Último error de puesta en marcha del filtro (modo, permisos, iptables). */
    val lastError: StateFlow<String?> = _lastError

    fun setLastError(message: String?) {
        _lastError.value = message
    }

    /** Carga las listas desde la caché de disco si aún no están en memoria. */
    suspend fun ensureLoaded() = withContext(Dispatchers.IO) {
        val settings = settingsRepository.settings.first()
        // RONDA 2: cargar solo las listas ACTIVAS; una lista apagada
        // seguía bloqueando desde su caché en disco
        if (blocked.isEmpty()) loadFromCache(activeUrls(settings))
        updateWhitelist(settings.urlFilterWhitelist)
        updateBlacklist(settings.urlFilterBlacklist)
    }

    /** true si nunca se descargaron listas o están caducadas (más de 7 días). */
    suspend fun isStale(): Boolean = withContext(Dispatchers.IO) {
        val settings = settingsRepository.settings.first()
        if (settings.urlFilterDomainsCount == 0L) return@withContext true
        System.currentTimeMillis() - settings.urlFilterLastUpdate > STALE_MS
    }

    /**
     * Descarga y aplica las listas activas: la base (small.oisd.nl), la de
     * pornografia si está activada (nsfw-small.oisd.nl) y las personalizadas.
     * Devuelve los avisos de descargas fallidas (lista vacía si todo fue bien).
     */
    /** Solo personalizadas (v1.1.18): las oisd conservan su fecha. */
    suspend fun refreshLists(onlyCustom: Boolean): List<String> =
        refreshListsInternal(onlyCustom)

    suspend fun refreshLists(): List<String> = refreshListsInternal(false)

    private suspend fun refreshListsInternal(onlyCustom: Boolean): List<String> =
        withContext(Dispatchers.IO) {
        lock.withLock {
            val settings = settingsRepository.settings.first()
            val urls = activeUrls(settings)
            if (urls.isEmpty()) {
                // Ningún filtro activo: se avisa en la tarjeta de Protección
                // y el servicio queda sin listas (no bloquea nada)
                setLastError(context.getString(R.string.url_filter_no_lists))
                blocked = emptySet(); allowed = emptySet()
                return@withContext ArrayList()
            }
            val failures = ArrayList<String>()
            var baseUpdate = 0L
            var pornUpdate = 0L
            var customUpdate = 0L
            // v1.4.2: estado para Pausar / Detener de la pantalla de Actualizaciones
            UrlUpdateSession.begin(urls.size)
            var index = 0
            for (url in urls) {
                if (UrlUpdateSession.isStopRequested()) break
                if (UrlUpdateSession.isPauseRequested()) {
                    // pausa: lo ya descargado se queda y la sesion espera
                    break
                }
                index++
                UrlUpdateSession.step(index, url)
                try {
                    val body = fetchList(url)
                    val result = UrlFilterParser.parse(body)
                    if (result.blocked.isEmpty() && result.allowed.isEmpty()) {
                        failures.add("$url: sin reglas reconocibles")
                    } else {
                        writeCacheAtomic(
                            File(filterDir(), UrlFilterParser.fileNameFor(url)),
                            result.blocked.sorted().joinToString("\n")
                        )
                        writeCacheAtomic(
                            File(filterDir(), UrlFilterParser.allowFileNameFor(url)),
                            result.allowed.sorted().joinToString("\n")
                        )
                        // Fecha por lista (base, pornografia, personalizadas)
                        if (url == adsUrl(settings.urlFilterAdsLevel) && settings.urlFilterAds) baseUpdate = System.currentTimeMillis()
                        else if (url == pornUrl(settings.urlFilterPornLevel) && settings.urlFilterPorn) pornUpdate = System.currentTimeMillis()
                        else customUpdate = System.currentTimeMillis()
                    }
                } catch (e: Exception) {
                    failures.add("$url: ${e.message ?: "error de red"}")
                }
            }
            // v1.4.2: si esta pausada, la sesion se queda en pausa (los botones
            // siguen ahi para poder seguir); si no, termina y los botones se van
            if (!UrlUpdateSession.isPauseRequested()) UrlUpdateSession.finish()
            // Borra las cachés de listas ya no activas (pornografia apagada o
            // filtros personalizados quitados)
            val keep = urls.flatMap {
                listOf(UrlFilterParser.fileNameFor(it), UrlFilterParser.allowFileNameFor(it))
            }.toSet()
            filterDir().listFiles()?.forEach { f ->
                if (f.name.endsWith(".txt") && f.name !in keep) f.delete()
            }
            loadFromCache(urls)
            updateWhitelist(settings.urlFilterWhitelist)
            updateBlacklist(settings.urlFilterBlacklist)
            val count = (blocked.size + allowed.size).toLong()
            val anySuccess = baseUpdate > 0 || pornUpdate > 0 || customUpdate > 0
            if (anySuccess && count > 0) {
                // FIX v1.1.18: cada lista que descargó bien guarda SU fecha
                // aunque otra fallara; un refresco solo de personalizadas
                // conserva las fechas previas de las oisd
                val base = if (onlyCustom || baseUpdate == 0L) {
                    settings.urlFilterBaseUpdate
                } else {
                    baseUpdate
                }
                val porn = if (onlyCustom || pornUpdate == 0L) {
                    settings.urlFilterPornUpdate
                } else {
                    pornUpdate
                }
                settingsRepository.setUrlFilterMeta(
                    count,
                    System.currentTimeMillis(),
                    base,
                    porn
                )
                // FIX v1.1.19: limpia el error anterior — antes un fallo viejo
                // ("las listas llegaron vacías") quedaba en pantalla para
                // siempre aunque las descargas ya funcionasen
                setLastError(null)
            } else {
                // FIX v1.1.17: si el refresco falla NO se mueve la fecha ni
                // se guarda un recuento vacío (antes quedaba "actualizada"
                // con 0 dominios); el motivo se muestra en el ajuste
                setLastError(failures.joinToString("; ").ifBlank {
                    "las listas llegaron vacías"
                })
            }
            CrashReporter.log(
                "filtros de URL: $count dominios" +
                    if (failures.isEmpty()) "" else " (avisos: ${failures.joinToString("; ")})"
            )
            failures
        }
    }

    /**
     * Comprobación en caliente que usa el servicio de filtrado: primero la
     * lista blanca del usuario y las excepciones (@@), después la de bloqueos,
     * con coincidencia exacta o de subdominio (ads.ejemplo.com bloquea con la
     * regla ejemplo.com).
     */
    fun isBlocked(domain: String): Boolean {
        val d = domain.trimEnd('.').lowercase()
        if (d.isEmpty()) return false
        // FIX v1.1.14: la lista negra del usuario decide SIEMPRE primero
        if (blacklist.isNotEmpty() && UrlFilterParser.matches(d, blacklist)) return true
        if (whitelist.isNotEmpty() && UrlFilterParser.matches(d, whitelist)) return false
        if (allowed.isNotEmpty() && UrlFilterParser.matches(d, allowed)) return false
        return UrlFilterParser.matches(d, blocked)
    }

    /** Reemplaza en memoria la lista negra del usuario (dominios limpios). */
    fun updateBlacklist(entries: Set<String>) {
        blacklist = entries.mapNotNull { UrlFilterParser.extractDomain(it) }.toSet()
    }

    /** Reemplaza en memoria la lista blanca del usuario (dominios limpios). */
    fun updateWhitelist(entries: Set<String>) {
        whitelist = entries.mapNotNull { UrlFilterParser.extractDomain(it) }.toSet()
    }

    /** Registra un bloqueo para el contador y la lista de recientes. */
    fun recordBlocked(domain: String) {
        val clean = domain.trimEnd('.').lowercase()
        synchronized(this) {
            val now = System.currentTimeMillis()
            val recent = prefs.getString("recent", "").orEmpty().lines()
                .filter { it.isNotBlank() }
                .toMutableList()
            // v1.4.1: una web lanza varias consultas DNS (A, AAAA, HTTPS, reintentos):
            // el mismo dominio en 10 s cuenta como UN bloqueo, y en la lista queda
            // una sola entrada por dominio (con la hora del último bloqueo)
            val prev = recent.firstOrNull { it.substringBeforeLast('@') == clean }
            val prevTs = prev?.substringAfterLast('@', "")?.toLongOrNull() ?: 0L
            val total = prefs.getInt("blocked_total", 0) + if (now - prevTs < 10_000) 0 else 1
            recent.removeAll { it.substringBeforeLast('@') == clean }
            recent.add(0, "$clean@$now")
            if (recent.size > MAX_RECENT) recent.subList(MAX_RECENT, recent.size).clear()
            prefs.edit()
                .putInt("blocked_total", total)
                .putString("recent", recent.joinToString("\n"))
                .apply()
            _stats.value = Stats(total, recent)
        }
    }

    /** v1.4.1: borra la lista de bloqueos recientes (el contador total se conserva). */
    fun clearRecent() {
        synchronized(this) {
            prefs.edit().putString("recent", "").apply()
            _stats.value = Stats(prefs.getInt("blocked_total", 0), emptyList())
        }
    }

    private fun filterDir(): File = File(context.filesDir, "urlfilter").apply { mkdirs() }

    /** Escritura atómica: si el proceso muere a mitad, la caché vieja queda intacta. */
    private fun writeCacheAtomic(target: File, text: String) {
        val tmp = File(target.parentFile, target.name + ".tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(target)) {
            target.writeText(text)
            tmp.delete()
        }
    }

    private fun activeUrls(settings: com.antiv.app.data.settings.AppSettings): List<String> = buildList {
        if (settings.urlFilterAds) add(adsUrl(settings.urlFilterAdsLevel))
        if (settings.urlFilterPorn) add(pornUrl(settings.urlFilterPornLevel))
        settings.urlFilterCustomUrls.forEach { add(it) }
    }

    private fun loadFromCache(activeUrls: List<String>) {
        val keep = activeUrls.flatMap {
            listOf(UrlFilterParser.fileNameFor(it), UrlFilterParser.allowFileNameFor(it))
        }.toSet()
        val blockedAll = HashSet<String>()
        val allowedAll = HashSet<String>()
        // FIX v1.1.20: la caché se escribe en formato PLANO (un dominio por
        // línea, tal y como sale de UrlFilterParser.parse al descargar);
        // releerla con el parser ABP devolvía SIEMPRE vacío: por eso
        // "Dominios: 0" y "las listas llegaron vacías" tras cada refresco
        filterDir().listFiles { f -> f.name in keep && f.name.startsWith("filter_") }
            ?.forEach { f ->
                blockedAll.addAll(UrlFilterParser.parsePlainDomains(f.readText()))
            }
        filterDir().listFiles { f -> f.name in keep && f.name.startsWith("allow_") }
            ?.forEach { f ->
                allowedAll.addAll(UrlFilterParser.parsePlainDomains(f.readText()))
            }
        blocked = blockedAll
        allowed = allowedAll
    }

    private fun loadStats(): Stats = Stats(
        prefs.getInt("blocked_total", 0),
        prefs.getString("recent", "").orEmpty().lines().filter { it.isNotBlank() }
            .distinctBy { it.substringBeforeLast('@') }
    )
}
