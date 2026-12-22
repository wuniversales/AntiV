package com.antiv.app.data.signatures

import android.content.Context
import com.antiv.app.engine.CvdParser
import com.antiv.app.engine.DiskHashIndex
import com.antiv.app.engine.SignatureIndex
import com.antiv.app.data.extra.extraDb
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File

/**
 * Carga y mantiene el índice de firmas ClamAV en memoria.
 *
 * Orden de carga: daily.cvd y custom.cvd completas en memoria; main.cvd en
 * índice de hashes EN DISCO (todas sus firmas hash consultables sin RAM,
 * generado una vez por versión de main) con sus patrones/lógicas en memoria
 * con topes. Si el índice en disco falta y no se puede generar, respaldo:
 * main.cvd en memoria recortada y priorizada como antes.
 */
class SignatureRepository(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val loadMutex = Mutex()

    @Volatile
    private var cached: SignatureIndex? = null

    @Volatile
    private var inFlight: kotlinx.coroutines.Deferred<SignatureIndex?>? = null

    private val prefs = context.getSharedPreferences("antiv_signatures", Context.MODE_PRIVATE)

    private val metaFlowInternal = MutableStateFlow(readMeta())
    val metaFlow: StateFlow<Meta> = metaFlowInternal

    data class Meta(
        /** Firmas realmente cargadas en el índice (tras topes y expulsiones). */
        val signatures: Int = 0,
        /** Firmas válidas leídas en las bases (antes de los topes de memoria). */
        val signaturesSeen: Int = 0,
        /** Cargadas netas atribuidas a cada base. */
        val mainSigs: Int = 0,
        val dailySigs: Int = 0,
        val customSigs: Int = 0,
        /** Leídas en cada base. */
        val mainSeen: Int = 0,
        val dailySeen: Int = 0,
        val customSeen: Int = 0,
        /** Indicadores de bases extra activadas cargados en el índice. */
        val extraSigs: Int = 0,
        val lastUpdateAt: Long = 0
    )

    fun databaseDir(): File = File(context.filesDir, "databases").apply { mkdirs() }

    fun mainFile(): File = File(databaseDir(), "main.cvd")
    fun dailyFile(): File = File(databaseDir(), "daily.cvd")
    fun customFile(): File = File(databaseDir(), "custom.cvd")

    fun hasDatabases(): Boolean = dailyFile().exists() || mainFile().exists() || customFile().exists()

    /** Índice actual: devuelve la caché o carga desde disco. */
    suspend fun currentIndex(): SignatureIndex? {
        cached?.let { return it }
        return load()
    }

    /** Carga (una sola vez en vuelo) el índice desde los .cvd descargados. */
    suspend fun load(force: Boolean = false): SignatureIndex? {
        if (!force) cached?.let { return it }
        val existing = inFlight
        if (existing != null && !force) return existing.await()
        val deferred = scope.async { loadInternal() }
        inFlight = deferred
        val result = runCatching { deferred.await() }.getOrNull()
        inFlight = null
        return result
    }

    fun loadBlocking(): SignatureIndex? = runBlocking { load() }

    /** Acceso síncrono para proveedores no suspend (bloquea solo la primera carga). */
    fun currentIndexBlocking(): SignatureIndex? = runBlocking { currentIndex() }

    private suspend fun loadInternal(): SignatureIndex? = loadMutex.withLock {
        val builder = SignatureIndex.Builder(SignatureIndex.LoadLimits())
        // 1) daily.cvd completa (recent threats), 2) custom.cvd completa, 3) main.cvd (recortada por los límites)
        // Neto cargado por base = crecimiento del índice durante su parseo
        // (las expulsiones de firmas Win por firmas Android cuentan como
        // sustitución: el total no crece, pero la cobertura útil sí).
        var daily = 0; var main = 0; var custom = 0
        var dailySeen = 0; var mainSeen = 0; var customSeen = 0
        // Bases extra activadas primero: son pequeñas y así los topes de
        // daily/main no las recortan. Deduplicadas entre fuentes con
        // procedencia en el nombre de firma.
        var extra = 0
        runCatching {
            val settings = com.antiv.app.data.settings.SettingsRepository(context)
                .settingsBlocking()
            val extraRepo = com.antiv.app.data.extra.ExtraDatabaseRepository(context)
            val groups = com.antiv.app.data.extra.ExtraSources.Source.entries
                .filter { source ->
                    settings.extraDb(source).enabled
                }
                .map { source -> extraRepo.loadIndicators(source) }
            val beforeExtra = builder.currentSize
            for (indicator in com.antiv.app.data.extra.ExtraSources.merge(groups)) {
                when (indicator.kind) {
                    com.antiv.app.data.extra.ExtraSources.Kind.MD5,
                    com.antiv.app.data.extra.ExtraSources.Kind.SHA1,
                    com.antiv.app.data.extra.ExtraSources.Kind.SHA256 ->
                        builder.addHash(indicator.signatureName, indicator.value)
                    else -> builder.addExtra(
                        indicator.kind.name, indicator.value, indicator.signatureName
                    )
                }
            }
            extra = builder.currentSize - beforeExtra
        }
        if (dailyFile().exists()) {
            val before = builder.currentSize
            CvdParser.parse(dailyFile(), "daily.cvd", builder)?.let {
                dailySeen = it.signatures; daily = builder.currentSize - before
            }
        }
        if (customFile().exists()) {
            val before = builder.currentSize
            CvdParser.parse(customFile(), "custom.cvd", builder)?.let {
                customSeen = it.signatures; custom = builder.currentSize - before
            }
        }
        var diskHashes: DiskHashIndex? = null
        var seenAdjustment = 0
        if (mainFile().exists()) {
            val before = builder.currentSize
            val fingerprint = DiskHashIndex.fingerprintOf(mainFile())
            val indexFile = File(databaseDir(), "main-hashes.idx")
            val existing = DiskHashIndex.open(indexFile, fingerprint)
            if (existing != null) {
                // Índice válido: los hashes de main ya están en disco; el
                // parseo solo aporta patrones/lógicas y el conteo leído.
                builder.hashSink = { _, _ -> }
                CvdParser.parse(mainFile(), "main.cvd", builder)?.let {
                    mainSeen = it.signatures
                }
                builder.hashSink = null
                diskHashes = existing
                main = existing.totalHashes + (builder.currentSize - before)
            } else {
                // Generar el índice durante el parseo (ordenación externa).
                val collector = DiskHashIndex.Collector(databaseDir())
                builder.hashSink = collector::add
                val parsed = CvdParser.parse(mainFile(), "main.cvd", builder)
                builder.hashSink = null
                if (parsed != null) {
                    mainSeen = parsed.signatures
                    diskHashes = collector.finish(indexFile, fingerprint, builder.ignored)
                } else {
                    collector.abort()
                }
                if (diskHashes != null) {
                    main = diskHashes.totalHashes + (builder.currentSize - before)
                } else {
                    // Respaldo: main en memoria con topes priorizados.
                    // (Patrones/lógicas ya cargados; el reparseo los deduplica
                    // y solo añade los hashes que quepan.)
                    seenAdjustment = mainSeen
                    CvdParser.parse(mainFile(), "main.cvd", builder)
                    main = builder.currentSize - before
                }
            }
        }
        val index = builder.build(diskHashes)
        if (index.isEmpty) {
            // RONDA 3: índice nuevo vacío no sustituye al bueno en
            // memoria ni toca las prefs (antes meta() devolvía cifras
            // viejas y la actualización corrupta salía como éxito)
            return@withLock cached
        }
        cached = index
        saveMeta(index.size, builder.seenSignatures - seenAdjustment, main, daily, custom, mainSeen, dailySeen, customSeen, extra)
        index
    }

    /** Recarga tras descargar bases nuevas, sin perder el índice vivo
     *  si el nuevo sale vacío/corrupto (swap solo al confirmar). */
    suspend fun refresh() {
        load(force = true)
    }

    fun meta(): Meta = metaFlowInternal.value

    private fun readMeta(): Meta = Meta(
        signatures = prefs.getInt("signatures", 0),
        signaturesSeen = prefs.getInt("signatures_seen", 0),
        // Claves nuevas: las antiguas (main_sigs…) contaban líneas leídas,
        // no cargadas; no se mezclan para no inflar la cifra tras actualizar.
        mainSigs = prefs.getInt("main_loaded", 0),
        dailySigs = prefs.getInt("daily_loaded", 0),
        customSigs = prefs.getInt("custom_loaded", 0),
        mainSeen = prefs.getInt("main_seen", 0),
        dailySeen = prefs.getInt("daily_seen", 0),
        customSeen = prefs.getInt("custom_seen", 0),
        extraSigs = prefs.getInt("extra_loaded", 0),
        lastUpdateAt = prefs.getLong("last_update_at", 0)
    )

    private fun saveMeta(
        total: Int, totalSeen: Int,
        main: Int, daily: Int, custom: Int,
        mainSeen: Int, dailySeen: Int, customSeen: Int, extra: Int = 0
    ) {
        // OJO: cargar el índice NO es actualizar las bases. Antes saveMeta
        // ponía last_update_at = ahora en cada carga, así que la fecha de
        // "última actualización" mentía y la descarga programada podía
        // saltarse por "bases al día" solo por haber abierto la app.
        prefs.edit()
            .putInt("signatures", total)
            .putInt("signatures_seen", totalSeen)
            .putInt("main_loaded", main)
            .putInt("daily_loaded", daily)
            .putInt("custom_loaded", custom)
            .putInt("main_seen", mainSeen)
            .putInt("daily_seen", dailySeen)
            .putInt("custom_seen", customSeen)
            .putInt("extra_loaded", extra)
            .apply()
        metaFlowInternal.value = readMeta()
    }

    /** Marca una descarga de bases completada con éxito (solo entonces). */
    fun markUpdated() {
        prefs.edit().putLong("last_update_at", System.currentTimeMillis()).apply()
        metaFlowInternal.value = readMeta()
    }
}
