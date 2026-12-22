package com.antiv.app.data.signatures

import android.content.Context
import com.antiv.app.engine.CvdParser
import com.antiv.app.engine.SignatureIndex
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
 * Orden de carga y límites: daily.cvd completa (amenazas recientes), después
 * custom.cvd completa y por último main.cvd recortada (las bases completas de
 * ClamAV superan los ~1.6M de firmas, demasiado para el heap de un móvil).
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
    suspend fun load(): SignatureIndex? {
        cached?.let { return it }
        val existing = inFlight
        if (existing != null) return existing.await()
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
        if (mainFile().exists()) {
            val before = builder.currentSize
            CvdParser.parse(mainFile(), "main.cvd", builder)?.let {
                mainSeen = it.signatures; main = builder.currentSize - before
            }
        }
        val index = builder.build()
        if (index.isEmpty) {
            cached = null
            return@withLock null
        }
        cached = index
        saveMeta(index.size, builder.seenSignatures, main, daily, custom, mainSeen, dailySeen, customSeen)
        index
    }

    /** Invalida la caché (tras descargar bases nuevas). */
    suspend fun refresh() {
        loadMutex.withLock { cached = null }
        load()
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
        lastUpdateAt = prefs.getLong("last_update_at", 0)
    )

    private fun saveMeta(
        total: Int, totalSeen: Int,
        main: Int, daily: Int, custom: Int,
        mainSeen: Int, dailySeen: Int, customSeen: Int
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
            .apply()
        metaFlowInternal.value = readMeta()
    }

    /** Marca una descarga de bases completada con éxito (solo entonces). */
    fun markUpdated() {
        prefs.edit().putLong("last_update_at", System.currentTimeMillis()).apply()
        metaFlowInternal.value = readMeta()
    }
}
