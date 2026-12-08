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
        val signatures: Int = 0,
        val mainSigs: Int = 0,
        val dailySigs: Int = 0,
        val customSigs: Int = 0,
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
        var daily = 0; var main = 0; var custom = 0
        if (dailyFile().exists()) {
            CvdParser.parse(dailyFile(), "daily.cvd", builder)?.let { daily = it.signatures }
        }
        if (customFile().exists()) {
            CvdParser.parse(customFile(), "custom.cvd", builder)?.let { custom = it.signatures }
        }
        if (mainFile().exists()) {
            CvdParser.parse(mainFile(), "main.cvd", builder)?.let { main = it.signatures }
        }
        val index = builder.build()
        if (index.isEmpty) {
            cached = null
            return@withLock null
        }
        cached = index
        saveMeta(index.size, main, daily, custom)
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
        mainSigs = prefs.getInt("main_sigs", 0),
        dailySigs = prefs.getInt("daily_sigs", 0),
        customSigs = prefs.getInt("custom_sigs", 0),
        lastUpdateAt = prefs.getLong("last_update_at", 0)
    )

    private fun saveMeta(total: Int, main: Int, daily: Int, custom: Int) {
        prefs.edit()
            .putInt("signatures", total)
            .putInt("main_sigs", main)
            .putInt("daily_sigs", daily)
            .putInt("custom_sigs", custom)
            .putLong("last_update_at", System.currentTimeMillis())
            .apply()
        metaFlowInternal.value = readMeta()
    }
}
