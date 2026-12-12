package com.antiv.app.engine

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Estado de proceso de la descarga de bases (v1.1.13): observable desde
 * cualquier pantalla y desde la notificación de WorkManager. La cancelación
 * viaja por [cancel]/[isCancelled] y la comprueba ClamAvDbDownloader en cada
 * bloque de 64 KB, así "Detener" corta la descarga a mitad de archivo.
 */
object UpdateSession {

    data class UiState(
        val running: Boolean = false,
        val file: String? = null,
        val bytes: Long = 0,
        val total: Long = 0,
        val cancelled: Boolean = false,
        val finished: Boolean = false,
        val message: String? = null,
        // v1.4.2: % TOTAL de la actualización (todos los archivos); -1 = sin datos de tamaño
        val overallPercent: Int = -1,
        // v1.4.2: actualización en pausa por el usuario (se reanuda con Range)
        val paused: Boolean = false
    )

    private val _ui = MutableStateFlow(UiState())
    val ui: StateFlow<UiState> = _ui.asStateFlow()

    private val cancelFlag = AtomicBoolean(false)

    /** v1.4.2: pausa (distinta de cancelar: conserva el .part y se reanuda). */
    private val pauseFlag = AtomicBoolean(false)

    fun isCancelled(): Boolean = cancelFlag.get()

    fun isPauseRequested(): Boolean = pauseFlag.get()

    /** Pide la pausa: la descarga aborta y el .part se conserva. */
    fun requestPause() {
        pauseFlag.set(true)
    }

    fun clearPause() {
        pauseFlag.set(false)
    }

    /** Estado visible en cuanto se pide la pausa (la notificación deja de girar). */
    fun markPaused() = _ui.update {
        it.copy(running = false, paused = true)
    }

    /** Al pulsar Seguir, la notificación vuelve a mostrar la barra al instante. */
    fun resumeUi() = _ui.update {
        it.copy(running = true, paused = false)
    }

    // v1.4.2: cálculo del % total. Tamaños esperados = los archivos que ya hay en
    // disco (lo que se va a reemplazar); el archivo en curso usa su tamaño real.
    private val order = listOf("main.cvd", "daily.cvd", "custom.cvd")
    private var expected: Map<String, Long> = emptyMap()
    private val finished = HashMap<String, Long>()
    private var curFile: String? = null
    private var curTotal: Long = 0
    private var lastPercent: Int = -1

    fun begin(expectedSizes: Map<String, Long> = emptyMap()) {
        cancelFlag.set(false)
        pauseFlag.set(false)
        synchronized(this) {
            expected = expectedSizes.filterValues { it > 0 }
            finished.clear()
            curFile = null
            curTotal = 0
            lastPercent = -1
        }
        _ui.value = UiState(running = true)
    }

    private fun computePercent(file: String, bytes: Long, total: Long): Int = synchronized(this) {
        if (curFile != file) {
            curFile?.let { if (curTotal > 0) finished[it] = curTotal }
            val idx = order.indexOf(file)
            // archivos anteriores sin progreso (sin cambios / 304): cuentan como completados
            for (i in 0 until idx) {
                val n = order[i]
                if (n !in finished && n in expected) finished[n] = expected[n] ?: 0L
            }
            curFile = file
        }
        curTotal = total
        val names = (expected.keys + file).toSet()
        var sum = 0L
        var done = 0L
        for (n in names) {
            val size = when {
                n == file -> if (total > 0) total else expected[n] ?: -1L
                n in finished -> finished[n] ?: -1L
                else -> expected[n] ?: -1L
            }
            if (size <= 0) return@synchronized -1
            sum += size
            done += when {
                n == file -> bytes.coerceAtMost(size)
                n in finished -> size
                else -> 0L
            }
        }
        if (sum <= 0) return@synchronized -1
        val pct = ((done * 100) / sum).toInt().coerceIn(0, 100)
        lastPercent = maxOf(lastPercent, pct) // nunca retrocede al cambiar de archivo
        lastPercent
    }

    fun progress(file: String, bytes: Long, total: Long) {
        val pct = computePercent(file, bytes, total)
        _ui.update { it.copy(file = file, bytes = bytes, total = total, overallPercent = pct) }
    }

    fun cancel() {
        cancelFlag.set(true)
        pauseFlag.set(false)
        // v1.4.2: running=false YA, para que la notificación persistente quite
        // la línea "Actualizando" y el botón Detener al instante (antes el
        // estado no cambiaba hasta que el worker moría, y parecía roto).
        _ui.update { it.copy(cancelled = true, running = false) }
    }

    fun finish(message: String?) = _ui.update {
        it.copy(running = false, paused = false, finished = true, message = message)
    }
}
