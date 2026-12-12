package com.antiv.app.data.urlfilter

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * v1.4.2: estado de la actualizacion de las listas de bloqueo de URL, para que
 * la pantalla de Actualizaciones pueda mostrar el progreso y ofrecer Pausar y
 * Detener igual que en las bases ClamAV.
 *
 * Pausar se aplica entre listas: la que este descargando termina (asi no se
 * pierde lo bajado) y las siguientes esperan. Seguir vuelve a lanzar el
 * refresco, que se salta las listas ya descargadas en esta misma sesion.
 */
object UrlUpdateSession {

    data class Ui(
        val running: Boolean = false,
        val paused: Boolean = false,
        val done: Int = 0,
        val total: Int = 0,
        val current: String = ""
    )

    private val _ui = MutableStateFlow(Ui())
    val ui: StateFlow<Ui> = _ui.asStateFlow()

    @Volatile private var pauseRequested = false
    @Volatile private var stopRequested = false

    fun isPauseRequested(): Boolean = pauseRequested
    fun isStopRequested(): Boolean = stopRequested

    fun begin(total: Int) {
        pauseRequested = false
        stopRequested = false
        _ui.value = Ui(running = true, total = total)
    }

    fun step(done: Int, current: String) =
        _ui.update { it.copy(done = done, current = current) }

    /** Pausa pedida por el usuario: se para al terminar la lista en curso. */
    fun pause() {
        pauseRequested = true
        _ui.update { it.copy(running = false, paused = true) }
    }

    /** Detener: abandona lo que falte (lo ya descargado se conserva). */
    fun stop() {
        stopRequested = true
        pauseRequested = false
        _ui.update { it.copy(running = false, paused = false, done = 0, total = 0, current = "") }
    }

    fun resume() {
        pauseRequested = false
        stopRequested = false
        _ui.update { it.copy(running = true, paused = false) }
    }

    fun finish() {
        pauseRequested = false
        stopRequested = false
        _ui.update { it.copy(running = false, paused = false, current = "") }
    }
}
