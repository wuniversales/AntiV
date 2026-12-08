package com.antiv.app.security

import android.os.SystemClock
import com.antiv.app.data.settings.SettingsRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Estado del bloqueo de la app ("Desbloquear para usar AntiV").
 *
 * La app arranca bloqueada (el estado vive en memoria: si el proceso muere,
 * vuelve a pedirse). Cuándo se vuelve a pedir depende de [mode]:
 *  - "task": se mantiene desbloqueada mientras viva la tarea; se bloquea al
 *    destruirse de verdad la actividad (finalizada o quitada de recientes).
 *  - "1" / "5" / "15": minutos que puede estar en segundo plano.
 *  - "always": cada vez que pasa a segundo plano y vuelve.
 */
class AppLockManager(private val settingsRepository: SettingsRepository) {

    private val _unlocked = MutableStateFlow(false)
    val unlocked: StateFlow<Boolean> = _unlocked.asStateFlow()

    @Volatile
    var mode: String = settingsRepository.appLockModeBlocking()

    private var backgrounded = false
    private var pausedAt = 0L

    fun onResumed() {
        if (backgrounded && _unlocked.value) {
            val lock = when (mode) {
                "always" -> true
                "1", "5", "15" -> {
                    val limit = (mode.toLongOrNull() ?: 0L) * 60_000L
                    SystemClock.elapsedRealtime() - pausedAt >= limit
                }
                else -> false
            }
            if (lock) _unlocked.value = false
        }
        backgrounded = false
    }

    fun onPaused() {
        backgrounded = true
        pausedAt = SystemClock.elapsedRealtime()
    }

    /**
     * Llamado desde MainActivity.onDestroy. Un giro de pantalla o cambio de
     * configuración destruye la actividad con isFinishing = false: no cuenta.
     * Cerrar desde recientes o con "atrás" la finaliza: se bloquea.
     */
    fun onActivityDestroyed(isFinishing: Boolean) {
        if (isFinishing) _unlocked.value = false
    }

    fun unlock() {
        _unlocked.value = true
        backgrounded = false
    }

    fun lockNow() {
        _unlocked.value = false
    }
}
