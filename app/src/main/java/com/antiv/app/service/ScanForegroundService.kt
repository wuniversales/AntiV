package com.antiv.app.service

import android.app.Service
import android.content.Intent
import android.os.IBinder
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.ScanSession
import com.antiv.app.notifications.Notifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Servicio en primer plano que mantiene el proceso vivo mientras hay un
 * escaneo en curso en [ScanSession], con notificación de progreso. Así el
 * escaneo continúa aunque el usuario cambie de pestaña o cierre la app por
 * completo. Se detiene solo cuando el escaneo termina o se cancela.
 */
class ScanForegroundService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var collector: Job? = null
    private var lastNotified = -1
    private var lastNotifiedPaused = false
    // v1.3.2: refrescar también cuando llegue el total del inventario
    private var lastNotifiedTotal = -1

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_STOP_SCAN = "com.antiv.app.action.STOP_SCAN"
        const val ACTION_PAUSE_SCAN = "com.antiv.app.action.PAUSE_SCAN"
        const val ACTION_RESUME_SCAN = "com.antiv.app.action.RESUME_SCAN"
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // FIX v1.1.13/1.1.15: acciones de la notificación → detener/pausar/
        // reanudar. Pausar/reanudar responde al INSTANTE con la notificación
        // ya reconstruida y sale sin rehacer startForeground (antes el reset
        // a "0 apps · Pausar" competía con la actualización del colector y
        // el botón parecía no cambiar a "Continuar").
        when (intent?.action) {
            ACTION_STOP_SCAN -> {
                ScanSession.cancel(fromNotification = true)
                return START_NOT_STICKY
            }
            ACTION_PAUSE_SCAN -> {
                if (!ScanSession.ui.value.running) return START_NOT_STICKY
                ScanSession.pause()
                runCatching {
                    ServiceLocator.notifier.notifyScanProgress(
                        ScanSession.ui.value.done, ScanSession.ui.value.paused, ScanSession.ui.value.total
                    )
                }
                return START_NOT_STICKY
            }
            ACTION_RESUME_SCAN -> {
                if (!ScanSession.ui.value.running) return START_NOT_STICKY
                ScanSession.resume()
                runCatching {
                    ServiceLocator.notifier.notifyScanProgress(
                        ScanSession.ui.value.done, ScanSession.ui.value.paused, ScanSession.ui.value.total
                    )
                }
                return START_NOT_STICKY
            }
        }
        runCatching {
            startForeground(
                ServiceLocator.notifier.scanForegroundId(),
                // v1.3.2: se parte del estado actual (con total si ya está cargado)
                ServiceLocator.notifier.scanForegroundNotification(
                    ScanSession.ui.value.done, ScanSession.ui.value.paused, ScanSession.ui.value.total
                )
            )
        }
        collector?.cancel()
        collector = scope.launch {
            ScanSession.ui.collect { state ->
                when {
                    !state.running -> {
                        if (ServiceLocator.notifier.persistentMode) {
                            // v1.4.2: la notificación fija NO se retira con el servicio
                            runCatching {
                                if (android.os.Build.VERSION.SDK_INT >= 24) {
                                    stopForeground(STOP_FOREGROUND_DETACH)
                                }
                            }
                            ServiceLocator.notifier.refreshStatus()
                        } else {
                            ServiceLocator.notifier.clearScanProgress()
                        }
                        stopSelf()
                    }
                    state.done != lastNotified ||
                        state.paused != lastNotifiedPaused ||
                        // v1.3.2: el total llega al cargarse el inventario
                        state.total != lastNotifiedTotal -> {
                        lastNotified = state.done
                        lastNotifiedPaused = state.paused
                        lastNotifiedTotal = state.total
                        // FIX v1.1.15: un fallo de notificación no debe matar
                        // el colector (con él morían TODAS las actualizaciones)
                        runCatching {
                            ServiceLocator.notifier.notifyScanProgress(state.done, state.paused, state.total)
                        }
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        // Red de seguridad: si el colector de estado no vio el final (proceso
        // parado, error temprano), la notificación de progreso muere con el
        // servicio y no se queda eternamente en "0 apps analizadas"
        if (!ServiceLocator.notifier.persistentMode) ServiceLocator.notifier.clearScanProgress()
        super.onDestroy()
    }
}
