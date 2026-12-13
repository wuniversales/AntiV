package com.antiv.app.service

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.ScanSession
import com.antiv.app.engine.UpdateSession
import com.antiv.app.notifications.Notifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * v1.4.2: servicio de la NOTIFICACIÓN PERSISTENTE de estado. Solo observa
 * flujos que ya existen (ajustes, detecciones pendientes, ScanSession y
 * UpdateSession) y repinta una única notificación; no hace trabajo propio.
 * Se detiene solo cuando el usuario desactiva la opción.
 */
class StatusService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var job: Job? = null
    private var ticker: Job? = null
    /** v1.4.7: esta instancia ya se puso en primer plano. */
    @Volatile private var fgDone = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notifier = ServiceLocator.notifier
        notifier.persistentMode = true
        // v1.4.7: el mismo objeto mientras el contenido no cambie, y solo una
        // vez por instancia: republicarla la despliega sola en la cortina.
        val ok = runCatching {
            if (!fgDone) {
                val n = notifier.statusForegroundNotification()
                if (Build.VERSION.SDK_INT >= 34) {
                    startForeground(Notifier.ID_STATUS, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                } else {
                    startForeground(Notifier.ID_STATUS, n)
                }
                fgDone = true
            }
        }.isSuccess
        if (!ok) {
            stopSelf()
            return START_NOT_STICKY
        }
        job?.cancel()
        job = scope.launch {
            combine(
                ServiceLocator.settingsRepository.settings,
                ServiceLocator.historyRepository.pendingDetectionCount(),
                ScanSession.ui,
                UpdateSession.ui
            ) { settings, pending, _, _ -> Pair(settings, pending) }
                .collect { (settings, pending) ->
                    if (!settings.persistentNotification) {
                        notifier.persistentMode = false
                        fgDone = false
                        stopForeground(true)
                        stopSelf()
                        return@collect
                    }
                    notifier.statusPending = pending
                    notifier.statusRealtime = settings.realtimeEnabled
                    notifier.statusUrl = settings.urlFilterEnabled
                    notifier.statusFirewall = settings.firewallEnabled
                    runCatching { notifier.refreshStatus() }
                    // limita la frecuencia de repintado (el progreso cambia muy rápido)
                    delay(700)
                }
        }
        // v1.4.8: sin animacion del icono. Republicar cada segundo para mover el
        // fotograma hacia que la tarjeta se desplegara sola.
        ticker?.cancel()
        ticker = null
        return START_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        /** Arranca el servicio si la opción está activa (se puede llamar varias veces). */
        fun startIfEnabled(context: Context) {
            runCatching {
                val enabled = ServiceLocator.settingsRepository.settingsBlocking().persistentNotification
                if (enabled) start(context)
            }
        }

        fun start(context: Context) {
            ServiceLocator.notifier.persistentMode = true
            runCatching { context.startForegroundService(Intent(context, StatusService::class.java)) }
        }
    }
}
