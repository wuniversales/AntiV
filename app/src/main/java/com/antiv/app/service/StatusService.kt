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

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notifier = ServiceLocator.notifier
        notifier.persistentMode = true
        val ok = runCatching {
            val n = notifier.statusNotification()
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(Notifier.ID_STATUS, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(Notifier.ID_STATUS, n)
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
        // Animación del icono: cambia de fotograma ~1 vez por segundo SOLO mientras
        // hay escaneo o descarga (el sistema limita las actualizaciones de una notificación)
        ticker?.cancel()
        ticker = scope.launch {
            while (true) {
                delay(1000)
                if (ScanSession.ui.value.running || UpdateSession.ui.value.running) {
                    notifier.statusFrame++
                    runCatching { notifier.refreshStatus() }
                }
            }
        }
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
