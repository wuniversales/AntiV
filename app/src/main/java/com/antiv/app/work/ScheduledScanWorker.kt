package com.antiv.app.work

import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import com.antiv.app.notifications.Notifier
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.ScanController
import kotlinx.coroutines.flow.first

/**
 * Trabajo del escaneo automático programado.
 * Reagenda la siguiente ejecución ANTES de analizar, para que la cadena no
 * se pierda aunque el escaneo falle o el proceso muera.
 */
class ScheduledScanWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val settings = ServiceLocator.settingsRepository.settings.first()
        ScanScheduler.apply(applicationContext, settings)
        try {
            setForeground(foregroundInfo())
        } catch (_: Throwable) {
            // Sin permiso de servicio en primer plano desde segundo plano: continúa normal
        }
        // v1.4.1: completo si lo lanza "al cargar", o si es el programado, el
        // interruptor "si está cargando → completo" está ON y está cargando;
        // si no, RÁPIDO (solo apps). Nunca dos a la vez (ScanGate).
        val full = inputData.getBoolean(KEY_FULL, false) ||
            (settings.scheduledScanOnlyCharging && isCharging())
        if (full) {
            val job = com.antiv.app.engine.ScanSession.startFull(
                applicationContext, com.antiv.app.data.db.SessionTypes.SCHEDULED
            )
            runCatching { job?.join() } // espera para que el trabajo (y su servicio) vivan
            return Result.success()
        }
        if (com.antiv.app.engine.ScanSession.ui.value.running ||
            !com.antiv.app.engine.ScanGate.tryAcquire()
        ) return Result.success() // ya corre otro escaneo: este se omite
        val summary = try {
            ServiceLocator.scanController.runScheduledScan()
        } finally {
            com.antiv.app.engine.ScanGate.release()
        }
        return when {
            summary.error == null -> Result.success()
            // Sin bases de firmas no tiene sentido reintentar: la actualización
            // es la que trae las bases, no el escaneo
            summary.error == com.antiv.app.engine.ERR_NO_DATABASES -> Result.failure()
            runAttemptCount < 2 -> Result.retry()
            else -> Result.failure()
        }
    }

    private fun isCharging(): Boolean {
        val i = applicationContext.registerReceiver(
            null, android.content.IntentFilter(android.content.Intent.ACTION_BATTERY_CHANGED)
        ) ?: return false
        val status = i.getIntExtra(android.os.BatteryManager.EXTRA_STATUS, -1)
        return status == android.os.BatteryManager.BATTERY_STATUS_CHARGING ||
            status == android.os.BatteryManager.BATTERY_STATUS_FULL ||
            i.getIntExtra(android.os.BatteryManager.EXTRA_PLUGGED, 0) != 0
    }

    companion object {
        const val KEY_FULL = "full_scan"
    }

    override suspend fun getForegroundInfo(): ForegroundInfo = foregroundInfo()

    private fun foregroundInfo(): ForegroundInfo {
        val notification = ServiceLocator.notifier.scanProgressNotification(0)
        return if (Build.VERSION.SDK_INT >= 29) {
            ForegroundInfo(
                ServiceLocator.notifier.scanForegroundId(),
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            ForegroundInfo(ServiceLocator.notifier.scanForegroundId(), notification)
        }
    }
}
