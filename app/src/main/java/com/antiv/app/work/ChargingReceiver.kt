package com.antiv.app.work

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import com.antiv.app.CrashReporter
import com.antiv.app.ServiceLocator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit

/**
 * "Escanear al cargar el dispositivo": al enchufar el cargador lanza el
 * escaneo COMPLETO (apps instaladas + archivos, v1.4.1). ACTION_POWER_CONNECTED es un broadcast
 * protegido del sistema exento de las restricciones de broadcasts implícitos
 * de Android 8+, así que un receiver de manifest funciona en todas las
 * versiones. Con enfriamiento de 1 hora para no lanzar escaneos en ciclos
 * de enchufar/desenchufar.
 */
class ChargingReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_POWER_CONNECTED) return
        val pending = goAsync()
        ServiceLocator.appScope.launch(Dispatchers.IO) {
            try {
                val settings = ServiceLocator.settingsRepository.settings.first()
                if (!settings.scanOnCharge) return@launch
                val now = System.currentTimeMillis()
                if (now - settings.lastChargeScanAt < CHARGE_SCAN_COOLDOWN_MS) return@launch
                ServiceLocator.settingsRepository.setLastChargeScanAt(now)
                // Pequeña espera para que el dispositivo se asiente tras conectar
                val request = OneTimeWorkRequestBuilder<ScheduledScanWorker>()
                    .setInitialDelay(30, TimeUnit.SECONDS)
                    // v1.4.1: al cargar = escaneo COMPLETO (apps + archivos)
                    .setInputData(androidx.work.workDataOf(ScheduledScanWorker.KEY_FULL to true))
                    .build()
                WorkManager.getInstance(context).enqueueUniqueWork(
                    CHARGE_SCAN_UNIQUE_NAME,
                    ExistingWorkPolicy.KEEP,
                    request
                )
                CrashReporter.log("escaneo por conexión del cargador programado")
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        const val CHARGE_SCAN_UNIQUE_NAME = "antiv_charge_scan"
        private const val CHARGE_SCAN_COOLDOWN_MS = 60L * 60 * 1000
    }
}
