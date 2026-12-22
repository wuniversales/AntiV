package com.antiv.app.work

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.Constraints
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.antiv.app.data.settings.AppSettings
import com.antiv.app.data.extra.extraDb
import java.util.concurrent.TimeUnit

/**
 * Actualización periódica de las bases de firmas según la frecuencia elegida.
 * Restricciones aplicadas:
 *  - "Actualizar solo mientras carga" (por defecto ACTIVA) → setRequiresCharging.
 *  - Red sin medición (Wi-Fi/ethernet): main.cvd + daily.cvd pesan cientos de MB.
 */
object UpdateScheduler {

    // v1.3.6: la UI observa este trabajo por su nombre único (no por TAG:
    // el periódico está siempre "en cola" entre ejecuciones y confundía)
    private const val UNIQUE_NAME = DatabaseUpdateWorker.PERIODIC_UNIQUE_NAME

    fun apply(context: Context, settings: AppSettings) {
        val workManager = WorkManager.getInstance(context)
        applyExtra(context, settings)
        if (!settings.clamavEnabled || settings.dbUpdateIntervalHours <= 0) {
            workManager.cancelUniqueWork(UNIQUE_NAME)
            return
        }
        val constraints = Constraints.Builder()
            .setRequiresCharging(settings.dbUpdateOnlyCharging)
            // FIX v1.1.14: "solo Wi-Fi" (apagado por defecto) → sin la opción
            // la descarga automática corre con cualquier red disponible
            .setRequiredNetworkType(
                if (settings.dbUpdateOnlyWifi) NetworkType.UNMETERED else NetworkType.CONNECTED
            )
            .build()
        val request = PeriodicWorkRequestBuilder<DatabaseUpdateWorker>(
            settings.dbUpdateIntervalHours.toLong(),
            TimeUnit.HOURS
        )
            .addTag(DatabaseUpdateWorker.TAG)
            .setConstraints(constraints)
            // v1.3.4: marca el origen — el worker comprueba la frescura de
            // las bases antes de descargar (solo descarga si son más viejas
            // que el intervalo) y no entra en el bucle de reintentos
            .setInputData(workDataOf(DatabaseUpdateWorker.KEY_SOURCE to "periodic"))
            .build()
        workManager.enqueueUniquePeriodicWork(UNIQUE_NAME, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    /** Periódicas de bases extra, cada una con su frecuencia y restricciones. */
    private fun applyExtra(context: Context, settings: AppSettings) {
        val workManager = WorkManager.getInstance(context)
        for (source in com.antiv.app.data.extra.ExtraSources.Source.entries) {
            val config = settings.extraDb(source)
            val name = ExtraDatabaseWorker.periodicName(source)
            if (!config.enabled || config.intervalHours <= 0) {
                workManager.cancelUniqueWork(name)
                continue
            }
            val constraints = Constraints.Builder()
                .setRequiresCharging(config.chargingOnly)
                .setRequiredNetworkType(
                    if (config.wifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
                )
                .build()
            val request = PeriodicWorkRequestBuilder<ExtraDatabaseWorker>(
                config.intervalHours.toLong(), TimeUnit.HOURS
            )
                .setConstraints(constraints)
                .setInputData(
                    workDataOf(
                        ExtraDatabaseWorker.KEY_SOURCE_ID to source.id,
                        ExtraDatabaseWorker.KEY_ORIGIN to "periodic"
                    )
                )
                .build()
            workManager.enqueueUniquePeriodicWork(
                name, ExistingPeriodicWorkPolicy.UPDATE, request
            )
        }
    }
}
