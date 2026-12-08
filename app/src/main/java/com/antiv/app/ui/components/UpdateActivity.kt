package com.antiv.app.ui.components

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.antiv.app.work.DatabaseUpdateWorker

/**
 * v1.3.6: estado REAL de la actualización de bases, compartido por Inicio,
 * Actualizaciones y Ajustes.
 *
 * BUG que cierra: las tres pantallas observaban el TAG de todo el trabajo de
 * actualización y tomaban el primero sin terminar. El trabajo PERIÓDICO está
 * SIEMPRE "en cola" entre ejecuciones (WorkManager no lo marca nunca como
 * terminado), así que Inicio mostraba "Actualizando bases de datos…" con su
 * barra y su botón Detener EN CADA APERTURA aunque no se estuviera
 * descargando nada. Peor: al pulsar Detener se cancelaba el propio trabajo
 * programado (cancelAllWorkByTag), y en la siguiente apertura reaparecía —
 * el bucle de "cada vez que abro el antivirus se pone a actualizar".
 *
 * Ahora:
 *  - [active] = descarga REAL: manual o reintento pendientes/en curso, o el
 *    periódico EJECUTÁNDOSE ahora mismo.
 *  - [scheduled] = periódico en cola esperando su cita (normal, no molesta);
 *    [nextScheduledAt] da la próxima ejecución (0 = desconocida).
 */
data class UpdateActivity(
    val active: Boolean,
    val scheduled: Boolean,
    val nextScheduledAt: Long,
    val progressFile: String?,
    val progressDone: Long,
    val progressTotal: Long,
    val manualState: WorkInfo.State,
    val manualSignatures: Long
)

@Composable
fun rememberUpdateActivity(context: Context): UpdateActivity {
    val workManager = WorkManager.getInstance(context)
    val periodic by workManager
        .getWorkInfosForUniqueWorkFlow(DatabaseUpdateWorker.PERIODIC_UNIQUE_NAME)
        .collectAsStateWithLifecycle(initialValue = emptyList())
    val manual by workManager
        .getWorkInfosForUniqueWorkFlow(DatabaseUpdateWorker.MANUAL_UNIQUE_NAME)
        .collectAsStateWithLifecycle(initialValue = emptyList())
    val retry by workManager
        .getWorkInfosForUniqueWorkFlow(DatabaseUpdateWorker.RETRY_UNIQUE_NAME)
        .collectAsStateWithLifecycle(initialValue = emptyList())
    return remember(periodic, manual, retry) {
        val periodicInfo = periodic.firstOrNull()
        val manualInfo = manual.firstOrNull()
        val retryInfo = retry.firstOrNull()
        val running = listOfNotNull(periodicInfo, manualInfo, retryInfo)
            .firstOrNull { it.state == WorkInfo.State.RUNNING }
        // Un manual/reintento ENQUEUED descargará en cuanto haya red: sigue
        // contando como descarga activa. El periódico ENQUEUED solo espera su
        // cita — eso es lo normal entre ejecuciones.
        val pendingManual = listOfNotNull(manualInfo, retryInfo).firstOrNull {
            it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.BLOCKED
        }
        val activeInfo = running ?: pendingManual
        val scheduledInfo = periodicInfo?.takeIf { it.state == WorkInfo.State.ENQUEUED }
        UpdateActivity(
            active = activeInfo != null,
            scheduled = scheduledInfo != null,
            nextScheduledAt = scheduledInfo?.nextScheduleTimeMillis ?: 0L,
            progressFile = activeInfo?.progress?.getString(DatabaseUpdateWorker.KEY_FILE),
            progressDone = activeInfo?.progress?.getLong(DatabaseUpdateWorker.KEY_DOWNLOADED, 0L) ?: 0L,
            progressTotal = activeInfo?.progress?.getLong(DatabaseUpdateWorker.KEY_TOTAL, 0L) ?: 0L,
            manualState = manualInfo?.state ?: WorkInfo.State.SUCCEEDED,
            manualSignatures = manualInfo?.outputData?.getLong(DatabaseUpdateWorker.KEY_SIGNATURES, 0L) ?: 0L
        )
    }
}
