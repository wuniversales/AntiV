package com.antiv.app.work

import android.content.Context
import androidx.work.WorkManager
import com.antiv.app.engine.UpdateSession

/**
 * Cancelación COMPLETA de la descarga EN CURSO (v1.1.21): la bandera del
 * descargador Y los trabajos manual/reintento de WorkManager. Es la misma
 * vía que UpdateCancelReceiver (notificación).
 *
 * BUG que cierra: el botón "Detener" de la pantalla de Actualizaciones solo
 * ponía la bandera (UpdateSession.cancel), pero un trabajo ENQUEUED/BLOCKED
 * (sin red) no la comprueba nunca y DatabaseUpdateWorker.begin() la resetea
 * al arrancar, así que la descarga salía sola más tarde y "Detener" parecía
 * no hacer nada. Inicio ya hacía la cancelación completa (v1.1.17): ahora
 * las tres vías (pantalla, Inicio y notificación) usan este helper.
 *
 * v1.3.6: ya NO se hace cancelAllWorkByTag(TAG) — eso mataba también el
 * trabajo PERIÓDICO programado según la configuración, y al abrir la app
 * UpdateScheduler lo recreaba: parecía que "se ponía a actualizar" en cada
 * apertura. La descarga en curso se aborta con la bandera
 * (UpdateSession.cancel → DownloadCancelledException) y la programada
 * conserva su próxima cita; si su período ya pasó, la frescura del worker
 * (v1.3.4) decide si toca descargar.
 */
object UpdateCancellation {
    fun stopAll(context: Context) {
        UpdateSession.cancel()
        // v1.4.2: cancelación en caliente de la descarga: la bandera solo se
        // comprueba cada 64 KB y un read bloqueado no salía nunca; esto cierra
        // el socket y la descarga aborta al momento.
        runCatching { com.antiv.app.data.ClamAvDbDownloader.cancelActiveDownload() }
        runCatching {
            val wm = WorkManager.getInstance(context)
            wm.cancelUniqueWork(DatabaseUpdateWorker.MANUAL_UNIQUE_NAME)
            wm.cancelUniqueWork(DatabaseUpdateWorker.RETRY_UNIQUE_NAME)
        }
        // v1.3.0: FIX notificación congelada — al matar el trabajo de
        // WorkManager el worker muere sin pasar por el onFailure del doWork
        // (la cancelación del scope no entra en ese catch), así que la
        // notificación de progreso de la descarga quedaba huérfana para
        // siempre. Se limpia aquí, por la única vía de cancelación.
        runCatching {
            com.antiv.app.ServiceLocator.notifier.clearUpdateProgress()
        }
    }
}
