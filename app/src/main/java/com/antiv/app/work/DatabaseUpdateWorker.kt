package com.antiv.app.work

import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import androidx.work.Constraints
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import com.antiv.app.CrashReporter
import com.antiv.app.ServiceLocator
import com.antiv.app.data.ClamAvDbDownloader
import com.antiv.app.engine.UpdateSession
import com.antiv.app.R
import java.util.concurrent.TimeUnit
import com.antiv.app.notifications.Notifier
import com.antiv.app.util.Formatters
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Descarga main.cvd y daily.cvd de ClamAV y recarga el motor de firmas.
 * Publica el progreso con setProgress y el resultado con outputData para que
 * la pantalla de Actualizaciones lo observe en vivo (incluso reabrindo la
 * app, porque WorkManager conserva el trabajo).
 */
class DatabaseUpdateWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        // RONDA 2: manual, periódica y reintento son trabajos únicos
        // distintos y podían descargar a la vez sobre los mismos .part.
        // Una sola descarga por proceso; las demás esperan su turno.
        return downloadMutex.withLock { doWorkLocked() }
    }

    private suspend fun doWorkLocked(): Result {
        try {
            setForeground(getForegroundInfo())
        } catch (_: Throwable) {
            // Sin permiso FGS en segundo plano: la descarga continúa como trabajo normal
        }
        val settings = ServiceLocator.settingsRepository.settings.first()
        if (!settings.clamavEnabled) return Result.success()
        // v1.3.4: origen del disparo (manual/reintento/programado). El trabajo
        // encolado por versiones anteriores llega sin datos → se trata como
        // programado, que es el más conservador.
        val source = inputData.getString(KEY_SOURCE) ?: "periodic"
        // v1.3.4: la descarga PROGRAMADA solo arranca si las bases son más
        // viejas que el intervalo configurado. Antes, cualquier despertar del
        // trabajo periódico (o de un reintento en bucle tras un fallo) volvía
        // a descargar cientos de MB nada más abrir la app con red disponible.
        if (source == "periodic") {
            val last = ServiceLocator.signatureRepository.meta().lastUpdateAt
            val intervalMs = settings.dbUpdateIntervalHours.toLong() * 3600_000L
            if (last > 0 && intervalMs > 0 &&
                System.currentTimeMillis() - last < intervalMs
            ) {
                CrashReporter.log("update omitida: bases al día (última hace ${(System.currentTimeMillis() - last) / 60000} min)")
                return Result.success()
            }
        }
        // FIX v1.1.13: sesión de proceso compartida con la UI y la notificación
        UpdateSession.begin(
            runCatching {
                val dir = ServiceLocator.signatureRepository.databaseDir()
                val names = mutableListOf("main.cvd", "daily.cvd")
                if (settings.customDbUrl.isNotBlank()) names += "custom.cvd"
                names.associateWith { java.io.File(dir, it).takeIf { f -> f.exists() }?.length() ?: 0L }
            }.getOrDefault(emptyMap())
        )
        var lastNotificationAt = 0L
        val result = ServiceLocator.databaseManager.updateDatabases(
            settings.customDbUrl,
            onProgress = { progress ->
                UpdateSession.progress(progress.file, progress.downloadedBytes, progress.totalBytes)
                setProgress(
                    workDataOf(
                        KEY_FILE to progress.file,
                        KEY_DOWNLOADED to progress.downloadedBytes,
                        KEY_TOTAL to progress.totalBytes
                    )
                )
                // Refresca la notificación de descarga (throttle 1 s)
                val now = System.currentTimeMillis()
                if (now - lastNotificationAt > 1000) {
                    lastNotificationAt = now
                    runCatching {
                        setForeground(getForegroundInfo(progress))
                    }
                }
            },
            isCancelled = { UpdateSession.isCancelled() }
        )
        return result.fold(
            onSuccess = { signatures ->
                // v1.4.2: avisa de que terminó la actualización MANUAL y el reintento de una manual fallida; la programada no
                if (source == "manual" || source == "retry") {
                    ServiceLocator.notifier.updateFinished(Formatters.compactCount(signatures.toLong()))
                }
                UpdateSession.finish(null)
                CrashReporter.log("update OK: ${ClamAvDbDownloader.lastSummary.ifBlank { "sin detalles" }}")
                WorkManager.getInstance(applicationContext).cancelUniqueWork(RETRY_UNIQUE_NAME)
                ServiceLocator.settingsRepository.setUpdateErrorState(null, 0L)
                // El resultado viaja en el Data del propio Result (2.9)
                Result.success(workDataOf(KEY_SIGNATURES to signatures.toLong()))
            },
            onFailure = { error ->
                if (UpdateSession.isPauseRequested()) {
                    // v1.4.2: pausa del usuario. El .part se conserva, así que al
                    // reanudar se continúa con Range donde se quedó.
                    UpdateSession.markPaused()
                    CrashReporter.log("update en pausa por el usuario")
                    Result.success()
                } else if (error is com.antiv.app.data.DownloadCancelledException || UpdateSession.isCancelled()) {
                    // Cancelada por el usuario: sin reintentos ni aviso de error
                    ServiceLocator.notifier.notifyUpdateCancelled()
                    UpdateSession.finish(applicationContext.getString(R.string.update_cancelled))
                    CrashReporter.log("update cancelada por el usuario")
                    Result.success()
                } else {
                    val message = error.message ?: error.javaClass.simpleName
                    // v1.4.2: el error solo se avisa en la actualización MANUAL; en reintentos
                    // y programadas se calla (la siguiente automática lo volverá a intentar)
                    if (source == "manual") ServiceLocator.notifier.notifyUpdateFailure(message)
                    UpdateSession.finish(message)
                    CrashReporter.log("update falló: $message")
                    // v1.3.4: la descarga PROGRAMADA no entra en el bucle de
                    // reintentos — antes Result.retry() dejaba el periódico
                    // en estado RETRY con backoff corto y cada apertura de la
                    // app con red volvía a lanzar la descarga. Ahora cada
                    // fallo espera a la próxima cita del intervalo.
                    if (source == "periodic") {
                        ServiceLocator.settingsRepository.setUpdateErrorState(message, 0L)
                        Result.failure(workDataOf(KEY_ERROR to message))
                    } else if (runAttemptCount < 3) {
                        Result.retry()
                    } else {
                        val delaySec = scheduleFailureRetry()
                        ServiceLocator.settingsRepository.setUpdateErrorState(
                            message,
                            if (delaySec > 0) System.currentTimeMillis() + delaySec * 1000 else 0L
                        )
                        Result.failure(workDataOf(KEY_ERROR to message))
                    }
                }
            }
        )
    }

    /**
     * Tras el fallo definitivo de una actualización programa UN reintento
     * único: respeta el Retry-After del servidor si lo indicó (mín. 15 min,
     * máx. 2 h) y corre solo con requisito de red (sin exigir carga, porque
     * la actualización ya mostró interés del usuario). La cadena se corta
     * tras 3 reintentos fallidos para no martillear el CDN de ClamAV.
     */
    private fun scheduleFailureRetry(): Long {
        val retryCount = inputData.getInt(KEY_RETRY_COUNT, 0)
        if (retryCount >= 3) return 0L
        val delaySec = ClamAvDbDownloader.lastRetryAfterSec
            .coerceIn(15 * 60L, 2 * 60 * 60L)
        val request = OneTimeWorkRequestBuilder<DatabaseUpdateWorker>()
            .addTag(TAG)
            .setInitialDelay(delaySec, TimeUnit.SECONDS)
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()
            )
            .setInputData(
                workDataOf(
                    KEY_RETRY_COUNT to retryCount + 1,
                    KEY_SOURCE to "retry"
                )
            )
            .build()
        WorkManager.getInstance(applicationContext).enqueueUniqueWork(
            RETRY_UNIQUE_NAME,
            ExistingWorkPolicy.REPLACE,
            request
        )
        CrashReporter.log("reintento de actualización programado en ~${delaySec / 60} min")
        return delaySec
    }

    /** FIX v1.1.13: notificación de DESCARGA (progreso bytes), no la de escaneo. */
    override suspend fun getForegroundInfo(): ForegroundInfo = getForegroundInfo(null)

    private suspend fun getForegroundInfo(progress: com.antiv.app.data.ClamAvDbDownloader.Progress?): ForegroundInfo {
        val notification = ServiceLocator.notifier.updateProgressNotification(
            progress?.file,
            progress?.downloadedBytes ?: 0,
            progress?.totalBytes ?: 0
        )
        return if (Build.VERSION.SDK_INT >= 29) {
            ForegroundInfo(
                ServiceLocator.notifier.updateForegroundId(),
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            ForegroundInfo(ServiceLocator.notifier.updateForegroundId(), notification)
        }
    }

    companion object {
        /** Etiqueta común de toda descarga de bases (manual, reintento, programada). */
        const val TAG = "DatabaseUpdateWorker"
        private val downloadMutex = Mutex()

        /** v1.3.6: nombre único del trabajo PERIÓDICO (solo observa la UI). */
        const val PERIODIC_UNIQUE_NAME = "antiv_db_update"

        /** Trabajo único de la descarga manual ("Actualizar ahora"). */
        const val MANUAL_UNIQUE_NAME = "antiv_db_update_manual"
        const val RETRY_UNIQUE_NAME = "antiv_db_update_retry"
        /** v1.3.4: origen del disparo — "manual", "retry" o "periodic". */
        const val KEY_SOURCE = "source"
        const val KEY_RETRY_COUNT = "retry_count"
        const val KEY_FILE = "file"
        const val KEY_DOWNLOADED = "downloaded"
        const val KEY_TOTAL = "total"
        const val KEY_SIGNATURES = "signatures"
        const val KEY_ERROR = "error"
    }
}
