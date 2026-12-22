package com.antiv.app.work

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.antiv.app.ServiceLocator
import com.antiv.app.online.CloudScanner
import com.antiv.app.online.HashVerdict
import com.antiv.app.online.PendingUpload
import com.antiv.app.engine.VerdictProvenance
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Re-consulta en segundo plano las subidas que quedaron «en cola /
 * analizando» (o enviadas para análisis) y actualiza el veredicto: si el
 * motor acaba detectando, guarda la detección con su procedencia y avisa
 * con la notificación habitual de detecciones; si sale limpio, cierra el
 * pendiente en silencio. La política de intentos/backoff/caducidad vive
 * en [com.antiv.app.online.RecheckPolicy]; aquí solo se orquesta.
 *
 * Se programa al registrar un pendiente y al arrancar la app (así, abrir
 * AntiV con pendientes vencidos los re-consulta en cuanto haya red), y el
 * propio worker se reprograma mientras queden pendientes.
 */
class PendingRecheckWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        ServiceLocator.init(applicationContext)
        val cache = ServiceLocator.cloudCache
        if (cache.pendingUploads().isEmpty()) return Result.success()

        val config = ServiceLocator.settingsRepository.onlineConfig()
        // Modo solo-local o sin motores: no se queman intentos; se prueba
        // más tarde por si el usuario reactiva la nube
        if (config.scanMode == "offline" || !config.anyEngine) {
            PendingRecheckScheduler.scheduleIn(applicationContext, RETRY_WHEN_DISABLED_MS, append = true)
            return Result.success()
        }

        val history = ServiceLocator.historyRepository
        val found = ArrayList<Triple<PendingUpload, HashVerdict.Malicious, VerdictProvenance>>()
        // uploadAllowed=false: la re-consulta es por token/hash, nunca re-sube
        val scanner = CloudScanner(config, cache, uploadAllowed = false)
        val nextDue = withContext(Dispatchers.IO) {
            scanner.recheckDue(
                isTrusted = { sha -> history.isTrusted(sha) },
                onDetection = { entry, malicious, provenance ->
                    found += Triple(entry, malicious, provenance)
                }
            )
        }

        var newDetections = 0
        for ((entry, malicious, provenance) in found) {
            val engine = provenance.engineId.ifBlank { entry.engineId }
            // Si un reescaneo ya creó esta detección, no se duplica
            if (history.hasPendingDetection(entry.sha256, engine)) continue
            history.addDetection(
                // Sin sesión: no es una tirada de escaneo; aparece en
                // detecciones pendientes y en la notificación
                sessionId = 0,
                packageName = entry.packageName.ifBlank { null },
                appLabel = entry.label.ifBlank {
                    entry.apkPath.substringAfterLast('/').ifBlank { entry.sha256.take(12) }
                },
                apkPath = entry.apkPath,
                sha256 = entry.sha256,
                engine = engine,
                signature = malicious.label,
                severity = malicious.severity.name,
                verdictAt = provenance.atMs,
                verdictSource = provenance.source.name
            )
            newDetections++
        }
        if (newDetections > 0) {
            val files = found.filter { it.first.packageName.isBlank() && it.first.apkPath.isNotBlank() }
                .map { it.first.apkPath }
            val packages = found.map { it.first.packageName }.filter { it.isNotBlank() }
            ServiceLocator.notifier.notifyDetections(
                infectedFiles = found.map { it.first.sha256 }.distinct().size,
                threats = newDetections,
                lines = found.map { (entry, malicious, _) ->
                    "${entry.label.ifBlank { File(entry.apkPath).name }} — ${malicious.label}"
                },
                files = files.take(50),
                packages = packages.take(50),
                hashes = found.map { it.first.sha256 }.take(50),
                labels = found.map { it.first.label }.take(50)
            )
        }

        if (nextDue != null) {
            val delay = (nextDue - System.currentTimeMillis()).coerceAtLeast(MIN_DELAY_MS)
            PendingRecheckScheduler.scheduleIn(applicationContext, delay, append = true)
        }
        return Result.success()
    }

    companion object {
        private const val MIN_DELAY_MS = 60_000L
        private const val RETRY_WHEN_DISABLED_MS = 6 * 3_600_000L
    }
}

/** Programa [PendingRecheckWorker] para cuando toque el próximo pendiente. */
object PendingRecheckScheduler {

    private const val UNIQUE_NAME = "antiv_pending_recheck"

    /**
     * Programa según el pendiente más próximo (ya vencido = en cuanto haya
     * red). Sin pendientes no programa nada. REPLACE: el nuevo cálculo
     * manda, porque un pendiente nuevo puede vencer antes que el trabajo
     * ya programado.
     */
    fun schedule(context: Context) {
        val cache = runCatching { ServiceLocator.cloudCache }.getOrNull() ?: return
        val nextDue = cache.nextPendingDueMs() ?: return
        val delay = (nextDue - System.currentTimeMillis()).coerceAtLeast(0L)
        scheduleIn(context, delay, append = false)
    }

    fun scheduleIn(context: Context, delayMs: Long, append: Boolean) {
        val request = OneTimeWorkRequestBuilder<PendingRecheckWorker>()
            .setInitialDelay(delayMs, TimeUnit.MILLISECONDS)
            .setConstraints(
                Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
            )
            .build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            UNIQUE_NAME,
            // Desde el propio worker se encadena tras él (APPEND_OR_REPLACE);
            // REPLACE cancelaría el trabajo en curso que está programando
            if (append) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.REPLACE,
            request
        )
    }
}
