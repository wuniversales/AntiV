package com.antiv.app.work

import android.content.Context
import android.os.Environment
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.AppTarget
import kotlinx.coroutines.flow.first
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * v1.4.0: vigila TODAS las descargas nuevas (APK, fotos, vídeos, documentos, zips; cada ~15 min,
 * el mínimo de WorkManager). Es casi en tiempo real, no instantáneo, y no
 * puede bloquear la instalación: avisa si encuentra algo.
 */
class DownloadScanWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val settings = ServiceLocator.settingsRepository.settings.first()
        if (!settings.downloadWatch || !settings.realtimeEnabled) return Result.success()
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val files = runCatching { listAll(dir, 0) }.getOrNull() ?: return Result.success()
        val prefs = applicationContext.getSharedPreferences("antiv_downloads", Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        fun key(f: File) = "${f.absolutePath}:${f.lastModified()}:${f.length()}"
        // orden conservado (el más antiguo se descarta primero)
        val seen = LinkedHashSet<String>(
            prefs.getString("seen2", "").orEmpty().split('\n').filter { it.isNotEmpty() }
        )
        if (!prefs.getBoolean("baseline2", false)) {
            // primera ejecución de esta versión: lo que ya hay en Descargas no se reescanea
            files.forEach { seen += key(it) }
            prefs.edit().putBoolean("baseline2", true)
                .putString("seen2", seen.toList().takeLast(MAX_SEEN).joinToString("\n")).apply()
            return Result.success()
        }
        var scanned = 0
        val batchKeys = ArrayList<String>()
        val batch = ArrayList<AppTarget>()
        for (f in files) {
            if (scanned >= MAX_PER_RUN) break // el resto queda para la siguiente pasada
            val k = key(f)
            if (k in seen) continue
            val name = f.name
            // parciales, ocultos y vacíos: se saltan SIN marcarlos como vistos (se reintentan)
            if (name.startsWith(".") || isPartial(name) || f.length() == 0L) continue
            // todavía descargándose (modificado hace < 30 s)
            if (now - f.lastModified() < 30_000) continue
            val isApk = name.endsWith(".apk", ignoreCase = true)
            val limit = if (isApk) MAX_APK_BYTES else MAX_FILE_BYTES
            if (f.length() > limit) { seen += k; continue } // demasiado grande: se omite y no se reintenta
            // RONDA 2: no marcar visto antes de escanear; si el escaneo
            // falla, el archivo se reintenta en la siguiente pasada
            scanned++
            batchKeys += k
            batch += AppTarget(
                packageName = "",
                label = name,
                apkPaths = listOf(f.absolutePath),
                hashOnly = !isApk
            )
        }
        // v1.4.1: todos los archivos nuevos de la pasada en UN solo escaneo/informe
        if (batch.isNotEmpty()) {
            val ok = runCatching { ServiceLocator.scanController.runRealtimeScan(batch) }.isSuccess
            if (ok) seen.addAll(batchKeys)
        }
        prefs.edit()
            .putString("seen2", seen.toList().takeLast(MAX_SEEN).joinToString("\n"))
            .apply()
        return Result.success()
    }

    /** Archivos de Descargas, hasta 2 niveles de subcarpetas. */
    private fun listAll(dir: File, depth: Int): List<File> {
        val out = ArrayList<File>()
        for (f in dir.listFiles().orEmpty()) {
            if (f.isFile) out += f
            else if (f.isDirectory && depth < 2 && !f.name.startsWith(".")) out += listAll(f, depth + 1)
        }
        return out
    }

    private fun isPartial(name: String): Boolean {
        val n = name.lowercase()
        return PARTIAL_EXT.any { n.endsWith(it) } || n.contains(".pending-") || n.contains(".trashed-")
    }

    companion object {
        private const val UNIQUE = "antiv_download_watch"
        private const val MAX_PER_RUN = 10
        private const val MAX_SEEN = 1500
        private const val MAX_APK_BYTES = 500L * 1024 * 1024
        private const val MAX_FILE_BYTES = 100L * 1024 * 1024
        private val PARTIAL_EXT = listOf(".crdownload", ".part", ".tmp", ".download", ".partial", ".opdownload", ".!ut")

        fun apply(context: Context, enabled: Boolean) {
            val wm = WorkManager.getInstance(context)
            if (!enabled) {
                wm.cancelUniqueWork(UNIQUE)
                return
            }
            val request = PeriodicWorkRequestBuilder<DownloadScanWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.NOT_REQUIRED).build())
                .build()
            wm.enqueueUniquePeriodicWork(UNIQUE, ExistingPeriodicWorkPolicy.UPDATE, request)
        }
    }
}
