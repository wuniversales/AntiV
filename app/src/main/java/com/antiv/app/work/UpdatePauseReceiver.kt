package com.antiv.app.work

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.Constraints
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.antiv.app.CrashReporter
import com.antiv.app.data.ClamAvDbDownloader
import com.antiv.app.engine.UpdateSession

/**
 * v1.4.2: "Pausar" y "Seguir" de la descarga de bases desde la notificación
 * fija (mismas acciones que el escaneo). Pausar conserva el archivo .part y
 * corta el socket; seguir vuelve a encolar la descarga, que se reanuda con
 * Range donde se quedó.
 */
class UpdatePauseReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == ACTION_RESUME) {
            UpdateSession.clearPause()
            val request = OneTimeWorkRequestBuilder<DatabaseUpdateWorker>()
                .setConstraints(
                    Constraints.Builder()
                        .setRequiredNetworkType(NetworkType.CONNECTED)
                        .build()
                )
                .setInputData(workDataOf(DatabaseUpdateWorker.KEY_SOURCE to "manual"))
                .build()
            runCatching {
                WorkManager.getInstance(context)
                    .enqueueUniqueWork(
                        DatabaseUpdateWorker.MANUAL_UNIQUE_NAME,
                        ExistingWorkPolicy.KEEP,
                        request
                    )
            }
            CrashReporter.log("update reanudada por el usuario")
        } else {
            UpdateSession.requestPause()
            // corta el socket para que la descarga aborte al momento (la
            // bandera sola se comprueba cada 64 KB y un read bloqueado no sale)
            runCatching { ClamAvDbDownloader.cancelActiveDownload() }
            UpdateSession.markPaused()
            CrashReporter.log("update pausada por el usuario")
        }
    }

    companion object {
        const val ACTION_PAUSE = "com.antiv.app.action.UPDATE_PAUSE"
        const val ACTION_RESUME = "com.antiv.app.action.UPDATE_RESUME"
    }
}
