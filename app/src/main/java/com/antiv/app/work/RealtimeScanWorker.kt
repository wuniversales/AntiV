package com.antiv.app.work

import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.InstalledAppsProvider
import com.antiv.app.notifications.Notifier
import kotlinx.coroutines.flow.first

/**
 * Analiza una app recién instalada o actualizada (protección en tiempo real).
 * Se ejecuta de inmediato (trabajo acelerado) e ignora el ajuste de carga.
 */
class RealtimeScanWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val pkg = inputData.getString(KEY_PACKAGE) ?: return Result.failure()
        val settings = ServiceLocator.settingsRepository.settings.first()
        if (!settings.realtimeEnabled) return Result.success()
        val target = InstalledAppsProvider.targetFor(applicationContext, pkg) ?: return Result.success()
        ServiceLocator.scanController.runRealtimeScan(target)
        return Result.success()
    }

    override suspend fun getForegroundInfo(): ForegroundInfo {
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

    companion object {
        const val KEY_PACKAGE = "package"
    }
}
