package com.antiv.app.work

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.antiv.app.ServiceLocator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Protección en tiempo real: recibe PACKAGE_ADDED / PACKAGE_REPLACED y lanza
 * el análisis de la app recién instalada o actualizada de inmediato.
 *
 * Este receptor NO aplica la restricción de carga: el escaneo en tiempo real
 * es inmediato aunque el dispositivo no esté cargando (comportamiento pedido:
 * el ajuste "escanear solo si está cargando" solo afecta al escaneo programado).
 */
class RealtimeReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val pkg = intent.data?.schemeSpecificPart ?: return
        if (pkg == context.packageName) return

        if (action == Intent.ACTION_PACKAGE_FULLY_REMOVED) {
            // Marca las detecciones pendientes de ese paquete como desinstaladas
            val pending = goAsync()
            ServiceLocator.appScope.launch(Dispatchers.IO) {
                try {
                    ServiceLocator.historyRepository.markPackageUninstalled(pkg)
                } finally {
                    pending.finish()
                }
            }
            return
        }

        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        if (!ServiceLocator.settingsRepository.settingsBlocking().realtimeEnabled) return

        val request = OneTimeWorkRequestBuilder<RealtimeScanWorker>()
            .setInputData(workDataOf(RealtimeScanWorker.KEY_PACKAGE to pkg))
            .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "antiv_realtime_scan_$pkg",
            // RONDA 2: KEEP descartaba el segundo escaneo si la app se
            // actualizaba dos veces seguidas; APPEND_OR_REPLACE lo encola
            ExistingWorkPolicy.APPEND_OR_REPLACE,
            request
        )
    }
}
