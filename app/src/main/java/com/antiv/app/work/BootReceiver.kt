package com.antiv.app.work

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import com.antiv.app.CrashReporter
import com.antiv.app.ServiceLocator
import com.antiv.app.service.UrlFilterVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * ARRANQUE AUTOMÁTICO del antivirus (v1.1.21): al reiniciar el dispositivo
 * (o al actualizarse la propia app) reagenda el escaneo automático y la
 * actualización de bases (WorkManager no conserva las cadenas
 * personalizadas), reactiva la protección de URL si estaba activada y lanza
 * el escaneo único de apps si el usuario activó "Escanear al encender".
 *
 * FIX v1.1.21:
 *  - respeta el ajuste nuevo "Arrancar AntiV al iniciar el sistema";
 *  - atiende también QUICKBOOT_POWERON (ROMs de algunos fabricantes) y
 *    MY_PACKAGE_REPLACED (rearmar la protección tras actualizar la app);
 *  - comprueba el consentimiento VPN (persiste tras reiniciar) antes de
 *    arrancar el filtro de URL;
 *  - deja rastro de lo aplicado en el diagnóstico (CrashReporter).
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != ACTION_QUICKBOOT_POWERON &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) return
        val pending = goAsync()
        ServiceLocator.appScope.launch(Dispatchers.IO) {
            try {
                val settings = ServiceLocator.settingsRepository.settings.first()
                if (!settings.bootStart) {
                    CrashReporter.log("arranque automático desactivado por el usuario")
                    return@launch
                }
                if (settings.persistentNotification) {
                    com.antiv.app.service.StatusService.start(context)
                }
                // v1.4.3: si quedaron restos de la regla de DNS del filtro, se quitan
                runCatching {
                    com.antiv.app.service.UrlFilterRulesGuard.cleanOrphans(
                        context,
                        enabled = settings.urlFilterEnabled
                    )
                }
                ScanScheduler.apply(context, settings)
                UpdateScheduler.apply(context, settings)
                var bootScan = false
                if (settings.scanOnBoot) {
                    val request = OneTimeWorkRequestBuilder<ScheduledScanWorker>().build()
                    WorkManager.getInstance(context).enqueueUniqueWork(
                        BOOT_SCAN_UNIQUE_NAME,
                        ExistingWorkPolicy.KEEP,
                        request
                    )
                    bootScan = true
                }
                var vpn = "protección de URL no activada"
                if (settings.urlFilterEnabled) {
                    // v1.4.3: arranque directo en TODOS los modos. Antes se
                    // comprobaba el consentimiento VPN y, sin él (p. ej. auto
                    // con root, que no lo necesita), NO se reactivaba la
                    // protección. Si el modo resuelto es VPN sin consentimiento,
                    // el propio servicio avisa con el error claro.
                    vpn = try {
                        context.startForegroundService(
                            android.content.Intent(context, UrlFilterVpnService::class.java)
                        )
                        "protección de URL reactivada"
                    } catch (e: Exception) {
                        "no se pudo arrancar el filtro de URL: ${e.message}"
                    }
                }
                var fw = "cortafuegos apagado"
                if (settings.firewallEnabled) {
                    fw = try {
                        context.startForegroundService(
                            android.content.Intent(
                                context,
                                com.antiv.app.service.FirewallVpnService::class.java
                            )
                        )
                        "cortafuegos reactivado"
                    } catch (e: Exception) {
                        "no se pudo arrancar el cortafuegos: ${e.message}"
                    }
                }
                CrashReporter.log(
                    "arranque automático ($action): escaneos y actualizaciones " +
                        "reagendados, vpn=$vpn, $fw, escaneo al encender=$bootScan"
                )
            } finally {
                pending.finish()
            }
        }
    }

    companion object {
        const val BOOT_SCAN_UNIQUE_NAME = "antiv_boot_scan"

        /** Variante de BOOT_COMPLETED en ROMs de algunos fabricantes. */
        const val ACTION_QUICKBOOT_POWERON = "android.intent.action.QUICKBOOT_POWERON"
    }
}
