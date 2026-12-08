package com.antiv.app.ui.components

import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.service.FirewallVpnService
import rikka.shizuku.Shizuku

/** Código de petición del permiso de Shizuku para el cortafuegos. */
const val REQUEST_SHIZUKU_FIREWALL = 101

/** Avisos de petición de permiso del cortafuegos para pintar en la UI. */
class FirewallEnableUiState(
    val waitingShizuku: Boolean = false,
    val waitingDhizuku: Boolean = false
)

/**
 * v1.2.2: lógica para activar el cortafuegos compartida entre la pestaña
 * "Cortafuegos" y "Ajustes → Cortafuegos" (el mismo patrón que usa la
 * Protección de URL). Devuelve el estado de los avisos de permiso y la
 * función que arranca FirewallVpnService según el modo
 * (vpn/auto/root/shizuku/dhizuku), pidiendo antes el consentimiento del
 * sistema (VpnService.prepare) o el permiso de Shizuku/Dhizuku.
 */
@Composable
fun rememberFirewallEnable(): Pair<FirewallEnableUiState, (String) -> Unit> {
    val context = LocalContext.current
    var waitingShizuku by remember { mutableStateOf(false) }
    var waitingDhizuku by remember { mutableStateOf(false) }

    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        // v1.4.1: antes el resultado se ignoraba y tras conceder el permiso VPN
        // no arrancaba nada (había que volver a pulsar). Ahora arranca (o cambia
        // en caliente) al aceptar; si se rechaza, avisa y el método anterior sigue.
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            context.startForegroundService(Intent(context, FirewallVpnService::class.java))
        } else {
            ServiceLocator.firewallRepository.setLastError(context.getString(R.string.fw_err_vpn_denied))
        }
    }

    // Permisos de Shizuku/Dhizuku para los modos privilegiados
    DisposableEffect(Unit) {
        val listener = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
            if (requestCode == REQUEST_SHIZUKU_FIREWALL) {
                waitingShizuku = false
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    context.startForegroundService(
                        Intent(context, FirewallVpnService::class.java)
                    )
                }
            }
        }
        Shizuku.addRequestPermissionResultListener(listener)
        onDispose { Shizuku.removeRequestPermissionResultListener(listener) }
    }

    val enable: (String) -> Unit = { mode ->
        when (mode) {
            // v1.3.3: métodos por políticas de sistema — sin túnel VPN, no
            // piden prepare() ni permiso VpnService; el privilegio (Shizuku/
            // Dhizuku/root) se resuelve dentro del servicio
            "policy", "connmgr", "npm" -> context.startForegroundService(
                Intent(context, FirewallVpnService::class.java)
            )
            "root" -> context.startForegroundService(
                Intent(context, FirewallVpnService::class.java)
            )
            "shizuku" -> {
                if (!PrivilegedAvailability.shizukuBinderPresent()) {
                    ServiceLocator.firewallRepository.setLastError(
                        context.getString(R.string.priv_unavailable_shizuku)
                    )
                } else if (PrivilegedAvailability.shizukuGranted()) {
                    context.startForegroundService(
                        Intent(context, FirewallVpnService::class.java)
                    )
                } else {
                    waitingShizuku = true
                    PrivilegedAvailability.requestShizukuPermission(REQUEST_SHIZUKU_FIREWALL)
                }
            }
            "dhizuku" -> {
                if (PrivilegedAvailability.dhizukuGranted(context)) {
                    context.startForegroundService(
                        Intent(context, FirewallVpnService::class.java)
                    )
                } else {
                    waitingDhizuku = true
                    PrivilegedAvailability.requestDhizukuPermission { granted ->
                        waitingDhizuku = false
                        if (granted) {
                            context.startForegroundService(
                                Intent(context, FirewallVpnService::class.java)
                            )
                        }
                    }
                }
            }
            // v1.4.3: "auto" NO pide el consentimiento VPN por adelantado.
            // El servicio prueba root → Shizuku → Dhizuku → políticas → VPN
            // y solo cae a VPN si ningún privilegio puede aplicar; si entonces
            // falta el consentimiento, lo avisa el propio servicio. Antes la
            // UI pedía prepare() primero y en Android TV, donde el diálogo
            // del sistema puede no existir, el arranque moría con
            // "Permiso de VPN rechazado" sin probar root/Shizuku.
            "auto" -> context.startForegroundService(
                Intent(context, FirewallVpnService::class.java)
            )
            else -> {
                val prepare = VpnService.prepare(context)
                if (prepare != null) {
                    vpnLauncher.launch(prepare)
                } else {
                    context.startForegroundService(
                        Intent(context, FirewallVpnService::class.java)
                    )
                }
            }
        }
    }
    return FirewallEnableUiState(waitingShizuku, waitingDhizuku) to enable
}
