package com.antiv.app.service

import android.content.Context
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.DhizukuRunner
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.engine.PrivilegedRunner
import com.antiv.app.engine.RootRunner
import com.antiv.app.engine.ShizukuRunner
import java.util.concurrent.atomic.AtomicBoolean

/**
 * v1.4.2: limpia las reglas iptables ANTIV_* huerfanas (p. ej. si se desinstalo
 * AntiV con el cortafuegos activo: las reglas viven en el kernel y nadie las
 * quita). Solo actua con el cortafuegos APAGADO (ajuste apagado y servicio sin
 * correr); con el cortafuegos activo las reglas se reaplican con el UID actual
 * por el propio servicio.
 */
object FirewallOrphanCleaner {
    private val busy = AtomicBoolean(false)

    /**
     * @param allowRootProbe false al arrancar la app (no se lanza el dialogo de
     * root sin que el usuario lo espere); true al abrir la pantalla del cortafuegos.
     */
    fun cleanIfFirewallOff(context: Context, allowRootProbe: Boolean) {
        if (!busy.compareAndSet(false, true)) return
        Thread {
            try {
                val app = context.applicationContext
                val settings = ServiceLocator.settingsRepository.settingsBlocking()
                if (settings.firewallEnabled) return@Thread
                if (ServiceLocator.firewallRepository.state.value.running) return@Thread
                val runner = pickRunner(app, settings.firewallMode, allowRootProbe) ?: return@Thread
                // doble comprobacion justo antes de borrar
                if (ServiceLocator.settingsRepository.settingsBlocking().firewallEnabled) return@Thread
                if (ServiceLocator.firewallRepository.state.value.running) return@Thread
                runner.runCommand(FirewallVpnService.orphanCleanupCommand())
                // RONDA 3: políticas connmgr/npm huérfanas según registro
                PolicyRegistry.load(app.filesDir)?.let { entry ->
                    for (uid in entry.uids) {
                        runner.runCommand(
                            "cmd netpolicy remove restrict-background-blacklist $uid 2>/dev/null; echo NPM_DONE"
                        )
                    }
                    for (pkg in entry.pkgs) {
                        runner.runCommand(
                            "cmd connectivity set-package-networking-enabled $pkg 1 2>/dev/null || " +
                                "cmd connectivity set-package-networking-enabled $pkg true 2>/dev/null; echo CM_DONE"
                        )
                    }
                    PolicyRegistry.clear(app.filesDir)
                }
            } catch (_: Throwable) {
            } finally {
                busy.set(false)
            }
        }.start()
    }

    private fun pickRunner(context: Context, mode: String, allowRootProbe: Boolean): PrivilegedRunner? {
        runCatching {
            if (PrivilegedAvailability.shizukuBinderPresent() && PrivilegedAvailability.shizukuGranted()) {
                return ShizukuRunner()
            }
        }
        runCatching {
            if (PrivilegedAvailability.dhizukuGranted(context)) return DhizukuRunner()
        }
        if (allowRootProbe || mode == "root") {
            val ok = runCatching { RootRunner().runCommand("id") != null }.getOrDefault(false)
            if (ok) return RootRunner()
        }
        return null
    }
}
