package com.antiv.app

import android.app.Application
import android.content.Context
import android.os.Bundle
import com.antiv.app.data.settings.SettingsRepository
import com.antiv.app.work.ScanScheduler
import com.antiv.app.work.UpdateScheduler
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * AntiV: antivirus híbrido basado en ClamAV para Android
 * (teléfonos, tablets y Android TV).
 */
class AntiVApp : Application() {

    /**
     * v1.3.3: contador de actividades visibles. La sesión de escaneo lo usa
     * para decidir si el RESULTADO del escaneo va a la barra de
     * notificaciones: con la app en primer plano el usuario ya ve el informe
     * en pantalla, así que la notificación solo se publica en segundo plano
     * o con la app cerrada.
     */
    @Volatile
    private var foregroundActivities: Int = 0

    /** v1.4.2: actividades creadas y aun no destruidas (visibles o en recientes). */
    @Volatile
    private var aliveActivities: Int = 0

    private val lifecycleTracker = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityStarted(activity: android.app.Activity) {
            foregroundActivities += 1
        }

        override fun onActivityStopped(activity: android.app.Activity) {
            foregroundActivities = (foregroundActivities - 1).coerceAtLeast(0)
        }

        override fun onActivityCreated(activity: android.app.Activity, savedInstanceState: Bundle?) {
            aliveActivities += 1
        }
        override fun onActivityResumed(activity: android.app.Activity) {}
        override fun onActivityPaused(activity: android.app.Activity) {}
        override fun onActivitySaveInstanceState(activity: android.app.Activity, outState: Bundle) {}
        override fun onActivityDestroyed(activity: android.app.Activity) {
            aliveActivities = (aliveActivities - 1).coerceAtLeast(0)
        }
    }

    /** ¿Hay alguna actividad de AntiV visible para el usuario? */
    fun isAppForeground(): Boolean = foregroundActivities > 0

    /** v1.4.2: app ABIERTA = hay una actividad viva (en pantalla o en recientes); cerrada = quitada de recientes. */
    fun isAppOpen(): Boolean = aliveActivities > 0

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(LocaleHelper.wrap(base, SettingsRepository(base).languageTagBlocking()))
    }

    override fun onCreate() {
        super.onCreate()
        // Arranque blindado: nada del arranque puede tumbar la app
        runCatching {
            CrashReporter.install(this)
            // v1.3.3: seguimiento de primer plano para las notificaciones de resultado
            registerActivityLifecycleCallbacks(lifecycleTracker)
            ServiceLocator.init(this)
            // v1.4.1: si el proceso murió con el DNS privado cambiado por AntiV y la
            // protección ya no está activada, se devuelve el valor original
            Thread {
                runCatching {
                    if (com.antiv.app.service.PrivateDnsGuard.hasPending(this) &&
                        !ServiceLocator.settingsRepository.settingsBlocking().urlFilterEnabled
                    ) com.antiv.app.service.PrivateDnsGuard.restore(this)
                }
            }.start()
            // v1.4.2: reglas iptables ANTIV_* huerfanas (firewall apagado)
            com.antiv.app.service.FirewallOrphanCleaner.cleanIfFirewallOff(this, allowRootProbe = false)
            // v1.4.3: restos de la regla de DNS del filtro de URL (dejaban el
            // telefono sin red hasta reiniciar)
            Thread {
                runCatching {
                    com.antiv.app.service.UrlFilterRulesGuard.cleanOrphans(
                        this,
                        enabled = ServiceLocator.settingsRepository.settingsBlocking().urlFilterEnabled
                    )
                }
            }.start()
            // v1.4.2: notificación persistente de estado (si la opción está activa)
            Thread { runCatching { com.antiv.app.service.StatusService.startIfEnabled(this) } }.start()
            // v1.4.5: si el cortafuegos está ENCENDIDO en Ajustes pero el servicio
            // murió (una excepción, o el sistema lo mató en la tele), se vuelve a
            // arrancar al abrir la app. Antes la pantalla de Cortafuegos se
            // quedaba sin lista hasta apagar y encender el interruptor a mano.
            ServiceLocator.appScope.launch {
                runCatching {
                    val st = ServiceLocator.settingsRepository.settings.first()
                    if (st.firewallEnabled &&
                        !ServiceLocator.firewallRepository.state.value.running
                    ) {
                        startForegroundService(
                            android.content.Intent(
                                this@AntiVApp,
                                com.antiv.app.service.FirewallVpnService::class.java
                            )
                        )
                        CrashReporter.log("cortafuegos: rearrancado al abrir la app")
                    }
                }.onFailure {
                    CrashReporter.log("cortafuegos: no se pudo rearrancar: ${it.message}")
                }
            }
            // v1.4.1: limpia las detecciones falsas guardadas por el hash de contenido vacío
            ServiceLocator.appScope.launch {
                runCatching { ServiceLocator.historyRepository.purgeKnownFalsePositives() }
            }
            // Asegura que el escaneo programado y las actualizaciones de bases
            // estén agendados con los ajustes actuales (también tras cambios).
            ServiceLocator.appScope.launch {
                try {
                    val settings = ServiceLocator.settingsRepository.settings.first()
                    ScanScheduler.apply(this@AntiVApp, settings)
                    UpdateScheduler.apply(this@AntiVApp, settings)
                    com.antiv.app.work.DownloadScanWorker.apply(this@AntiVApp, settings.downloadWatch && settings.realtimeEnabled)
                } catch (t: Throwable) {
                    CrashReporter.log("agenda inicial falló: ${t.message}")
                }
                // v1.3.5: precarga del índice de firmas en segundo plano.
                // La primera carga de main.cvd + daily.cvd es cara (decenas
                // de segundos): haciéndola al abrir la app, el usuario que
                // lanza un análisis después ya no espera el arranque del
                // motor. Es lectura local, sin red, y el resultado queda
                // cacheado para los análisis.
                runCatching { ServiceLocator.signatureRepository.currentIndex() }
            }
        }.onFailure { t ->
            CrashReporter.log("arranque falló: ${t.message}")
        }
    }
}
