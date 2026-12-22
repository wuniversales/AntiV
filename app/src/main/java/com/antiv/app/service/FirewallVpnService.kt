package com.antiv.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import androidx.core.app.NotificationCompat
import com.antiv.app.MainActivity
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.firewall.FirewallRepository
import com.antiv.app.engine.DhizukuRunner
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.engine.PrivilegedRunner
import com.antiv.app.engine.RootRunner
import com.antiv.app.engine.ShizukuRunner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.FileInputStream
import java.net.NetworkInterface

/**
 * Cortafuegos sin root con dos familias de backend:
 *
 *  - **VPN** (túnel selectivo, el enfoque de de1984): el túnel solo acepta el
 *    tráfico de las apps bloqueadas para la red activa (Wi-Fi/datos) y lo
 *    DESCARTA contando los paquetes; el resto de apps ni entra en el túnel y
 *    navega por la red real. En política "bloquear todo por defecto" el túnel
 *    acepta a todo el mundo salvo las apps marcadas como permitidas.
 *  - **iptables** (root/Shizuku/Dhizuku): cadena propia con `-m owner` por
 *    UID limitada a la interfaz activa, más el bloqueo de LAN si está
 *    activado. Shizuku/Dhizuku suelen correr como uid shell SIN CAP_NET_ADMIN
 *    (hallazgo v1.1.17): si iptables falla se cae automáticamente al backend
 *    VPN con el motivo en pantalla.
 *
 * La reaplicación en vivo (cambio de red Wi-Fi↔datos, pantalla apagada,
 * reglas nuevas) reconstruye el túnel o vacía y rellena la cadena.
 */
class FirewallVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var dropThread: Thread? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var screenReceiver: BroadcastReceiver? = null

    @Volatile private var running = false
    /** v1.4.1: generación; cada parada la incrementa para que los hilos vigía viejos mueran. */
    @Volatile private var gen = 0
    /** v1.4.1: técnica con la que arrancó el método activo (para detectar cambios en caliente). */
    @Volatile private var activeTech = ""
    private val ctl = java.util.concurrent.Executors.newSingleThreadExecutor()
    @Volatile private var backend = BACKEND_VPN
    @Volatile private var mode = MODE_VPN
    @Volatile private var runner: PrivilegedRunner? = null
    @Volatile private var shellRulesApplied = false
    @Volatile private var lastMetered: Boolean? = null
    @Volatile private var lastScreenOff = false
    private val rebuildLock = Any()
    // v1.3.3: estado de los backends por políticas de sistema
    @Volatile private var policyRulesApplied = false
    @Volatile private var appliedPolicyUids: Set<Int> = emptySet()
    @Volatile private var appliedPolicyPkgs: Set<String> = emptySet()
    @Volatile private var connmgrArgForm: String? = null

    override fun onCreate() {
        super.onCreate()
        startForegroundWith(0)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // v1.4.5: aqui se aplican reglas (iptables, politicas, tunel) y una
        // excepcion sin capturar MATABA la app entera: pasaba al conceder el
        // acceso local a una app, que lanza una reaplicacion en caliente. Ahora
        // se registra, se deja el motivo en el estado y la app sigue viva.
        try {
            when (intent?.action) {
                ACTION_STOP -> {
                    stopFirewall()
                    stopSelf()
                    return START_NOT_STICKY
                }
                ACTION_REAPPLY -> if (running) {
                    // v1.4.7: se vuelve a llamar SIEMPRE, pero foregroundFor ya
                    // no republica si la notificacion es la misma. Hace falta
                    // llamarlo para que el servicio pase de su notificacion
                    // propia a la de estado (si no, quedan dos tarjetas).
                    runCatching { startForegroundWith(0) }
                    rebuild()
                }
                else -> if (!running) {
                    autoFailed.clear()
                    startFirewall()
                } else {
                    // v1.4.1: cambio de modo/técnica EN CALIENTE: si los ajustes ya no
                    // coinciden con el método activo, se para el anterior y arranca el nuevo
                    val st = ServiceLocator.settingsRepository.settingsBlocking()
                    if (st.firewallMode != mode || st.firewallTechnique != activeTech) {
                        startForegroundWith(0)
                        restartFirewall()
                    }
                }
            }
        } catch (t: Throwable) {
            com.antiv.app.CrashReporter.log("FW onStartCommand fallo: " + t)
            runCatching {
                ServiceLocator.firewallRepository.setLastError(
                    getString(R.string.fw_err_iptables) + " (" + (t.message ?: t.javaClass.simpleName) + ")"
                )
            }
        }
        return START_STICKY
    }

    /**
     * v1.4.1: parada limpia del método anterior (reglas iptables/políticas/túnel),
     * espera a que muera su hilo de arranque y arranca el nuevo. Todo en un hilo
     * de control en serie, sin STOP+START cruzados (antes ACTION_STOP hacía
     * stopSelf() y el servicio se destruía con el arranque nuevo ya en marcha).
     */
    private fun restartFirewall() {
        ctl.execute {
            try {
                val old = dropThread
                stopFirewall()
                runCatching { old?.interrupt(); old?.join(8000) }
                autoFailed.clear()
                autoProvider = ""
                runner = null
                startFirewall()
            } catch (_: Throwable) {
            }
        }
    }

    private fun startFirewall() {
        running = true
        lastMetered = null
        val repository = ServiceLocator.firewallRepository
        val thread = Thread({
            try {
                repository.loadRulesBlocking()
                val settings = runBlocking {
                    ServiceLocator.settingsRepository.settings.first()
                }
                mode = settings.firewallMode
                activeTech = settings.firewallTechnique
                // v1.4.7: con la notificacion fija activa, este servicio usa la
                // MISMA tarjeta de estado y retira la suya. Se decide aqui (y no
                // al arrancar la app) para que no dependa de quien llegue antes:
                // era lo que dejaba dos tarjetas en la cortina.
                ServiceLocator.notifier.persistentMode = settings.persistentNotification
                runCatching { startForegroundWith(0) }
                // v1.3.3: métodos de bloqueo por POLÍTICAS DE SISTEMA (sin
                // túnel VPN ni iptables) — ConnectivityManager y
                // NetworkPolicyManager, aplicados vía shell privilegiada
                // v1.4.1: «Sin root, sin VPN» (policy) o proveedor fijo con la
                // técnica connmgr/npm de los ajustes avanzados
                val tech = settings.firewallTechnique
                val fixedProvider = mode == "root" || mode == "shizuku" || mode == "dhizuku"
                if (mode == "policy" || (fixedProvider && (tech == "connmgr" || tech == "npm"))) {
                    startPolicyBackend(
                        providers = if (mode == "policy") listOf("shizuku", "dhizuku") else listOf(mode),
                        techniques = when (tech) {
                            "connmgr" -> listOf(BACKEND_CONNMGR)
                            "npm" -> listOf(BACKEND_NPM)
                            else -> listOfNotNull(
                                if (Build.VERSION.SDK_INT >= 33) BACKEND_CONNMGR else null,
                                BACKEND_NPM
                            )
                        }
                    )
                    return@Thread
                }
                // v1.4.1: Automático = root → Shizuku (solo si está en marcha)
                // → Dhizuku → VPN, el primero capaz de aplicar iptables AHORA
                if (mode == "auto") {
                    startAuto()
                    return@Thread
                }
                val useShell = when (mode) {
                    "root" -> true
                    "shizuku", "dhizuku" -> true
                    "auto" -> probeRoot()
                    else -> false
                }
                if (useShell) {
                    backend = BACKEND_IPTABLES
                    runner = runnerFor(if (mode == "auto") "root" else mode)
                    val iface = currentIface()
                    if (applyShellRules(add = true, iface = iface)) {
                        shellRulesApplied = true
                        repository.setLastError(null)
                        registerNetworkWatcher()
                        registerScreenWatcher()
                        startServerRefresh()
                        startJumpWatcher()
                        val blocked = countBlocked(iface == null)
                        repository.setProvider(mode)
                        repository.setRunning(
                            true, BACKEND_IPTABLES, blocked, iface.orEmpty()
                        )
                    } else if (mode == "auto") {
                        // Automático: único modo con alternativa → VPN local
                        repository.setLastError(getString(R.string.fw_err_auto_fallback))
                        startVpnBackend()
                        return@Thread
                    } else {
                        // v1.4.1: modo FIJADO (root / Shizuku / Dhizuku): solo
                        // ese método, sin respaldo VPN ni otro privilegio; el
                        // error es claro. Los reintentos/alternativas solo
                        // existen en Automático.
                        repository.setLastError(
                            if (mode == "root") {
                                getString(R.string.fw_err_iptables) +
                                    " (" + (com.antiv.app.engine.SuLocator.lastError ?: "sin detalle") + ")"
                            } else {
                                getString(R.string.fw_err_fallback_vpn)
                            }
                        )
                        repository.setRunning(false, "", 0, "")
                        stopSelf()
                        return@Thread
                    }
                } else {
                    startVpnBackend()
                }
            } catch (_: Throwable) {
                // parada por stopFirewall o error irrecuperable
            } finally {
                if (!running) {
                    tun?.let { runCatching { it.close() } }
                    tun = null
                }
            }
        }, "antiv-firewall")
        dropThread = thread
        thread.start()
    }

    // ===== Modo Automático (v1.4.1) ======================================

    /** Proveedores que ya han fallado al aplicar iptables en esta ejecución. */
    private val autoFailed = java.util.Collections.synchronizedSet(mutableSetOf<String>())
    @Volatile private var autoProvider = ""

    private fun providerAvailable(p: String): Boolean = when (p) {
        "root" -> probeRoot()
        // Shizuku solo vale si su servicio está en marcha y con permiso
        "shizuku" -> PrivilegedAvailability.shizukuGranted()
        "dhizuku" -> runCatching {
            PrivilegedAvailability.dhizukuGranted(this)
        }.getOrDefault(false)
        else -> false
    }

    private fun startAuto() {
        val repository = ServiceLocator.firewallRepository
        val iface = currentIface()
        for (p in listOf("root", "shizuku", "dhizuku")) {
            if (!running) return
            if (p in autoFailed || !providerAvailable(p)) continue
            runner = runnerFor(p)
            backend = BACKEND_IPTABLES
            if (applyShellRules(add = true, iface = iface)) {
                shellRulesApplied = true
                autoProvider = p
                repository.setLastError(null)
                registerNetworkWatcher()
                registerScreenWatcher()
                startServerRefresh()
                startJumpWatcher()
                repository.setProvider(p)
                repository.setRunning(
                    true, BACKEND_IPTABLES, countBlocked(iface == null), iface.orEmpty()
                )
                startAutoUpgradeWatcher()
                return
            }
            // no pudo aplicar iptables: limpia restos y pasa al siguiente
            runCatching { applyShellRules(add = false, iface = iface) }
            autoFailed += p
        }
        // v1.4.1: antes de la VPN, métodos por políticas de sistema si hay
        // un proveedor disponible: connmgr (Android 13+, corta TODA la red de
        // la app) y, si no, npm (solo DATOS MÓVILES en segundo plano)
        val pick = autoPrivilegedPick()
        if (pick != null) {
            val options = listOfNotNull(
                if (Build.VERSION.SDK_INT >= 33) BACKEND_CONNMGR else null,
                BACKEND_NPM
            )
            for (b in options) {
                if (!running) return
                if (b in autoFailed) continue
                runner = pick.second
                backend = b
                if (applyPolicyRules(add = true)) {
                    policyRulesApplied = true
                    autoProvider = b
                    repository.setLastError(null)
                    repository.setProvider(pick.first)
                    repository.setRunning(true, b, countPolicyBlocked(), "")
                    startAutoUpgradeWatcher()
                    return
                }
                runCatching { applyPolicyRules(add = false) }
                autoFailed += b
            }
        }
        runner = null
        autoProvider = "vpn"
        repository.setLastError(getString(R.string.fw_err_auto_fallback))
        startVpnBackend()
        startAutoUpgradeWatcher()
    }

    /**
     * Cada 60 s, si el método activo es peor que uno disponible y aún no
     * probado (Shizuku se enciende más tarde, Dhizuku se concede después),
     * reinicia el cortafuegos para subir a él. No re-sondea root (pediría
     * permiso cada vez) y no repite un proveedor que ya falló.
     */
    private fun startAutoUpgradeWatcher() {
        val g = gen
        val t = Thread({
            try {
                while (running && mode == "auto" && g == gen) {
                    Thread.sleep(60_000)
                    if (!running || mode != "auto" || g != gen) return@Thread
                    val rank = when (autoProvider) {
                        "root" -> 0; "shizuku" -> 1; "dhizuku" -> 2
                        BACKEND_CONNMGR -> 3; BACKEND_NPM -> 4; else -> 5
                    }
                    val better = listOf("shizuku", "dhizuku").withIndex()
                        .firstOrNull { (i, p) ->
                            i + 1 < rank && p !in autoFailed && providerAvailable(p)
                        }?.value
                    if (better != null) {
                        stopFirewall()
                        Thread.sleep(1500)
                        running = true
                        startFirewall()
                        return@Thread
                    }
                }
            } catch (_: InterruptedException) {
            } catch (_: Throwable) {
            }
        }, "antiv-fw-auto")
        t.isDaemon = true
        t.start()
    }

    /** v1.4.2: refresca cada ~45 s las reglas por puerto de «Servidor» (puertos nuevos). */
    /**
     * v1.3.45: vigila el salto desde OUTPUT. Algunas ROMs reescriben la cadena
     * OUTPUT del filtro y dejan las reglas de ANTIV_FW sin efecto: el
     * cortafuegos parece activo pero no bloquea nada (fue lo que paso en el
     * movil de Jonatan: cadena llena de reglas y ningun salto). Cada 30 s se
     * comprueba; si falta se vuelve a poner y, si la cadena entera desaparecio,
     * se reaplica todo.
     */
    private fun startJumpWatcher() {
        val g = gen
        val t = Thread({
            try {
                while (running && g == gen) {
                    Thread.sleep(30_000)
                    if (!running || g != gen) return@Thread
                    if (!shellRulesApplied) continue
                    val r = runner ?: continue
                    val out = r.runCommand(
                        "iptables -w -C OUTPUT -j ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null" +
                            " && echo J_OK" +
                            " || { iptables -w -I OUTPUT 1 -j ${FirewallRepository.IPTABLES_CHAIN} 2>&1" +
                            " && echo J_FIXED; }"
                    ).orEmpty()
                    if (out.contains("J_FIXED")) {
                        ServiceLocator.firewallRepository.setJumpError(null)
                    }
                    val chain = r.runCommand(
                        "iptables -w -S ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null | head -1"
                    ).orEmpty()
                    // v1.3.46: si la cadena desaparecio, o esta pero sin los
                    // REJECT de red local (aplicacion a medias), se reaplica
                    val rejects = if (chain.isBlank()) 0 else r.runCommand(
                        "iptables -w -S ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null | grep -c REJECT"
                    ).orEmpty().trim().toIntOrNull() ?: 0
                    if (chain.isBlank() || rejects == 0) rebuild()
                }
            } catch (_: InterruptedException) {
            } catch (_: Throwable) {
            }
        }, "antiv-fw-jump")
        t.isDaemon = true
        t.start()
    }

    private fun startServerRefresh() {
        val g = gen
        val t = Thread({
            try {
                while (running && g == gen) {
                    Thread.sleep(45_000)
                    if (!running || g != gen) return@Thread
                    if (!shellRulesApplied) continue
                    val enabled = runBlocking {
                        ServiceLocator.settingsRepository.settings.first().firewallServerControl
                    }
                    val r = runner ?: continue
                    if (enabled) applyServerRules(r, true, Process.myUid())
                }
            } catch (_: InterruptedException) {
            } catch (_: Throwable) {
            }
        }, "antiv-fw-server")
        t.isDaemon = true
        t.start()
    }

    private fun startVpnBackend() {
        val repository = ServiceLocator.firewallRepository
        val settings = runBlocking {
            ServiceLocator.settingsRepository.settings.first()
        }
        // FIX v1.2.0: Android solo permite UNA VPN activa. Si la Protección de
        // URL está encendida su túnel ocupa la ranura: se rechaza con aviso
        // claro en vez de dejarte sin ninguna de las dos.
        // v1.4.1: con la Protección de URLs en VPN se comparte UN túnel (SharedVpnService);
        // solo es conflicto si ese túnel compartido no se pudo crear
        if (SharedVpnService.urlVpnWanted && SharedVpnService.failed) {
            repository.setLastError(getString(R.string.fw_err_urlfilter_conflict))
            repository.setRunning(false, "", 0, "")
            stopSelf()
            return
        }
        // v1.4.3: sin consentimiento VPN no hay túnel posible (establish
        // fallaría). Pasa en "auto" cuando ningún privilegio pudo aplicar y
        // la VPN era la última opción, o al arrancar el servicio directo
        // (arranque del sistema). Aviso claro en vez del error genérico.
        if (prepare(this) != null) {
            repository.setLastError(getString(R.string.fw_err_vpn_consent))
            repository.setRunning(false, "", 0, "")
            stopSelf()
            return
        }
        backend = BACKEND_VPN
        lastScreenOff = isScreenOff()
        if (!rebuildTunnelLocked()) {
            repository.setRunning(false, "", 0, "")
            stopSelf()
            return
        }
        repository.setLastError(null)
        registerNetworkWatcher()
        registerScreenWatcher()
    }

    /**
     * (Re)construye el túnel con el conjunto de apps que deben perder la red
     * AHORA (política + reglas por app + red activa + pantalla apagada).
     */
    private fun rebuildTunnelLocked(): Boolean {
        val repository = ServiceLocator.firewallRepository
        synchronized(rebuildLock) {
            if (!running) return true
            val settings = runBlocking {
                ServiceLocator.settingsRepository.settings.first()
            }
            val metered = isMetered()
            lastMetered = metered
            val self = Process.myUid()
            val policyBlockAll = settings.firewallPolicy == FirewallRepository.POLICY_BLOCK
            val apps = repository.installedApps()
            // v1.3.9: la SALIDA se corta con el veredicto clásico O con el
            // chip "Salientes" de la app
            val blockedUids = apps.filter {
                it.uid != self && FirewallRepository.isOutboundBlocked(
                    uid = it.uid,
                    metered = metered,
                    screenOff = lastScreenOff,
                    screenOffBlocking = settings.firewallScreenOff,
                    policyBlockAll = policyBlockAll,
                    rules = repository.rulesSnapshot()
                )
            }.map { it.uid }.toSet()

            tun?.let { runCatching { it.close() } }
            tun = null
            repository.setRunning(
                true, BACKEND_VPN, blockedUids.size, currentIface().orEmpty()
            )
            if (blockedUids.isEmpty()) {
                // Nadie debe perder la red: no se establece túnel (si se
                // estableciera con "permitir todo" por defecto capturaría a
                // todos y mataría la conexión de TODAS las apps)
                SharedVpnService.fwVpnWanted = false
                SharedVpnService.update(this)
                repository.setLastError(null)
                return true
            }
            SharedVpnService.fwVpnWanted = true
            if (SharedVpnService.urlVpnWanted) {
                if (SharedVpnService.failed) {
                    repository.setLastError(getString(R.string.fw_err_urlfilter_conflict))
                    return false
                }
                // v1.4.1: túnel compartido con la Protección de URLs (este servicio no
                // abre túnel propio; SharedVpnService aplica la política por flujo)
                SharedVpnService.update(this)
                repository.setLastError(null)
                return true
            }
            SharedVpnService.update(this) // por si el compartido seguía abierto
            val builder = Builder()
                .setSession(getString(R.string.fw_notif_title))
                .setMtu(1500)
                .addAddress(FW_ADDRESS, 32)
                .addAddress(FW_ADDRESS_V6, 128)
                .addRoute("0.0.0.0", 0)
                .addRoute("2000::", 3)
            // El Builder solo acepta NOMBRES DE PAQUETE (no UIDs): cada UID
            // se expande a sus paquetes (getPackagesForUid cubre las apps con
            // userId compartido)
            fun pkgsOf(uid: Int): List<String> = runCatching {
                packageManager.getPackagesForUid(uid)?.toList().orEmpty()
            }.getOrDefault(emptyList())
            val selfPkgs = pkgsOf(self)
            if (policyBlockAll) {
                // túnel para TODOS salvo las excepciones marcadas como
                // permitidas en la red activa (+ el propio AntiV)
                apps.filter { app ->
                    app.uid != self && !FirewallRepository.isOutboundBlocked(
                        uid = app.uid,
                        metered = metered,
                        screenOff = lastScreenOff,
                        screenOffBlocking = settings.firewallScreenOff,
                        policyBlockAll = true,
                        rules = repository.rulesSnapshot()
                    )
                }.map { it.uid }.toSet()
                    .flatMap { uid -> pkgsOf(uid) }
                    .forEach { pkg -> runCatching { builder.addDisallowedApplication(pkg) } }
                selfPkgs.forEach { pkg -> runCatching { builder.addDisallowedApplication(pkg) } }
            } else {
                // túnel SOLO con las apps bloqueadas (el resto ni entra).
                // RONDA 3: si ningún paquete entra en allowed, Android
                // interpreta la lista vacía como «todas las apps» y el
                // drop loop tiraría el tráfico de todo el dispositivo:
                // abortar. Tampoco mezclar disallowed (lanza excepción).
                var allowedAdded = 0
                blockedUids.flatMap { uid -> pkgsOf(uid) }
                    .forEach { pkg ->
                        runCatching { builder.addAllowedApplication(pkg) }
                            .onSuccess { allowedAdded++ }
                    }
                if (blockedUids.isNotEmpty() && allowedAdded == 0) {
                    repository.setLastError(getString(R.string.fw_err_vpn))
                    return false
                }
            }
            val vpn = try {
                builder.establish()
            } catch (_: Throwable) {
                null
            }
            if (vpn == null) {
                repository.setLastError(getString(R.string.fw_err_vpn))
                return false
            }
            tun = vpn
            startDropLoop(vpn)
            return true
        }
    }

    /**
     * Bucle que vacía el túnel: todo lo que entra pertenece a apps bloqueadas
     * y se descarta contando paquetes y bytes (función de "monitor" básica).
     */
    private fun startDropLoop(vpn: ParcelFileDescriptor) {
        val thread = Thread({
            val input = FileInputStream(vpn.fileDescriptor)
            val buffer = ByteArray(32767)
            var pendingPackets = 0L
            var pendingBytes = 0L
            var lastReport = 0L
            while (running) {
                val size = try {
                    input.read(buffer)
                } catch (_: Exception) {
                    break
                }
                if (size > 0) {
                    pendingPackets++
                    pendingBytes += size
                }
                val now = System.currentTimeMillis()
                if (now - lastReport > 2000) {
                    lastReport = now
                    if (pendingPackets > 0) {
                        ServiceLocator.firewallRepository.reportDropped(pendingPackets, pendingBytes)
                        pendingPackets = 0
                        pendingBytes = 0
                    }
                }
            }
        }, "antiv-firewall-drop")
        dropThread = thread
        thread.start()
    }

    /** Cuenta las apps que perderían la red con la red activa actual. */
    private fun countBlocked(noIfaceAssumption: Boolean): Int {
        val repository = ServiceLocator.firewallRepository
        val settings = runBlocking {
            ServiceLocator.settingsRepository.settings.first()
        }
        val metered = noIfaceAssumption || isMetered()
        val self = Process.myUid()
        return repository.installedApps().count {
            it.uid != self && FirewallRepository.isOutboundBlocked(
                uid = it.uid,
                metered = metered,
                screenOff = lastScreenOff,
                screenOffBlocking = settings.firewallScreenOff,
                policyBlockAll = settings.firewallPolicy == FirewallRepository.POLICY_BLOCK,
                rules = repository.rulesSnapshot()
            )
        }
    }

    // ===== Backend iptables (root / Shizuku / Dhizuku) ===================

    /**
     * Crea/vacía la cadena ANTIV_FW con una regla REJECT por UID bloqueado
     * (solo en la interfaz activa) y el salto desde OUTPUT. Las reglas se
     * aplican en tandas y se VERIFICAN (patrón de la protección de URL:
     * `… && echo FW_OK`), porque los runners ignoran el código de salida.
     *
     * v1.3.8: orden y condiciones de las reglas globales corregidos:
     *  - Las reglas REJECT de LAN SOLO se aplican si el ajuste
     *    "firewallLan" está activo (antes iban SIEMPRE y rechazaban hasta
     *    con el ajuste apagado: "todo permitido" no permitía nada hacia
     *    la red local).
     *  - Nuevo (v1.3.8): se acepta el tráfico ESTABLISHED,RELATED ANTES de
     *    las reglas LAN: así un servidor en el teléfono (FTP, SSH, web…)
     *    puede RESPONDER a clientes de la red local aunque el bloqueo LAN
     *    esté activo. Va después de los REJECT por UID para que las apps
     *    bloqueadas sigan bloqueadas aunque tengan flujos establecidos.
     *    v1.3.10: SIEMPRE activo (la opción global se elimina; el control
     *    por app de las conexiones entrantes vive en la cadena
     *    ANTIV_FW_IN de INPUT).
     */
    private fun applyShellRules(add: Boolean, iface: String?): Boolean {
        val r = runner ?: return false
        val self = Process.myUid()
        return if (add) {
            val oIface = if (iface.isNullOrBlank()) "" else "-o ${iface} "
            val blocked = blockedUidsForShell()
            val settings = runBlocking {
                ServiceLocator.settingsRepository.settings.first()
            }
            // v1.3.42 (fix accesos locales): la LAN se bloquea tambien con el
            // selector por app encendido. Antes dependia SOLO del ajuste oculto
            // "firewallLan" (lo escribe una migracion), asi que el chip podia
            // decir "Accesos locales bloqueados" sin que existiera ninguna regla.
            val lanEnforce = settings.firewallLan || settings.firewallLanPick
            // Con cero apps bloqueadas igual hay que aplicar las reglas
            // globales: forzamos una tanda vacía
            val chunks = if (blocked.isEmpty()) listOf(emptyList()) else blocked.chunked(20)
            var ok = true
            // FIX v1.3.8: -N/-F solo en la PRIMERA tanda — cada tanda empezaba
            // con -F y BORRABA las reglas REJECT de las tandas anteriores (>20
            // apps bloqueadas dejaban solo la última tanda aplicada)
            var firstChunk = true
            for (chunk in chunks) {
                val sb = StringBuilder()
                if (firstChunk) {
                    sb.append("iptables -w -N ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null || true")
                    sb.append(" && iptables -w -F ${FirewallRepository.IPTABLES_CHAIN}")
                    firstChunk = false
                }
                for (uid in chunk) {
                    sb.append(" && iptables -w -A ${FirewallRepository.IPTABLES_CHAIN}")
                        .append(" ").append(oIface)
                        .append("-m owner --uid-owner ").append(uid)
                        .append(" -j REJECT")
                }
                if (chunk.isNotEmpty()) {
                    sb.append(" && echo FW_OK")
                    if (r.runCommand(sb.toString())?.contains("FW_OK") != true) ok = false
                }
            }
            // Cola con las reglas globales (orden dentro de la cadena:
            // REJECT por UID → ACCEPT entrantes → REJECT LAN). El -N con
            // `|| true` cubre el caso de cero apps bloqueadas (cadena nueva)
            // v1.3.46: la cadena se monta por TANDAS de 12 reglas. Antes era
            // un solo comando con mas de cien llamadas a iptables encadenadas
            // con &&: si el runner lo cortaba a medias, la cadena quedaba sin
            // los REJECT de red local y sin el salto, y nadie se enteraba (fue
            // lo que paso en el movil de Jonatan con 23 apps marcadas).
            val chain = FirewallRepository.IPTABLES_CHAIN
            // RONDA 2 (crítico): aquí había un segundo `iptables -F` que
            // vaciaba la cadena DESPUÉS de añadir los REJECT por UID: las
            // apps bloqueadas quedaban libres en IPv4. Solo se asegura que
            // la cadena existe; el vaciado es el de la primera tanda.
            r.runCommand(
                "iptables -w -N $chain 2>/dev/null || true; echo FW_CLEAN"
            )
            // respuestas a conexiones iniciadas desde fuera (servidor local)
            r.runCommand(
                "iptables -w -A $chain -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT 2>/dev/null || true"
            )
            val lanRanges = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
            val lanUids = if (settings.firewallLanPick) {
                ServiceLocator.firewallRepository.rulesSnapshot().values
                    .filter { it.lan && it.uid != self }
                    .map { it.uid }
                    .distinct()
            } else emptyList()
            val tailRules = ArrayList<String>()
            // salida por las interfaces de comparticion (punto de acceso)
            if (settings.firewallTether) {
                for (iface in FirewallRepository.TETHER_IFACES) tailRules += " -o $iface -j ACCEPT"
            }
            // apps marcadas con acceso local (ACCEPT antes que los REJECT)
            if (lanEnforce && settings.firewallLanPick) {
                for (uid in lanUids) {
                    for (range in lanRanges) {
                        tailRules += " -m owner --uid-owner $uid -d $range -j ACCEPT"
                    }
                }
            }
            if (lanEnforce) {
                for (range in lanRanges) {
                    tailRules += " -m owner --uid-owner $self -d $range -j ACCEPT"
                }
                for (range in lanRanges) {
                    tailRules += " -d $range -j REJECT"
                }
            }
            var applyError: String? = null
            for (batch in tailRules.chunked(12)) {
                val cmd = batch.joinToString(" && ") { "iptables -w -A $chain$it" } + " && echo FW_OK"
                if (r.runCommand(cmd)?.contains("FW_OK") != true) {
                    ok = false
                    if (applyError == null) applyError = "cadena IPv4 incompleta (" + batch.size + " reglas)"
                }
            }
            // v1.3.42 (fix accesos locales): DESCUBRIMIENTO local. Las camaras y
            // casi cualquier equipo de la LAN se anuncian por DIFUSION
            // (255.255.255.255) y MULTICAST (224.0.0.0/4, ff00::/8), que no caen
            // en los rangos privados: por eso una app bloqueada seguia "viendo"
            // la red local aunque no pudiera abrir conexiones. Se corta solo a
            // UIDs de apps (>= 10000) para no tocar DHCP ni el sistema.
            if (lanEnforce) {
                fun discCmd(bin: String, ranges: List<String>): String {
                    val sb = StringBuilder()
                    sb.append("$bin -w -N ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null || true")
                    for (range in ranges) {
                        for (uid in lanUids) {
                            sb.append("; $bin -w -A ${FirewallRepository.IPTABLES_CHAIN}")
                                .append(" -m owner --uid-owner ").append(uid)
                                .append(" -d ").append(range).append(" -j ACCEPT")
                        }
                        sb.append("; $bin -w -A ${FirewallRepository.IPTABLES_CHAIN}")
                            .append(" -m owner --uid-owner ").append(self)
                            .append(" -d ").append(range).append(" -j ACCEPT")
                        sb.append("; $bin -w -A ${FirewallRepository.IPTABLES_CHAIN}")
                            .append(" -m owner --uid-owner 10000-2147483647")
                            .append(" -d ").append(range).append(" -j DROP")
                    }
                    sb.append("; echo DISC_OK")
                    return sb.toString()
                }
                r.runCommand(discCmd("iptables", listOf("255.255.255.255", "224.0.0.0/4")))
                // el descubrimiento IPv6 se añade tras construir la cadena
                // v6 (antes lo borraba el -F de esa construcción)
            }
            // RONDA 2 (crítico): la cadena IPv6 se construye SIEMPRE, no
            // solo con LAN: antes no había REJECT por UID en IPv6 global y
            // una app bloqueada salía por 2000::/3 aunque IPv4 estuviera
            // cortado. Orden: REJECT por UID → ESTABLISHED → tether/LAN.
            run {
                val v6Ranges = listOf("fe80::/10", "fc00::/7")
                r.runCommand(
                    "ip6tables -w -N $chain 2>/dev/null || true; ip6tables -w -F $chain && echo FW6_CLEAN"
                )
                val v6Rules = ArrayList<String>()
                for (uid in blocked) {
                    v6Rules += " " + oIface + "-m owner --uid-owner $uid -j REJECT"
                }
                v6Rules += " -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT"
                if (settings.firewallTether) {
                    for (iface in FirewallRepository.TETHER_IFACES) v6Rules += " -o $iface -j ACCEPT"
                }
                if (lanEnforce && settings.firewallLanPick) {
                    for (uid in lanUids) {
                        for (range in v6Ranges) v6Rules += " -m owner --uid-owner $uid -d $range -j ACCEPT"
                    }
                }
                if (lanEnforce) {
                    for (range in v6Ranges) v6Rules += " -m owner --uid-owner $self -d $range -j ACCEPT"
                    for (range in v6Ranges) v6Rules += " -d $range -j REJECT"
                    // descubrimiento multicast IPv6 (tras el vaciado)
                    for (uid in lanUids) {
                        v6Rules += " -m owner --uid-owner $uid -d ff00::/8 -j ACCEPT"
                    }
                    v6Rules += " -m owner --uid-owner $self -d ff00::/8 -j ACCEPT"
                    v6Rules += " -m owner --uid-owner 10000-2147483647 -d ff00::/8 -j DROP"
                }
                var v6err: String? = null
                for (batch in v6Rules.chunked(12)) {
                    val cmd = batch.joinToString(" && ") { "ip6tables -w -A $chain$it" } + " && echo FW6_OK"
                    val out = r.runCommand(cmd).orEmpty()
                    if (!out.contains("FW6_OK") && v6err == null) v6err = out.trim().take(200)
                }
                r.runCommand(
                    "ip6tables -w -C OUTPUT -j $chain 2>/dev/null" +
                        " || ip6tables -w -I OUTPUT 1 -j $chain 2>/dev/null"
                )
                val chk6 = r.runCommand("ip6tables -w -S $chain 2>&1 | head -1").orEmpty()
                ServiceLocator.firewallRepository.setV6Error(
                    when {
                        chk6.isBlank() -> v6err ?: "la cadena IPv6 no se creo"
                        v6err != null -> v6err
                        else -> null
                    }
                )
            }
            // v1.3.44: FORWARD explicito por las interfaces de comparticion, en
            // los dos sentidos. La app nunca toco FORWARD, pero asi no depende
            // de lo que haga la ROM con el NAT del punto de acceso.
            if (settings.firewallTether) {
                val fwdRules = ArrayList<String>()
                for (iface in FirewallRepository.TETHER_IFACES) {
                    for (bin in listOf("iptables", "ip6tables")) {
                        for (dir in listOf("-i", "-o")) fwdRules += "$bin|$dir|$iface"
                    }
                }
                for (batch in fwdRules.chunked(8)) {
                    val cmd = batch.joinToString(" && ") {
                        val (bin, dir, iface) = it.split("|")
                        "$bin -w -C FORWARD $dir $iface -j ACCEPT 2>/dev/null" +
                            " || $bin -w -I FORWARD 1 $dir $iface -j ACCEPT 2>/dev/null"
                    } + " && echo FWD_OK"
                    r.runCommand(cmd)
                }
            }
            // v1.3.42: comprobacion REAL de que el REJECT de LAN quedo puesto.
            // Si el encadenado fallo a medias se reintenta suelto, para que el
            // chip no diga "bloqueado" sin regla detras.
            if (lanEnforce) {
                val chk = r.runCommand(
                    "iptables -w -C ${FirewallRepository.IPTABLES_CHAIN} -d 192.168.0.0/16 -j REJECT 2>/dev/null" +
                        " && echo LAN_OK || echo LAN_MISSING"
                )
                if (chk?.contains("LAN_OK") != true) {
                    r.runCommand(
                        lanRanges.joinToString(" && ") {
                            "iptables -w -A ${FirewallRepository.IPTABLES_CHAIN} -d $it -j REJECT"
                        } + " && echo LAN_FIXED"
                    )
                }
            }
            ServiceLocator.firewallRepository.setApplyError(applyError)
            // salto desde OUTPUT (sin duplicar). v1.3.45: se comprueba de
            // verdad y, si no queda puesto, se reintenta arriba del todo; el
            // error real se guarda para el panel de diagnostico (sin salto las
            // reglas existen pero no se aplican a nada).
            val jump = "(iptables -w -C OUTPUT -j ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null" +
                " || iptables -w -A OUTPUT -j ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null" +
                " || iptables -w -I OUTPUT 1 -j ${FirewallRepository.IPTABLES_CHAIN} 2>&1)" +
                " ; iptables -w -C OUTPUT -j ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null" +
                " && echo JUMP_OK || echo JUMP_FAIL"
            val jumpOut = r.runCommand(jump).orEmpty()
            if (jumpOut.contains("JUMP_OK")) {
                ServiceLocator.firewallRepository.setJumpError(null)
            } else {
                ok = false
                ServiceLocator.firewallRepository.setJumpError(
                    jumpOut.replace("JUMP_FAIL", "").trim().take(240).ifBlank { "sin respuesta del metodo" }
                )
            }
            // v1.4.0: «Servidor» — control de ENTRANTES desde la red local por
            // app (lista blanca). OFF por defecto. Solo iptables. Se rechazan
            // conexiones NUEVAS desde redes privadas (IPv4 e IPv6) hacia las
            // apps de terceros que NO estén marcadas «Servidor». Sin excepción
            // por LAN completa ni por app: la app «Servidor» solo se salta su
            // propio REJECT. No es por puerto (limitación declarada).
            applyServerRules(r, settings.firewallServerControl, self)
            ok
        } else {
            r.runCommand(
                "iptables -w -D OUTPUT -j ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null || true" +
                    " && iptables -w -F ${FirewallRepository.IPTABLES_CHAIN}" +
                    " && iptables -w -X ${FirewallRepository.IPTABLES_CHAIN}" +
                    " && echo FW_REMOVED"
            )
            // v1.3.44: al parar se retiran tambien las reglas de FORWARD
            runCatching {
                val del = StringBuilder()
                for (iface in FirewallRepository.TETHER_IFACES) {
                    for (bin in listOf("iptables", "ip6tables")) {
                        for (dir in listOf("-i", "-o")) {
                            del.append("; $bin -w -D FORWARD $dir $iface -j ACCEPT 2>/dev/null")
                        }
                    }
                }
                del.append("; true")
                r.runCommand(del.toString())
            }
            // v1.3.42: al parar tambien se retiran las reglas IPv6 de LAN
            r.runCommand(
                "ip6tables -w -D OUTPUT -j ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null || true" +
                    "; ip6tables -w -F ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null" +
                    "; ip6tables -w -X ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null" +
                    "; echo FW6_REMOVED"
            )
            removeServerRules(r)
            ServiceLocator.firewallRepository.setInboundWarning(null)
            // Tras eliminar, -C sobre OUTPUT debe FALLAR (sin salto ni cadena)
            r.runCommand(
                "iptables -w -C OUTPUT -j ${FirewallRepository.IPTABLES_CHAIN} 2>/dev/null" +
                    " && echo STILL_THERE || echo REMOVED_OK"
            )?.contains("REMOVED_OK") == true
        }
    }

    /** Cadenas del control «Servidor» (v4: ANTIV_FW_IN + ANTIV_FW_LAN; v6: ...6). */
    private fun serverCleanupCmd(bin: String, suffix: String): String {
        val inC = FirewallRepository.IPTABLES_CHAIN_IN + suffix
        val lanC = "ANTIV_FW_LAN" + suffix
        return "$bin -w -D INPUT -j $inC 2>/dev/null; $bin -w -F $inC 2>/dev/null; " +
            "$bin -w -F $lanC 2>/dev/null; $bin -w -X $inC 2>/dev/null; $bin -w -X $lanC 2>/dev/null; echo SRV_CLEAN"
    }

    /** Limpieza al parar o cambiar de backend: ambas familias, sin dejar cadenas. */
    private fun removeServerRules(r: PrivilegedRunner) {
        r.runCommand(serverCleanupCmd("iptables", ""))
        r.runCommand(serverCleanupCmd("ip6tables", "6"))
        ServiceLocator.firewallRepository.setServerStatus("off", "")
    }

    /**
     * v1.4.2: el kernel NO admite `-m owner` en INPUT (xt_owner solo es válido
     * en OUTPUT y POSTROUTING) y, aunque lo admitiera, un SYN entrante aún no
     * tiene socket asociado. Alternativa: se leen los sockets en escucha de
     * /proc/net/{tcp,tcp6,udp,udp6} (con su UID) y se rechazan por PUERTO los
     * de apps que no son «Servidor», solo desde redes privadas. Limitación: es
     * una foto; un puerto nuevo queda sin regla hasta el siguiente refresco
     * (~45 s, o al cambiar de red/pantalla).
     */
    private data class Listener(val port: Int, val tcp: Boolean, val uid: Int)

    private fun parseListeners(out: String): List<Listener> {
        val res = ArrayList<Listener>()
        var kind = ""
        for (line in out.lineSequence()) {
            val t = line.trim()
            if (t.startsWith("#T")) { kind = t.substring(1); continue }
            if (t.startsWith("sl") || t.isEmpty()) continue
            val f = t.split(Regex("\\s+"))
            if (f.size < 8) continue
            val local = f[1]; val rem = f[2]; val st = f[3]
            val uid = f[7].toIntOrNull() ?: continue
            val tcp = kind.startsWith("T")
            val listening = if (tcp) st == "0A" else (st == "07" && (rem.endsWith(":0000")))
            if (!listening) continue
            val addr = local.substringBefore(':')
            // solo loopback → no es alcanzable desde la LAN
            if (addr == "0100007F" || addr == "00000000000000000000000001000000") continue
            val port = local.substringAfter(':').toIntOrNull(16) ?: continue
            if (port in 1..65535) res += Listener(port, tcp, uid)
        }
        return res
    }

    private fun applyServerRules(r: PrivilegedRunner, enabled: Boolean, self: Int) {
        val repo = ServiceLocator.firewallRepository
        r.runCommand(serverCleanupCmd("iptables", ""))
        r.runCommand(serverCleanupCmd("ip6tables", "6"))
        if (!enabled) {
            repo.setServerStatus("off", "")
            repo.setInboundWarning(null)
            return
        }
        val rules = repo.rulesSnapshot()
        val appUids = repo.installedApps()
            .filter { !it.isSystem && it.hasInternet && it.uid != self }
            .map { it.uid }.toSet()
        val dump = r.runCommand(
            "echo '#T4'; cat /proc/net/tcp 2>&1; echo '#T6'; cat /proc/net/tcp6 2>&1; " +
                "echo '#U4'; cat /proc/net/udp 2>&1; echo '#U6'; cat /proc/net/udp6 2>&1; echo DUMP_OK"
        ).orEmpty()
        if (!dump.contains("DUMP_OK") || !dump.contains("#T4")) {
            repo.setServerStatus("fail", "no se pudo leer /proc/net: " + dump.take(160))
            repo.setInboundWarning(getString(R.string.fw_err_inbound_rules))
            return
        }
        val all = parseListeners(dump)
        // un puerto se rechaza solo si TODOS sus dueños son apps NO «Servidor»
        val byPort = all.groupBy { it.tcp to it.port }
        val toBlock = byPort.filter { (_, owners) ->
            owners.all { it.uid in appUids && rules[it.uid]?.server != true }
        }.keys.sortedWith(compareBy({ !it.first }, { it.second })).take(300)
        val errors = ArrayList<String>()
        fun build(bin: String, suffix: String, sources: List<String>): Boolean {
            val inC = FirewallRepository.IPTABLES_CHAIN_IN + suffix
            val lanC = "ANTIV_FW_LAN" + suffix
            val head = "($bin -w -N $inC; $bin -w -N $lanC; $bin -w -F $inC && $bin -w -F $lanC && " +
                "$bin -w -A $inC -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" +
                sources.joinToString("") { " && $bin -w -A $inC -s $it -j $lanC" } + " && echo SRV_OK) 2>&1"
            val h = r.runCommand(head).orEmpty()
            if (!h.contains("SRV_OK")) { errors += "$bin: " + h.trim().take(200); return false }
            var ok = true
            for (chunk in toBlock.chunked(25)) {
                val sb = StringBuilder("(true")
                for ((tcp, port) in chunk) {
                    sb.append(" && $bin -w -A $lanC -p ${if (tcp) "tcp" else "udp"} --dport $port -j REJECT")
                }
                sb.append(" && echo SRV_OK) 2>&1")
                val o = r.runCommand(sb.toString()).orEmpty()
                if (!o.contains("SRV_OK")) { ok = false; errors += "$bin: " + o.trim().take(200) }
            }
            val jump = "($bin -w -C INPUT -j $inC 2>/dev/null || $bin -w -A INPUT -j $inC) 2>&1; echo SRV_JUMP_DONE; " +
                "$bin -w -C INPUT -j $inC 2>&1 && echo SRV_OK"
            val j = r.runCommand(jump).orEmpty()
            if (!j.contains("SRV_OK")) { ok = false; errors += "$bin INPUT: " + j.trim().take(200) }
            return ok
        }
        val v4 = build("iptables", "", listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"))
        val v6 = build("ip6tables", "6", listOf("fe80::/10", "fc00::/7"))
        val detail = errors.joinToString(" | ") + (if (errors.isEmpty()) "${toBlock.size} puertos bloqueados" else "")
        when {
            v4 && v6 -> { repo.setServerStatus("ok", detail); repo.setInboundWarning(null) }
            v4 -> { repo.setServerStatus("v4only", detail); repo.setInboundWarning(null) }
            else -> {
                removeServerRules(r)
                repo.setServerStatus("fail", detail)
                repo.setInboundWarning(getString(R.string.fw_err_inbound_rules))
            }
        }
    }

    /** UIDs bloqueados según la red ACTIVA (Wi-Fi vs datos) para iptables. */
    private fun blockedUidsForShell(): Set<Int> {
        val repository = ServiceLocator.firewallRepository
        val settings = runBlocking {
            ServiceLocator.settingsRepository.settings.first()
        }
        val metered = isMetered()
        val self = Process.myUid()
        return repository.installedApps().filter {
            it.uid != self && FirewallRepository.isOutboundBlocked(
                uid = it.uid,
                metered = metered,
                screenOff = lastScreenOff,
                screenOffBlocking = settings.firewallScreenOff,
                policyBlockAll = settings.firewallPolicy == FirewallRepository.POLICY_BLOCK,
                rules = repository.rulesSnapshot()
            )
        }.map { it.uid }.toSet()
    }

    private fun runnerFor(mode: String): PrivilegedRunner = when (mode) {
        "root" -> RootRunner()
        "shizuku" -> ShizukuRunner()
        else -> DhizukuRunner()
    }

    private fun probeRoot(): Boolean = try {
        RootRunner().runCommand("id") != null
    } catch (_: Exception) {
        false
    }

    // ===== Backend políticas de sistema (ConnectivityManager / NPM) =======

    /**
     * v1.3.3: activa los métodos "connmgr" (ConnectivityManager, Android 13+:
     * corta TODA la red de cada app bloqueada) y "npm" (NetworkPolicyManager,
     * método clásico: bloquea los DATOS MÓVILES de cada app marcada). No hay
     * túnel VPN ni iptables: el bloqueo es una política del propio sistema
     * aplicada con la shell privilegiada (Shizuku → Dhizuku → root, el
     * primero disponible). Las reglas nuevas llegan por ACTION_REAPPLY.
     */
    /**
     * Método por políticas de sistema con proveedores y técnicas FIJADOS por el
     * modo: usa el primer proveedor disponible de [providers] y la primera
     * técnica de [techniques] que se aplique; si no, error (sin VPN).
     */
    private fun startPolicyBackend(providers: List<String>, techniques: List<String>) {
        val repository = ServiceLocator.firewallRepository
        val provider = providers.firstOrNull { providerAvailable(it) }
        if (provider == null) {
            repository.setLastError(getString(R.string.fw_err_no_privileges))
            repository.setRunning(false, "", 0, "")
            stopSelf()
            return
        }
        for (b in techniques) {
            if (!running) return
            runner = runnerFor(provider)
            backend = b
            if (applyPolicyRules(add = true)) {
                policyRulesApplied = true
                repository.setLastError(null)
                repository.setProvider(provider)
                repository.setRunning(true, backend, countPolicyBlocked(), "")
                return
            }
            runCatching { applyPolicyRules(add = false) }
        }
        repository.setLastError(getString(R.string.fw_err_policy))
        repository.setRunning(false, "", 0, "")
        stopSelf()
    }

    /** Aplica (add=true) o retira (add=false) las políticas por app. */
    private fun applyPolicyRules(add: Boolean): Boolean {
        val r = runner ?: return false
        val repository = ServiceLocator.firewallRepository
        val self = Process.myUid()
        val rules = repository.rulesSnapshot()
        val apps = repository.installedApps().filter { it.uid != self }

        if (backend == BACKEND_NPM) {
            // NetworkPolicyManager: blacklists de "restringir en segundo
            // plano" → solo redes METERED (datos móviles)
            val targets = if (add) {
                apps.filter {
                    FirewallRepository.isAppBlocked(
                        uid = it.uid, metered = true, screenOff = false,
                        screenOffBlocking = false, policyBlockAll = false, rules = rules
                    )
                }.map { it.uid }.toSet()
            } else {
                appliedPolicyUids + (PolicyRegistry.load(filesDir)?.uids ?: emptySet())
            }
            // RONDA 3: registro persistente ANTES de aplicar y reaplicación
            // por diferencia (antes: retirar todo y volver a poner =
            // ventana fail-open en cada cambio de reglas)
            if (add) PolicyRegistry.save(filesDir, PolicyRegistry.Entry(backend, uids = targets))
            var ok = true
            for (uid in targets) {
                val cmd = if (add) {
                    "cmd netpolicy add restrict-background-blacklist $uid && echo NPM_OK"
                } else {
                    "cmd netpolicy remove restrict-background-blacklist $uid 2>/dev/null; echo NPM_DONE"
                }
                val out = r.runCommand(cmd).orEmpty()
                if (add && !out.contains("NPM_OK")) ok = false
            }
            if (add) {
                for (uid in appliedPolicyUids - targets) {
                    r.runCommand("cmd netpolicy remove restrict-background-blacklist $uid 2>/dev/null; echo NPM_DONE")
                }
                appliedPolicyUids = targets
            } else {
                appliedPolicyUids = emptySet()
                PolicyRegistry.clear(filesDir)
            }
            return ok
        }

        // ConnectivityManager (Android 13+): bloquea TODA la red de cada
        // paquete (Wi-Fi y datos)
        val targets = if (add) {
            apps.filter {
                val metered = FirewallRepository.isAppBlocked(
                    uid = it.uid, metered = true, screenOff = false,
                    screenOffBlocking = false, policyBlockAll = false, rules = rules
                )
                val wifi = FirewallRepository.isAppBlocked(
                    uid = it.uid, metered = false, screenOff = false,
                    screenOffBlocking = false, policyBlockAll = false, rules = rules
                )
                metered || wifi
            }.flatMap { app ->
                runCatching { packageManager.getPackagesForUid(app.uid)?.toList().orEmpty() }
                    .getOrDefault(emptyList())
            }.toSet()
        } else {
            appliedPolicyPkgs + (PolicyRegistry.load(filesDir)?.pkgs ?: emptySet())
        }
        if (add) PolicyRegistry.save(filesDir, PolicyRegistry.Entry(backend, pkgs = targets))
        var ok = true
        for (pkg in targets) {
            if (add && !setPackageNetworking(r, pkg, enabled = false)) ok = false
            if (!add) setPackageNetworking(r, pkg, enabled = true)
        }
        if (add) {
            for (pkg in appliedPolicyPkgs - targets) {
                setPackageNetworking(r, pkg, enabled = true)
            }
            appliedPolicyPkgs = targets
        } else {
            appliedPolicyPkgs = emptySet()
            PolicyRegistry.clear(filesDir)
        }
        return ok
    }

    /**
     * `cmd connectivity set-package-networking-enabled <pkg> <0|false>`.
     * La forma exacta del argumento cambió entre versiones: se prueba
     * primero la que funcionó la última vez y luego la otra.
     */
    private fun setPackageNetworking(r: PrivilegedRunner, pkg: String, enabled: Boolean): Boolean {
        val forms = listOfNotNull(connmgrArgForm, "num", "bool").distinct()
        for (form in forms) {
            val arg = when {
                enabled && form == "num" -> "1"
                !enabled && form == "num" -> "0"
                enabled -> "true"
                else -> "false"
            }
            val out = r.runCommand(
                "cmd connectivity set-package-networking-enabled $pkg $arg && echo CM_OK"
            ).orEmpty()
            if (out.contains("CM_OK")) {
                connmgrArgForm = form
                return true
            }
        }
        return false
    }

    /** Apps que perderían la red con el método activo (para el estado). */
    private fun countPolicyBlocked(): Int {
        val repository = ServiceLocator.firewallRepository
        val self = Process.myUid()
        val rules = repository.rulesSnapshot()
        fun blocked(uid: Int, metered: Boolean): Boolean = FirewallRepository.isAppBlocked(
            uid = uid, metered = metered, screenOff = false,
            screenOffBlocking = false, policyBlockAll = false, rules = rules
        )
        return repository.installedApps().count {
            it.uid != self && if (backend == BACKEND_NPM) {
                blocked(it.uid, metered = true)
            } else {
                blocked(it.uid, metered = true) || blocked(it.uid, metered = false)
            }
        }
    }

    /** Shizuku → Dhizuku → root: el primer proveedor de privilegios vivo. */
    private fun autoPrivilegedPick(): Pair<String, PrivilegedRunner>? {
        if (PrivilegedAvailability.shizukuBinderPresent() &&
            PrivilegedAvailability.shizukuGranted()
        ) return "shizuku" to ShizukuRunner()
        if (runCatching { PrivilegedAvailability.dhizukuGranted(this) }.getOrDefault(false)) {
            return "dhizuku" to DhizukuRunner()
        }
        if (probeRoot()) return "root" to RootRunner()
        return null
    }

    private fun autoPrivilegedRunner(): PrivilegedRunner? {
        if (PrivilegedAvailability.shizukuBinderPresent() &&
            PrivilegedAvailability.shizukuGranted()
        ) return ShizukuRunner()
        if (PrivilegedAvailability.dhizukuGranted(this)) return DhizukuRunner()
        if (probeRoot()) return RootRunner()
        return null
    }

    // ===== Vigilancia de red, pantalla y parada ==========================

    private fun isMetered(): Boolean = try {
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = cm.getNetworkCapabilities(cm.activeNetwork)
        caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
    } catch (_: Exception) {
        false
    }

    private fun currentIface(): String? = try {
        val cm = getSystemService(ConnectivityManager::class.java)
        val lp: LinkProperties? = cm.getLinkProperties(cm.activeNetwork)
        lp?.interfaceName
    } catch (_: Exception) {
        null
    }

    private fun isScreenOff(): Boolean = try {
        val pm = getSystemService(android.os.PowerManager::class.java)
        !pm.isInteractive
    } catch (_: Exception) {
        false
    }

    /**
     * v1.4.5: reponer reglas NUNCA en el hilo principal.
     *
     * Aqui dentro hay un runBlocking leyendo ajustes y decenas de comandos `su`
     * con iptables, que tardan segundos. Se llamaba desde onStartCommand (hilo
     * principal) y desde los avisos de red y pantalla, asi que al conceder un
     * acceso local la app se quedaba colgada ("AntiV no responde" en el movil)
     * y en la tele el sistema la mataba. Ahora el trabajo va al hilo de control
     * en serie, que ya existe, y la app sigue respondiendo.
     */
    private fun rebuild() {
        if (!running) return
        try {
            ctl.execute {
                try {
                    rebuildBlocking()
                } catch (t: Throwable) {
                    com.antiv.app.CrashReporter.log("FW rebuild fallo: " + t)
                    runCatching {
                        ServiceLocator.firewallRepository.setLastError(
                            getString(R.string.fw_err_iptables) + " (" +
                                (t.message ?: t.javaClass.simpleName) + ")"
                        )
                    }
                }
            }
        } catch (t: Throwable) {
            com.antiv.app.CrashReporter.log("FW rebuild no se pudo encolar: " + t)
        }
    }

    /** Cuerpo de [rebuild], siempre en el hilo de control. */
    private fun rebuildBlocking() {
        if (!running) return
        synchronized(rebuildLock) {
            val settings = runBlocking {
                ServiceLocator.settingsRepository.settings.first()
            }
            // v1.3.3: regla nueva o cambio relevante → reponer políticas
            if (backend == BACKEND_CONNMGR || backend == BACKEND_NPM) {
                ServiceLocator.firewallRepository.loadRulesBlocking()
                // RONDA 3: por diferencia, sin retirar todo primero
                // (ventana fail-open en cada cambio de reglas)
                val ok = applyPolicyRules(add = true)
                ServiceLocator.firewallRepository.setLastError(
                    if (ok) null else getString(R.string.fw_err_policy)
                )
                ServiceLocator.firewallRepository.setRunning(
                    true, backend, countPolicyBlocked(), ""
                )
            } else if (backend == BACKEND_IPTABLES) {
                val iface = currentIface()
                applyShellRules(add = false, iface = iface)
                ServiceLocator.firewallRepository.loadRulesBlocking()
                val ok = applyShellRules(add = true, iface = iface)
                if (!ok) {
                    ServiceLocator.firewallRepository.setLastError(
                        getString(R.string.fw_err_iptables)
                    )
                } else {
                    ServiceLocator.firewallRepository.setLastError(null)
                }
                ServiceLocator.firewallRepository.setRunning(
                    true, BACKEND_IPTABLES, countBlocked(iface == null), iface.orEmpty()
                )
            } else {
                ServiceLocator.firewallRepository.loadRulesBlocking()
                rebuildTunnelLocked()
            }
        }
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                rebuild()
            }

            override fun onCapabilitiesChanged(
                network: Network,
                capabilities: NetworkCapabilities
            ) {
                val metered = !capabilities.hasCapability(
                    NetworkCapabilities.NET_CAPABILITY_NOT_METERED
                )
                if (metered != lastMetered) rebuild()
            }
        }
        try {
            cm.registerDefaultNetworkCallback(callback)
            networkCallback = callback
        } catch (_: Exception) {
        }
    }

    private fun registerScreenWatcher() {
        if (screenReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                // El ajuste se lee en cada evento (puede cambiar en caliente);
                // sin él el bloqueo con pantalla apagada no hace nada
                ServiceLocator.appScope.launch(Dispatchers.IO) {
                    val settings = runCatching {
                        runBlocking { ServiceLocator.settingsRepository.settings.first() }
                    }.getOrNull() ?: return@launch
                    if (!settings.firewallScreenOff) return@launch
                    val off = intent.action == Intent.ACTION_SCREEN_OFF
                    if (off != lastScreenOff) {
                        lastScreenOff = off
                        rebuild()
                    }
                }
            }
        }
        val filter = IntentFilter(Intent.ACTION_SCREEN_ON)
        filter.addAction(Intent.ACTION_SCREEN_OFF)
        registerReceiver(receiver, filter)
        screenReceiver = receiver
        lastScreenOff = isScreenOff()
    }

    private fun stopFirewall() {
        running = false
        gen++
        synchronized(rebuildLock) {
            tun?.let { runCatching { it.close() } }
            tun = null
        }
        if (shellRulesApplied) {
            shellRulesApplied = false
            runCatching { applyShellRules(add = false, iface = currentIface()) }
        }
        // v1.3.3: retira las políticas de sistema aplicadas (npm/connmgr)
        if (policyRulesApplied) {
            policyRulesApplied = false
            runCatching { applyPolicyRules(add = false) }
        }
        networkCallback?.let { cb ->
            runCatching {
                getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb)
            }
            networkCallback = null
        }
        screenReceiver?.let { rec ->
            runCatching { unregisterReceiver(rec) }
            screenReceiver = null
        }
        ServiceLocator.firewallRepository.setRunning(false, "", 0, "")
        SharedVpnService.fwVpnWanted = false
        SharedVpnService.update(this)
    }

    /** v1.4.1: si el túnel compartido ocupa la VPN, que nos la quite no apaga el servicio. */
    override fun onRevoke() {
        if (SharedVpnService.requested || SharedVpnService.active) return
        super.onRevoke()
    }

    private fun startForegroundWith(blockedApps: Int) {
        if (Build.VERSION.SDK_INT >= 26) {
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.fw_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                )
            )
        }
        val content = Intent(this, MainActivity::class.java)
        val pending = PendingIntent.getActivity(
            this, 0, content,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.fw_notif_title))
            .setContentText(getString(R.string.fw_notif_text_fmt, blockedApps))
            .setContentIntent(pending)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
        ServiceLocator.notifier.foregroundFor(this, NOTIFICATION_ID, notification)
    }

    override fun onDestroy() {
        stopFirewall()
        super.onDestroy()
        runCatching { ServiceLocator.notifier.refreshStatusSoon() }
    }

    companion object {
        const val ACTION_STOP = "com.antiv.app.action.STOP_FIREWALL"
        const val ACTION_REAPPLY = "com.antiv.app.action.REAPPLY_FIREWALL"

        /** Red interna del túnel del cortafuegos (distinta de la de URL). */
        private const val FW_ADDRESS = "10.112.223.3"
        private const val FW_ADDRESS_V6 = "fd75:616e:7469:76::1"

        /**
         * v1.4.2: comando que elimina TODAS las cadenas ANTIV_* de iptables e
         * ip6tables (salto + vaciado + borrado; el salto se repite por si quedo
         * duplicado). Reglas huerfanas tras desinstalar con el firewall activo.
         */
        fun orphanCleanupCommand(): String {
            fun one(bin: String, jumpChain: String, hook: String, vararg chains: String): String =
                "while $bin -w -D $hook -j $jumpChain 2>/dev/null; do :; done; " +
                    chains.joinToString("") { "$bin -w -F $it 2>/dev/null; " } +
                    chains.joinToString("") { "$bin -w -X $it 2>/dev/null; " }
            return one("iptables", "ANTIV_FW", "OUTPUT", "ANTIV_FW") +
                one("iptables", "ANTIV_FW_IN", "INPUT", "ANTIV_FW_IN", "ANTIV_FW_LAN") +
                one("ip6tables", "ANTIV_FW", "OUTPUT", "ANTIV_FW") +
                one("ip6tables", "ANTIV_FW_IN6", "INPUT", "ANTIV_FW_IN6", "ANTIV_FW_LAN6") +
                "echo ORPHANS_CLEAN"
        }

        /** Backend activo mostrado en la UI ("vpn" o "iptables"). */
        const val BACKEND_VPN = "vpn"
        private const val BACKEND_IPTABLES = "iptables"

        /** v1.3.3: backends por políticas de sistema (sin túnel). */
        const val BACKEND_CONNMGR = "connmgr"
        const val BACKEND_NPM = "npm"
        const val MODE_VPN = "vpn"
        private const val CHANNEL_ID = "firewall"
        private const val NOTIFICATION_ID = 41003
    }
}
