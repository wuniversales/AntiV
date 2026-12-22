package com.antiv.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.DhizukuRunner
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.engine.RootRunner
import com.antiv.app.engine.SuLocator
import com.antiv.app.service.FirewallVpnService
import com.antiv.app.engine.ShizukuRunner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * "Protección activa de URL" con dos familias de funcionamiento:
 *
 *  - **VPN** (por defecto): VPN local que solo enruta la IP del DNS interno
 *    (10.111.222.1/32); el resto del tráfico sale por la red normal. Para
 *    cada consulta DNS se comprueba el dominio y se responde NXDOMAIN si está
 *    en las listas (bloqueo por defecto), avisando al usuario.
 *  - **shell privilegiado** (root / Shizuku / Dhizuku): sin VPN. Aplica una
 *    regla iptables que redirige todo el DNS del dispositivo (UDP/53) a un
 *    resolutor local en 127.0.0.1:5354 que filtra con las mismas listas y
 *    reenvía al upstream. Al detenerse, la regla se elimina.
 *
 * FIX v1.1.23 (DNS encriptado / "DNS privado"): el upstream del filtro va
 * cifrado por DoH (ver DnsFilterEngine). El "DNS privado" del sistema en
 * modo ESTRICTO sigue siendo imposible dentro de esta VPN por diseño de
 * Android: netd liga su conexión DoT (TCP/853) a la red de la VPN, cuya
 * tabla solo enruta la IP del DNS interno (no hay ruta al servidor DoT), así
 * que el sistema avisa "DNS privado no disponible" y marca la red sin
 * internet. Al arrancar se detecta ese modo y se muestra un aviso claro con
 * la solución (poner el DNS privado en Automático o desactivarlo; AntiV ya
 * cifra el DNS por su cuenta). Otras limitaciones (README): apps con DNS
 * fijo y DNS por TCP/IPv6 pueden saltarse el filtro.
 */
class UrlFilterVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var localListener: DatagramSocket? = null

    @Volatile private var running = false

    @Volatile private var shellRulesApplied = false

    @Volatile private var mode = ShellMode.VPN

    private val blockedSinceNotify = AtomicInteger(0)
    private val lastNotifyAt = AtomicLong(0)

    override fun onCreate() {
        super.onCreate()
        updateForegroundNotification()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopFilter()
            stopSelf()
            return START_NOT_STICKY
        }
        if (!running) startFilter()
        return START_STICKY
    }

    /** Arranca el bucle de filtrado en un hilo propio (no bloquea el main). */
    private fun startFilter() {
        running = true
        val rawMode = ServiceLocator.settingsRepository.settingsBlocking().urlFilterMode
        // v1.2.6: "auto" (Automático, nuevo modo por defecto) → iptables por
        // root si está disponible (mismo criterio que el cortafuegos); si no,
        // VPN local. Los modos concretos siguen eligiéndose a mano.
        mode = if (rawMode == "auto") {
            if (com.antiv.app.engine.PrivilegedAvailability.rootAvailable()) ShellMode.ROOT else ShellMode.VPN
        } else {
            ShellMode.from(rawMode)
        }
        // v1.4.1: en VPN, el túnel puede compartirse con el Cortafuegos
        SharedVpnService.urlVpnWanted = mode == ShellMode.VPN
        val reader = Thread({
            try {
                // Carga rápida desde la caché de disco; si está caducada el
                // refresco completo corre aparte sin detener el filtrado
                runBlocking { ServiceLocator.urlFilterRepository.ensureLoaded() }
                ServiceLocator.appScope.launch(Dispatchers.IO) {
                    if (ServiceLocator.urlFilterRepository.isStale()) {
                        runCatching { ServiceLocator.urlFilterRepository.refreshLists() }
                    }
                }
                ServiceLocator.urlFilterRepository.setActiveMode(mode.id)
                // v1.4.1: si el usuario lo permitió, DNS privado de Android en "off"
                // mientras la protección está activa (se restaura al apagar)
                if (PrivateDnsGuard.autoAdjust(this) && PrivateDnsGuard.live(this).mode != "off") {
                    // root: automático; Shizuku: si tiene permiso; permiso adb: si está concedido
                    val okOff = PrivateDnsGuard.applyOff(this, viaRoot = mode == ShellMode.ROOT)
                    if (!okOff && PrivateDnsGuard.live(this).mode == "hostname") {
                        ServiceLocator.urlFilterRepository.setLastError(
                            getString(R.string.settings_pdns_fail)
                        )
                    }
                }
                when (mode) {
                    ShellMode.VPN -> {
                        while (running) {
                            if (SharedVpnService.wantShared()) {
                                // túnel compartido con el Cortafuegos: esperar a que acabe
                                SharedVpnService.update(this)
                                synchronized(SharedVpnService.monitor) {
                                    while (running && SharedVpnService.wantShared()) {
                                        SharedVpnService.monitor.wait(1000)
                                    }
                                }
                                continue
                            }
                            if (establishTunnel() == null) {
                                running = false
                                return@Thread
                            }
                            // FIX v1.1.23: avisa si el DNS privado del sistema
                            // está en modo estricto (rompe el internet DENTRO de
                            // la VPN local; el filtro no puede arreglarlo)
                            checkSystemPrivateDns()
                            readVpnLoop()
                            // si el túnel cayó porque pasó al compartido, se vuelve a esperar
                            if (!SharedVpnService.wantShared()) break
                        }
                    }
                    ShellMode.ROOT, ShellMode.SHIZUKU, ShellMode.DHIZUKU -> {
                        checkSystemPrivateDns()
                        startShellMode()
                    }
                }
            } catch (_: Throwable) {
                // El túnel/listener se cerró (stopFilter) o error irrecuperable
            } finally {
                running = false
                if (mode == ShellMode.VPN) {
                    SharedVpnService.urlVpnWanted = false
                    SharedVpnService.update(this)
                }
            }
        }, "antiv-url-filter")
        reader.start()
    }

    private fun establishTunnel(): ParcelFileDescriptor? {
        // FIX v1.2.0: Android solo permite UNA VPN activa — si el cortafuegos
        // está corriendo en modo VPN, su túnel ocupa la ranura
        val fw = runCatching { ServiceLocator.firewallRepository }.getOrNull()
        // v1.4.1: solo es conflicto si el túnel compartido falló
        if (fw != null && fw.state.value.running &&
            fw.state.value.backend == FirewallVpnService.BACKEND_VPN &&
            SharedVpnService.fwVpnWanted && SharedVpnService.failed
        ) {
            ServiceLocator.urlFilterRepository.setLastError(
                getString(R.string.url_filter_err_firewall_conflict)
            )
            stopSelf()
            return null
        }
        // v1.4.3: sin consentimiento VPN no hay túnel posible (establish
        // fallaría). En "auto" solo se llega aquí si root no pudo aplicar, o
        // al arrancar el servicio directo (arranque del sistema, restauración
        // de copia). Aviso claro en vez del error genérico.
        if (prepare(this) != null) {
            ServiceLocator.urlFilterRepository.setLastError(
                getString(R.string.url_filter_err_vpn_consent)
            )
            stopSelf()
            return null
        }
        val vpn = try {
            val builder = Builder()
                .setSession(getString(R.string.url_filter_notif_title))
                .setMtu(1500)
                .addAddress(VPN_ADDRESS, 32)
                .addDnsServer(VPN_DNS)
                .addRoute(VPN_DNS, 32)
            // RONDA 3: AntiV fuera de su propio filtro (un DoH por
            // hostname podía resolverse a través del filtro: recursión)
            runCatching { builder.addDisallowedApplication(packageName) }
            builder.establish()
        } catch (_: Throwable) {
            null
        }
        if (vpn == null) {
            // Otro VPN activo o permiso revocado: no se puede filtrar
            ServiceLocator.urlFilterRepository.setLastError(
                getString(R.string.url_filter_err_vpn)
            )
            stopSelf()
        }
        tun = vpn
        return vpn
    }

    /**
     * FIX v1.1.23: comprueba el "DNS privado" del sistema (Ajustes de
     * Android → Red → DNS privado). En modo ESTRICTO (valor "hostname")
     * Android intenta DNS-over-TLS contra el servidor configurado LIGANDO la
     * conexión a la red de la VPN; como esta VPN solo enruta la IP de su DNS
     * interno (10.111.222.1/32), esa conexión no tiene ruta y Android marca
     * la red como "sin internet". En modo Automático/Detectar el fallo de la
     * sonda DoT es inofensivo (reintenta con el DNS normal de la VPN). Solo
     * se avisa: cambiar el ajuste del sistema es decisión del usuario.
     */
    private fun checkSystemPrivateDns() {
        val mode = runCatching {
            android.provider.Settings.Global.getString(contentResolver, "private_dns_mode")
        }.getOrNull()
        if (mode != "hostname") {
            ServiceLocator.urlFilterRepository.setLastError(null)
            return
        }
        val host = runCatching {
            android.provider.Settings.Global.getString(contentResolver, "private_dns_specifier")
        }.getOrNull().orEmpty()
        val base = getString(R.string.url_filter_err_private_dns_strict)
        ServiceLocator.urlFilterRepository.setLastError(
            if (host.isNotBlank()) "$base (servidor: $host)" else base
        )
    }

    /** Modo shell (root/Shizuku/Dhizuku): iptables + resolutor local. */
    private fun startShellMode() {
        // FIX v1.1.17: iptables exige CAP_NET_ADMIN; Dhizuku y Shizuku
        // ejecutan como uid shell (2000) y NO pueden aplicar reglas de
        // firewall. Antes fallaba con un error genérico de iptables.
        if (mode != ShellMode.ROOT) {
            ServiceLocator.urlFilterRepository.setLastError(
                getString(R.string.url_filter_err_shell_iptables)
            )
            stopSelf()
            return
        }
        // FIX v1.1.14: Dhizuku exige init() en ESTE proceso antes de usar su
        // API; si el servicio arranca sin haber pasado por Ajustes, la llamada
        // a newProcess fallaría siempre
        if (mode == ShellMode.DHIZUKU && !PrivilegedAvailability.dhizukuGranted(this)) {
            ServiceLocator.urlFilterRepository.setLastError(
                getString(R.string.url_filter_err_dhizuku)
            )
            stopSelf()
            return
        }
        val runner = runnerFor(mode)
        val probe = runner.runCommand("id")
        if (probe == null) {
            // FIX v1.1.14: incluye el motivo concreto (su no encontrado, etc.)
            ServiceLocator.urlFilterRepository.setLastError(
                getString(
                    when (mode) {
                        ShellMode.ROOT -> R.string.url_filter_err_root
                        ShellMode.SHIZUKU -> R.string.url_filter_err_shizuku
                        else -> R.string.url_filter_err_dhizuku
                    }
                ) + " (" + (when (mode) {
                    ShellMode.ROOT -> SuLocator.lastError ?: "sin detalle"
                    else -> if (!com.antiv.app.engine.PrivilegedAvailability.shizukuBinderPresent() && mode == ShellMode.SHIZUKU) "Shizuku no está en marcha"
                        else if (com.antiv.app.engine.PrivilegedAvailability.shizukuNeedsPermission()) "Shizuku no ha autorizado a AntiV"
                        else "el servicio no respondió"
                }) + ")" +
                    " · " + getString(R.string.scan_root_hint_magisk31)
            )
            stopSelf()
            return
        }
        // v1.4.3: PRIMERO el resolutor, DESPUES desviar el DNS. Al reves habia
        // una ventana (y la sonda de red de Android cae justo ahi) en la que el
        // DNS apuntaba a un puerto sin nadie escuchando: la red salia "sin
        // internet" aunque luego navegara.
        if (!runLocalDnsListener()) {
            ServiceLocator.urlFilterRepository.setLastError(
                getString(R.string.url_filter_err_dns_listener)
            )
            stopSelf()
            return
        }
        if (!applyShellRules(runner, add = true)) {
            ServiceLocator.urlFilterRepository.setLastError(
                getString(R.string.url_filter_err_iptables)
            )
            runCatching { localListener?.close() }
            localListener = null
            stopSelf()
            return
        }
        shellRulesApplied = true
        ServiceLocator.urlFilterRepository.setLastError(null)
    }

    private fun runnerFor(mode: ShellMode): com.antiv.app.engine.PrivilegedRunner = when (mode) {
        ShellMode.ROOT -> RootRunner()
        ShellMode.SHIZUKU -> ShizukuRunner()
        else -> DhizukuRunner()
    }

    /**
     * Añade o elimina la regla iptables. La salida se verifica porque los
     * runners ignoran el código de salida: encadenamos `&& echo IPTABLES_OK`.
     */
    /**
     * v1.4.3: poner o quitar la regla del DNS delegando en UrlFilterRulesGuard,
     * que lleva la marca en disco y verifica de verdad con -C.
     */
    private fun applyShellRules(
        runner: com.antiv.app.engine.PrivilegedRunner,
        add: Boolean
    ): Boolean = if (add) {
        UrlFilterRulesGuard.install(this, runner)
    } else {
        UrlFilterRulesGuard.uninstall(this, runner)
    }

    /**
     * Resolutor local al que iptables REDIRECT envía el DNS. Enlaza a 0.0.0.0
     * (el paquete redirigido llega por loopback pero una vinculación a
     * 127.0.0.1 exclusiva falla en algunos kernels con REDIRECT).
     */
    private fun runLocalDnsListener(): Boolean {
        val engine = DnsFilterEngine(this)
        // v1.4.3: reuseAddress + error controlado. Si el puerto no se puede
        // abrir, el que llama quita la regla y para: antes se quedaba la regla
        // puesta sin resolutor y el telefono se quedaba sin DNS.
        val socket = try {
            DatagramSocket(null).apply {
                reuseAddress = true
                bind(java.net.InetSocketAddress(LOCAL_DNS_PORT))
            }
        } catch (_: Throwable) {
            return false
        }
        localListener = socket
        val buffer = ByteArray(8192)
        // v1.4.3: varias consultas a la vez. Antes se atendian de una en una:
        // una sola consulta lenta (un reenvio que se quedaba esperando)
        // bloqueaba a todas las demas y el navegador se quedaba sin resolver
        // nada aunque el resolutor estuviera vivo.
        val pool = java.util.concurrent.Executors.newFixedThreadPool(4) { r ->
            Thread(r, "antiv-dns").apply { isDaemon = true }
        }
        while (running) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                socket.receive(packet)
            } catch (_: Exception) {
                break // socket cerrado por stopFilter
            }
            val query = buffer.copyOf(packet.length)
            val clientAddress = packet.address
            val clientPort = packet.port
            try {
                pool.execute {
                    val response = engine.handle(query)
                    try {
                        socket.send(
                            DatagramPacket(response, response.size, clientAddress, clientPort)
                        )
                    } catch (_: Exception) {
                    }
                }
            } catch (_: Exception) {
                break // pool cerrado
            }
        }
        runCatching { pool.shutdownNow() }
        return true
    }

    /** Bucle VPN: lee paquetes del túnel y atiende solo DNS UDP. */
    private fun readVpnLoop() {
        val vpn = tun ?: return
        val engine = DnsFilterEngine(this) { socket -> protect(socket) }
        val input = FileInputStream(vpn.fileDescriptor)
        val output = FileOutputStream(vpn.fileDescriptor)
        val buffer = ByteArray(32767)
        while (running) {
            val size = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (size < 28) continue
            if ((buffer[0].toInt() and 0xF0) != 0x40) continue // solo IPv4
            if ((buffer[9].toInt() and 0xFF) != PROTO_UDP) continue
            val ihl = (buffer[0].toInt() and 0x0F) * 4
            if (size < ihl + 8) continue
            val dstPort = ((buffer[ihl + 2].toInt() and 0xFF) shl 8) or
                (buffer[ihl + 3].toInt() and 0xFF)
            if (dstPort != DnsFilterEngine.DNS_PORT) continue
            val clientIp = buffer.copyOfRange(12, 16)
            val clientPort = ((buffer[ihl].toInt() and 0xFF) shl 8) or
                (buffer[ihl + 1].toInt() and 0xFF)
            val dnsQuery = buffer.copyOfRange(ihl + 8, size)
            ServiceLocator.appScope.launch(Dispatchers.IO) {
                val response = engine.handle(dnsQuery)
                writeResponse(response, clientIp, clientPort, output)
            }
        }
    }

    /** Envía una respuesta IP+UDP por el túnel hacia la app que preguntó. */
    private fun writeResponse(
        payload: ByteArray,
        clientIp: ByteArray,
        clientPort: Int,
        output: FileOutputStream
    ) {
        if (payload.size > 65000) return
        val packet = ByteArray(28 + payload.size)
        // Cabecera IP (20 bytes): origen = DNS interno, destino = cliente
        packet[0] = 0x45
        packet[8] = 64 // TTL
        packet[9] = PROTO_UDP.toByte()
        val totalLen = packet.size
        packet[2] = (totalLen shr 8).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[12] = 10; packet[13] = 111; packet[14] = 222.toByte(); packet[15] = 1
        System.arraycopy(clientIp, 0, packet, 16, 4)
        // Cabecera UDP (8 bytes): origen 53, destino el puerto del cliente,
        // checksum 0 (legal en IPv4)
        packet[20] = 0
        packet[21] = DnsFilterEngine.DNS_PORT.toByte()
        packet[22] = (clientPort shr 8).toByte()
        packet[23] = (clientPort and 0xFF).toByte()
        val udpLen = 8 + payload.size
        packet[24] = (udpLen shr 8).toByte()
        packet[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(payload, 0, packet, 28, payload.size)
        val checksum = ipChecksum(packet, 20)
        packet[10] = (checksum shr 8).toByte()
        packet[11] = (checksum and 0xFF).toByte()
        synchronized(output) {
            try {
                output.write(packet)
                output.flush()
            } catch (_: Exception) {
            }
        }
    }

    /** Suma de complemento a uno del RFC 1071 sobre los primeros [length] bytes. */
    private fun ipChecksum(header: ByteArray, length: Int): Int {
        var sum = 0
        var i = 0
        while (i < length) {
            sum += ((header[i].toInt() and 0xFF) shl 8) or (header[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (sum shr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun updateForegroundNotification() {
        val last = lastNotifyAt.get()
        val now = System.currentTimeMillis()
        val total = ServiceLocator.urlFilterRepository.stats.value.blockedTotal
        // Aviso sin ruido: refresco del contador como máximo cada 30 s
        if (now - last < 30_000 && lastNotifyAt.get() != 0L && blockedSinceNotify.get() < 10) {
            return
        }
        if (lastNotifyAt.compareAndSet(last, now)) {
            blockedSinceNotify.set(0)
            ServiceLocator.notifier.foregroundFor(this, NOTIFICATION_ID, buildNotification(total))
        }
    }

    private fun buildNotification(blockedTotal: Int): Notification {
        if (Build.VERSION.SDK_INT >= 26) {
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.url_filter_channel_name),
                    NotificationManager.IMPORTANCE_LOW
                )
            )
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.url_filter_notif_title))
            .setContentText(getString(R.string.url_filter_notif_text_fmt, blockedTotal))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    /** v1.4.1: si el túnel compartido ocupa la VPN, que nos la quite no apaga el servicio. */
    override fun onRevoke() {
        if (SharedVpnService.requested || SharedVpnService.active) return
        super.onRevoke()
    }

    private fun stopFilter() {
        running = false
        SharedVpnService.urlVpnWanted = false
        SharedVpnService.update(this)
        // v1.4.3: PRIMERO la regla del DNS y verificada; despues se cierra el
        // resolutor. Al reves (como estaba) cualquier fallo dejaba el DNS
        // apuntando a un puerto sin nadie escuchando: sin red hasta reiniciar.
        if (shellRulesApplied || UrlFilterRulesGuard.isPending(this)) {
            val removed = runCatching { applyShellRules(runnerFor(mode), add = false) }
                .getOrDefault(false)
            if (removed) {
                shellRulesApplied = false
            } else {
                // se queda la marca: se reintenta al abrir la app o al arrancar
                runCatching {
                    ServiceLocator.urlFilterRepository.setLastError(
                        getString(R.string.url_filter_err_rules_left)
                    )
                }
            }
        }
        try {
            tun?.close()
        } catch (_: Exception) {
        }
        tun = null
        try {
            localListener?.close()
        } catch (_: Exception) {
        }
        localListener = null
        // v1.4.1: devolver el DNS privado original (en hilo: puede lanzar un shell)
        if (PrivateDnsGuard.hasPending(this)) {
            val t = Thread { runCatching { PrivateDnsGuard.restore(applicationContext) } }
            t.start()
            runCatching { t.join(4000) }
        }
    }

    override fun onDestroy() {
        stopFilter()
        super.onDestroy()
        runCatching { ServiceLocator.notifier.refreshStatusSoon() }
    }

    /** Modos de funcionamiento seleccionables en Ajustes. */
    enum class ShellMode(val id: String) {
        VPN("vpn"),
        ROOT("root"),
        SHIZUKU("shizuku"),
        DHIZUKU("dhizuku");

        companion object {
            fun from(id: String): ShellMode = entries.firstOrNull { it.id == id } ?: VPN
        }
    }

    companion object {
        const val ACTION_STOP = "com.antiv.app.action.STOP_URL_FILTER"

        /** Red interna del túnel: solo la IP del DNS se enruta por aquí. */
        private const val VPN_ADDRESS = "10.111.222.3"
        private const val VPN_DNS = "10.111.222.1"
        private const val PROTO_UDP = 17
        private const val CHANNEL_ID = "url_filter"
        private const val NOTIFICATION_ID = 41002

        /** Puerto del resolutor local al que iptables redirige el DNS. */
        const val LOCAL_DNS_PORT = 5354

    }
}
