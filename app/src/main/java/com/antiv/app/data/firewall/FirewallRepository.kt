package com.antiv.app.data.firewall

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.antiv.app.ServiceLocator
import com.antiv.app.data.settings.SettingsRepository
import com.antiv.app.engine.DhizukuRunner
import com.antiv.app.engine.PrivilegedRunner
import com.antiv.app.engine.RootRunner
import com.antiv.app.engine.ShizukuRunner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * "Cortafuegos" (funciones de referencia: de1984 / FirewallNoRoot). Cada app
 * puede bloquearse por separado en Wi-Fi y en datos móviles (el roaming queda
 * incluido en móvil). Dos políticas globales:
 *  - **permitir todo por defecto** (listas de bloqueo): los interruptores por
 *    app significan "bloquear".
 *  - **bloquear todo por defecto** (lista blanca): los interruptores por app
 *    significan "permitir" (el resto de apps pierde la red).
 *
 * Backend seleccionable:
 *  - **vpn**: túnel local que solo acepta el tráfico de las apps bloqueadas y
 *    lo descarta (funciona en todos los Android sin privilegios; mismo enfoque
 *    del túnel selectivo de de1984).
 *  - **root / shizuku / dhizuku**: reglas iptables con `-m owner` por UID,
 *    aplicadas solo a la interfaz activa (Wi-Fi o datos). Shizuku y Dhizuku
 *    corren como uid shell y en la mayoría de ROMs NO tienen CAP_NET_ADMIN:
 *    si iptables falla, el servicio cae automáticamente al backend VPN y
 *    explica el motivo. "auto" prueba root y, si no hay, usa la VPN.
 *
 * La persistencia usa el DataStore (set de entradas codificadas) para no
 * introducir dependencias nuevas: pkg|uid|wifi|mobile|etiqueta.
 */
class FirewallRepository(
    private val context: Context,
    private val settingsRepository: SettingsRepository
) {

    data class AppRule(
        val uid: Int,
        val pkg: String,
        val label: String,
        val wifiBlocked: Boolean,
        val mobileBlocked: Boolean,
        // v1.3.9: control por app de las conexiones ENTRANTES (servidor que
        // escucha: FTP, SSH, web…) y SALIENTES extra. El bloqueo de entrantes
        // solo es eficaz con iptables (root/Shizuku/Dhizuku); el saliente
        // también suma a las apps que pierden la red en los modos VPN/iptables
        val inboundBlocked: Boolean = false,
        val outboundBlocked: Boolean = false,
        // v1.3.12: EXCLUSIÓN total del cortafuegos (bypass). La app no entra
        // nunca en el túnel VPN ni recibe reglas iptables/connmgr/npm: pasa en
        // todas las políticas, redes y condiciones, incluso con la pantalla
        // apagada. Imprescindible para servidores locales (FTP, DLNA, web…):
        // si el túnel captura sus respuestas, los clientes de la LAN no
        // completan el handshake y el servidor deja de responder.
        val bypass: Boolean = false,
        // v1.4.0: «Servidor» — la app puede recibir conexiones NUEVAS desde la
        // red local (solo eficaz con iptables y el control de servidores activo)
        val server: Boolean = false,
        // v1.4.2: «Red local» — la app puede ACCEDER a la LAN (lista blanca,
        // solo eficaz con iptables y el selector de red local activo)
        val lan: Boolean = false,
        // v1.3.37: «Acceso Bluetooth» — true = AntiV ha DENEGADO el permiso
        // BLUETOOTH_CONNECT a esta app (pm revoke con método privilegiado;
        // Android 12+). Sin regla o false = estado del sistema intacto
        val btDenied: Boolean = false,
        // v1.3.37: «Ubicación» — true = AntiV ha DENEGADO los permisos de
        // localización (ACCESS_FINE/COARSE_LOCATION) a esta app (pm revoke
        // con método privilegiado). Sin regla o false = estado del sistema
        val locDenied: Boolean = false
    )

    /** App enumerada del dispositivo (para la lista de la pantalla). */
    data class AppEntry(
        val uid: Int,
        val pkg: String,
        val label: String,
        val isSystem: Boolean,
        val hasInternet: Boolean,
        val enabled: Boolean,
        // v1.3.37: estado REAL del permiso Bluetooth en el sistema (Android
        // 12+); en versiones anteriores siempre true (no aplica)
        val btGranted: Boolean = true,
        // v1.3.37: estado REAL de la ubicación en el sistema (precisa o
        // aproximada concedida)
        val locGranted: Boolean = true,
        // v1.3.38: la app DECLARA el permiso en su manifiesto; si no, el chip
        // sale bloqueado y deshabilitado (no se le puede dar lo que no pide)
        val btDeclared: Boolean = true,
        val locDeclared: Boolean = true
    ) {
        fun toRule(wifi: Boolean, mobile: Boolean) = AppRule(
            uid, pkg, label, wifi, mobile
        )
    }

    data class State(
        val running: Boolean = false,
        val backend: String = "",
        // v1.4.1: método privilegiado en uso ("root" | "shizuku" | "dhizuku" | "")
        val provider: String = "",
        val blockedApps: Int = 0,
        val droppedPackets: Long = 0,
        val droppedBytes: Long = 0,
        val iface: String = "",
        val lastError: String? = null,
        // v1.3.9: aviso NO fatal — las reglas de ENTRANTES por app no se
        // pudieron aplicar (kernel sin -m owner en INPUT, sin CAP_NET_ADMIN…);
        // el resto del cortafuegos sigue activo
        val inboundWarning: String? = null,
        /** v1.4.0: estado real del control «Servidor»: off|ok|v4only|fail|unavailable */
        val serverStatus: String = "off",
        /** error real de iptables o resumen (p. ej. "12 puertos bloqueados") */
        val serverDetail: String = ""
    )

    companion object {
        /**
         * v1.4.1: ¿puede el modo elegido (parado) aplicar iptables? Necesario
         * para «Servidor». Automático puede; root/Shizuku/Dhizuku solo con la
         * técnica Automática o iptables; policy y VPN no.
         */
        /**
         * v1.4.1: técnica de POLÍTICAS en uso ("connmgr" | "npm") o null si el
         * método es iptables/VPN (Wi-Fi y datos por separado). Con el
         * cortafuegos en marcha manda el backend real; si no, el modo elegido.
         */
        fun policyTechnique(mode: String, technique: String, running: Boolean, backend: String): String? {
            if (running) return if (backend == "connmgr" || backend == "npm") backend else null
            val resolved = when (technique) {
                "connmgr", "npm" -> technique
                else -> if (android.os.Build.VERSION.SDK_INT >= 33) "connmgr" else "npm"
            }
            return when (mode) {
                "policy" -> resolved
                "root", "shizuku", "dhizuku" ->
                    if (technique == "connmgr" || technique == "npm") technique else null
                else -> null
            }
        }

        fun serverCapableMode(mode: String, technique: String): Boolean = when (mode) {
            "auto" -> true
            "root", "shizuku", "dhizuku" -> technique == "auto" || technique == "iptables"
            else -> false
        }

        const val POLICY_ALLOW = "allow"
        const val POLICY_BLOCK = "block"

        /** Cadena iptables dedicada (no se toca ninguna regla ajena). */
        const val IPTABLES_CHAIN = "ANTIV_FW"

        /** v1.3.44: interfaces habituales de compartición (punto de acceso Wi-Fi,
         *  USB y Bluetooth). Se usan siempre, exista o no la interfaz, para que
         *  las reglas valgan aunque el punto de acceso se encienda después. */
        val TETHER_IFACES = listOf(
            "rndis0", "usb0", "wlan1", "ap0", "swlan0", "softap0",
            "bt-pan", "p2p0", "wlan2", "eth1"
        )

        /** v1.3.9: cadena iptables para el bloqueo de ENTRANTES por app (INPUT). */
        const val IPTABLES_CHAIN_IN = "ANTIV_FW_IN"

        /**
         * Veredicto puro (unit-testeado): ¿esta app pierde la red AHORA?
         * En política "allow" el interruptor de la red activa bloquea; en
         * "block" el interruptor de la red activa PERMITE y el resto pierde.
         * El bloqueo con pantalla apagada (ahorro de batería) es global.
         * v1.3.12: una app EXCLUIDA (bypass) nunca pierde la red, gane quien
         * gane todo lo demás (reglas, política global, pantalla apagada).
         */
        fun isAppBlocked(
            uid: Int,
            metered: Boolean,
            screenOff: Boolean,
            screenOffBlocking: Boolean,
            policyBlockAll: Boolean,
            rules: Map<Int, AppRule>
        ): Boolean {
            if (rules[uid]?.bypass == true) return false
            val rule = rules[uid]
            val toggle = rule != null && (if (metered) rule.mobileBlocked else rule.wifiBlocked)
            val networkBlocked = if (policyBlockAll) !toggle else toggle
            return networkBlocked || (screenOffBlocking && screenOff)
        }

        /**
         * v1.3.9: veredicto de SALIDA — lo que corta el túnel VPN y las reglas
         * OUTPUT de iptables: el veredicto clásico (Wi-Fi/datos/pantalla)
         * MÁS las apps con el chip "Salientes" marcado.
         * v1.3.12: una app EXCLUIDA (bypass) nunca tiene la salida bloqueada,
         * ni siquiera con el chip "Salientes" o la pantalla apagada.
         */
        fun isOutboundBlocked(
            uid: Int,
            metered: Boolean,
            screenOff: Boolean,
            screenOffBlocking: Boolean,
            policyBlockAll: Boolean,
            rules: Map<Int, AppRule>
        ): Boolean {
            if (rules[uid]?.bypass == true) return false
            return isAppBlocked(
                uid, metered, screenOff, screenOffBlocking, policyBlockAll, rules
            ) || (rules[uid]?.outboundBlocked == true)
        }

        /**
         * v1.3.9: veredicto de ENTRADA — reglas INPUT de iptables (el túnel
         * VPN no ve el tráfico entrante, por eso solo es eficaz en los modos
         * con iptables). Sin hora/pantalla: si la app no puede recibir
         * conexiones, no puede recibirlas nunca.
         * v1.3.12: una app EXCLUIDA (bypass) tampoco recibe reglas INPUT.
         */
        fun isInboundBlocked(uid: Int, rules: Map<Int, AppRule>): Boolean =
            rules[uid]?.let { !it.bypass && it.inboundBlocked } == true

        /**
         * Codifica una regla para el DataStore (la etiqueta va al final).
         * v1.3.9: formato pkg|uid|wifi|mobile|in|out|etiqueta.
         * v1.3.12: formato pkg|uid|wifi|mobile|in|out|bypass|etiqueta. Los
         * formatos antiguos (v1 sin in/out y v1.3.9 sin bypass) siguen
         * decodificándose.
         */
        fun encodeRule(rule: AppRule): String =
            "${rule.pkg.replace("|", " ").replace("\n", " ")}|" +
                "${rule.uid}|${if (rule.wifiBlocked) 1 else 0}|" +
                "${if (rule.mobileBlocked) 1 else 0}|" +
                "${if (rule.inboundBlocked) 1 else 0}|" +
                "${if (rule.outboundBlocked) 1 else 0}|" +
                "${if (rule.bypass) 1 else 0}|" +
                "${if (rule.server) 1 else 0}|" +
                "${if (rule.lan) 1 else 0}|" +
                "${if (rule.btDenied) 1 else 0}|" +
                "${if (rule.locDenied) 1 else 0}|" +
                "${rule.label.replace("|", " ").replace("\n", " ")}"

        fun decodeRule(entry: String): AppRule? {
            val parts = entry.split("|", limit = 5)
            if (parts.size < 5) return null
            val uid = parts[1].toIntOrNull() ?: return null
            // Con limit=5 el campo 5 es lo que sobra tras
            // pkg|uid|wifi|mobile: "etiqueta" (v1), "in|out|etiqueta"
            // (v1.3.9) o "in|out|bypass|etiqueta" (v1.3.12). La etiqueta se
            // sanea al codificar (sin "|"), así que cada formato deja un
            // número conocido de trozos
            var inbound = false
            var outbound = false
            var bypass = false
            var label = parts[4]
            var server = false
            var lan = false
            var btDenied = false
            var locDenied = false
            val tail = label.split("|", limit = 8)
            when (tail.size) {
                8 -> {
                    inbound = tail[0] == "1"
                    outbound = tail[1] == "1"
                    bypass = tail[2] == "1"
                    server = tail[3] == "1"
                    lan = tail[4] == "1"
                    btDenied = tail[5] == "1"
                    locDenied = tail[6] == "1"
                    label = tail[7]
                }
                7 -> {
                    inbound = tail[0] == "1"
                    outbound = tail[1] == "1"
                    bypass = tail[2] == "1"
                    server = tail[3] == "1"
                    lan = tail[4] == "1"
                    btDenied = tail[5] == "1"
                    label = tail[6]
                }
                6 -> {
                    inbound = tail[0] == "1"
                    outbound = tail[1] == "1"
                    bypass = tail[2] == "1"
                    server = tail[3] == "1"
                    lan = tail[4] == "1"
                    label = tail[5]
                }
                5 -> {
                    inbound = tail[0] == "1"
                    outbound = tail[1] == "1"
                    bypass = tail[2] == "1"
                    server = tail[3] == "1"
                    label = tail[4]
                }
                4 -> {
                    inbound = tail[0] == "1"
                    outbound = tail[1] == "1"
                    bypass = tail[2] == "1"
                    label = tail[3]
                }
                3 -> {
                    inbound = tail[0] == "1"
                    outbound = tail[1] == "1"
                    label = tail[2]
                }
            }
            return AppRule(
                uid = uid,
                pkg = parts[0],
                label = label,
                wifiBlocked = parts[2] == "1",
                mobileBlocked = parts[3] == "1",
                // v1.4.0: los chips Entrantes/Salientes/Excluir desaparecen; sus
                // valores antiguos se descartan al leer (no dejan reglas invisibles)
                inboundBlocked = false,
                outboundBlocked = false,
                bypass = false,
                server = server,
                lan = lan,
                btDenied = btDenied,
                locDenied = locDenied
            )
        }

        fun encodeRules(rules: Collection<AppRule>): Set<String> =
            rules.map { encodeRule(it) }.toSet()

        fun decodeRules(entries: Set<String>): Map<Int, AppRule> =
            entries.mapNotNull { decodeRule(it) }.associateBy { it.uid }
    }

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    private val _rulesFlow = MutableStateFlow<Map<Int, AppRule>>(emptyMap())
    val rulesFlow: StateFlow<Map<Int, AppRule>> = _rulesFlow

    private val rulesMutex = Mutex()

    /** v1.3.45: error REAL al poner el salto desde OUTPUT. Si no hay salto,
     *  las reglas existen pero no se aplican a nada. */
    @Volatile var jumpError: String? = null
        private set

    fun setJumpError(message: String?) {
        jumpError = message
    }

    /** v1.3.46: error REAL al montar la cadena IPv4 por tandas. */
    @Volatile var applyError: String? = null
        private set

    fun setApplyError(message: String?) {
        applyError = message
    }

    /** v1.3.45: error REAL al montar la cadena IPv6 (si el equipo no la acepta). */
    @Volatile var v6Error: String? = null
        private set

    fun setV6Error(message: String?) {
        v6Error = message
    }

    fun setLastError(message: String?) {
        _state.value = _state.value.copy(lastError = message)
    }

    /** v1.3.9: aviso no fatal del bloqueo de entrantes (ver [State]). */
    fun setInboundWarning(message: String?) {
        _state.value = _state.value.copy(inboundWarning = message)
    }

    fun setServerStatus(status: String, detail: String = "") {
        _state.value = _state.value.copy(serverStatus = status, serverDetail = detail)
    }

    fun setProvider(provider: String) {
        _state.value = _state.value.copy(provider = provider)
    }

    fun setRunning(running: Boolean, backend: String, blockedApps: Int, iface: String) {
        _state.value = _state.value.copy(
            running = running,
            backend = backend,
            provider = if (running && backend != "vpn") _state.value.provider else "",
            blockedApps = blockedApps,
            iface = iface,
            serverStatus = when {
                !running -> "off"
                backend == "iptables" -> _state.value.serverStatus
                else -> "unavailable"
            },
            droppedPackets = if (running) _state.value.droppedPackets else 0,
            droppedBytes = if (running) _state.value.droppedBytes else 0
        )
    }

    /** El servicio avanza el contador; la UI lee [state] (ya aggregate). */
    fun reportDropped(packets: Long, bytes: Long) {
        _state.value = _state.value.copy(
            droppedPackets = _state.value.droppedPackets + packets,
            droppedBytes = _state.value.droppedBytes + bytes
        )
    }

    /** Carga las reglas del DataStore a memoria (servicio y arranque). */
    fun loadRulesBlocking() {
        val entries = try {
            kotlinx.coroutines.runBlocking {
                settingsRepository.settings.first().firewallRules
            }
        } catch (_: Exception) {
            emptySet()
        }
        _rulesFlow.value = decodeRules(entries)
    }

    /** Reglas del dispositivo en memoria (servicio y UI leen aquí). */
    fun rulesSnapshot(): Map<Int, AppRule> = _rulesFlow.value

    /** Añade o actualiza la regla de una app y la persiste. */
    suspend fun updateRule(rule: AppRule) = withContext(Dispatchers.IO) {
        rulesMutex.withLock {
            val next = (_rulesFlow.value + (rule.uid to rule))
            _rulesFlow.value = next
            settingsRepository.setFirewallRules(encodeRules(next.values))
        }
    }

    /** Sustituye TODO el mapa de reglas (acciones masivas) y lo persiste. */
    suspend fun replaceRules(rules: List<AppRule>) = withContext(Dispatchers.IO) {
        rulesMutex.withLock {
            val next = rules.associateBy { it.uid }
            _rulesFlow.value = next
            settingsRepository.setFirewallRules(encodeRules(next.values))
        }
    }

    /** Enumera las apps instaladas con los datos que la lista necesita. */
    @Volatile private var appsCache: List<AppEntry>? = null

    /** v1.4.1: última lista calculada (null si aún no se ha cargado). */
    fun cachedApps(): List<AppEntry>? = appsCache

    fun installedApps(): List<AppEntry> {
        val pm = context.packageManager
        return computeInstalledApps(pm).also { appsCache = it }
    }

    private fun computeInstalledApps(pm: PackageManager): List<AppEntry> {
        return pm.getInstalledApplications(PackageManager.GET_META_DATA)
            .map { ai ->
                AppEntry(
                    uid = ai.uid,
                    pkg = ai.packageName,
                    label = runCatching { ai.loadLabel(pm).toString() }.getOrDefault(ai.packageName),
                    isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                        (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0,
                    hasInternet = pm.checkPermission(
                        android.Manifest.permission.INTERNET, ai.packageName
                    ) == PackageManager.PERMISSION_GRANTED,
                    enabled = ai.enabled,
                    btGranted = android.os.Build.VERSION.SDK_INT < 31 || pm.checkPermission(
                        "android.permission.BLUETOOTH_CONNECT", ai.packageName
                    ) == PackageManager.PERMISSION_GRANTED,
                    locGranted = pm.checkPermission(
                        "android.permission.ACCESS_FINE_LOCATION", ai.packageName
                    ) == PackageManager.PERMISSION_GRANTED || pm.checkPermission(
                        "android.permission.ACCESS_COARSE_LOCATION", ai.packageName
                    ) == PackageManager.PERMISSION_GRANTED,
                    btDeclared = android.os.Build.VERSION.SDK_INT < 31 || runCatching {
                        pm.getPackageInfo(ai.packageName, PackageManager.GET_PERMISSIONS)
                            .requestedPermissions?.contains("android.permission.BLUETOOTH_CONNECT")
                    }.getOrNull() == true,
                    locDeclared = runCatching {
                        pm.getPackageInfo(ai.packageName, PackageManager.GET_PERMISSIONS)
                            .requestedPermissions?.any {
                                it == "android.permission.ACCESS_FINE_LOCATION" ||
                                    it == "android.permission.ACCESS_COARSE_LOCATION"
                            }
                    }.getOrNull() == true
                )
            }
            .sortedBy { it.label.lowercase() }
    }

    // ===== Acciones privilegiadas (root / Shizuku / Dhizuku) ============

    private fun runnerFor(mode: String): PrivilegedRunner = when (mode) {
        "root" -> RootRunner()
        "shizuku" -> ShizukuRunner()
        // v1.4.1: "auto" caía en Dhizuku (por el else) y con root fallaba:
        // ahora prueba root primero (como el cortafuegos) y luego Shizuku/Dhizuku
        "auto" -> if (runCatching {
                RootRunner().runCommand("id")?.contains("uid=0") == true
            }.getOrDefault(false)) RootRunner() else (autoPrivilegedRunner() ?: RootRunner())
        // v1.3.3: métodos por políticas de sistema — privilegio automático
        // v1.4.1: "Sin root, sin VPN": solo Shizuku o Dhizuku
        "policy" -> if (com.antiv.app.engine.PrivilegedAvailability.shizukuGranted()) ShizukuRunner()
        else DhizukuRunner()
        "connmgr", "npm" -> autoPrivilegedRunner() ?: DhizukuRunner()
        else -> DhizukuRunner()
    }

    /** v1.3.3: Shizuku → Dhizuku → root, el primer proveedor disponible. */
    private fun autoPrivilegedRunner(): PrivilegedRunner? = when {
        com.antiv.app.engine.PrivilegedAvailability.shizukuBinderPresent() &&
            com.antiv.app.engine.PrivilegedAvailability.shizukuGranted() -> ShizukuRunner()
        runCatching {
            com.antiv.app.engine.PrivilegedAvailability.dhizukuGranted(context)
        }.getOrDefault(false) -> DhizukuRunner()
        runCatching { RootRunner().runCommand("id") != null }.getOrDefault(false) -> RootRunner()
        else -> null
    }

    /** Comprueba si el runner del modo puede ejecutar órdenes. */
    fun shellAvailableBlocking(mode: String): Boolean = try {
        runnerFor(mode).runCommand("id") != null
    } catch (_: Exception) {
        false
    }

    /** Am/pm sobre una app con el runner del modo: null si todo fue bien. */
    fun shellActionBlocking(mode: String, action: String, pkg: String): String? = try {
        // El paquete se interpola en una orden de shell privilegiada: se
        // valida su forma antes (defensa ante reglas importadas/corruptas)
        if (!com.antiv.app.engine.ShellSafety.isValidPackageName(pkg)) {
            return "nombre de paquete no válido"
        }
        val command = when (action) {
            "force_stop" -> "am force-stop $pkg"
            "disable" -> "pm disable-user --user 0 $pkg"
            "enable" -> "pm enable $pkg"
            "uninstall" -> "pm uninstall --user 0 $pkg"
            // v1.3.37: acceso Bluetooth por app (permiso BLUETOOTH_CONNECT)
            "bt_grant" -> "pm grant $pkg android.permission.BLUETOOTH_CONNECT"
            "bt_revoke" -> "pm revoke $pkg android.permission.BLUETOOTH_CONNECT"
            // v1.3.37: ubicación por app (precisa + aproximada; «;» porque no
            // todas las apps declaran ambas — el estado real se relee después)
            "loc_grant" -> "pm grant $pkg android.permission.ACCESS_FINE_LOCATION; pm grant $pkg android.permission.ACCESS_COARSE_LOCATION; true"
            "loc_revoke" -> "pm revoke $pkg android.permission.ACCESS_FINE_LOCATION; pm revoke $pkg android.permission.ACCESS_COARSE_LOCATION; true"
            else -> return "acción desconocida"
        }
        val out = runnerFor(mode).runCommand("$command && echo ACTION_OK")
        if (out?.contains("ACTION_OK") == true) null else {
            // El runner pierde el detalle (código de salida): mensaje genérico
            "la orden no se completó (¿permisos suficientes?)"
        }
    } catch (e: Exception) {
        e.message ?: "error desconocido"
    }

    /**
     * v1.3.42: diagnostico REAL del bloqueo de red local. Devuelve texto plano
     * con la red actual, las comprobaciones de cada regla y las cadenas que hay
     * puestas, para que el usuario lo vea en Ajustes y pueda mandar una captura.
     */
    fun lanDiagnosticsBlocking(mode: String): String = try {
        val cmd = listOf(
            "echo '== Red actual =='",
            "ip -o addr show 2>/dev/null | head -6",
            "echo '== Salto desde OUTPUT =='",
            "iptables -w -C OUTPUT -j ANTIV_FW >/dev/null 2>&1 && echo 'IPv4: si' || echo 'IPv4: no'",
            "ip6tables -w -C OUTPUT -j ANTIV_FW >/dev/null 2>&1 && echo 'IPv6: si' || echo 'IPv6: no'",
            "echo '== Cadena OUTPUT IPv4 =='",
            "iptables -w -S OUTPUT 2>&1 | head -10",
            "echo '== Cadena OUTPUT IPv6 =='",
            "ip6tables -w -S OUTPUT 2>&1 | head -6",
            "echo '== Bloqueo de red local =='",
            "iptables -w -C ANTIV_FW -d 192.168.0.0/16 -j REJECT >/dev/null 2>&1 && echo 'IPv4 privadas: si' || echo 'IPv4 privadas: no'",
            "ip6tables -w -C ANTIV_FW -d fe80::/10 -j REJECT >/dev/null 2>&1 && echo 'IPv6 link-local: si' || echo 'IPv6 link-local: no'",
            "iptables -w -C ANTIV_FW -m owner --uid-owner 10000-2147483647 -d 255.255.255.255 -j DROP >/dev/null 2>&1 && echo 'Difusion: si' || echo 'Difusion: no'",
            "iptables -w -C ANTIV_FW -m owner --uid-owner 10000-2147483647 -d 224.0.0.0/4 -j DROP >/dev/null 2>&1 && echo 'Multicast: si' || echo 'Multicast: no'",
            "echo '== Recuento de la cadena =='",
            "echo -n 'ACCEPT: '; iptables -w -S ANTIV_FW 2>/dev/null | grep -c ACCEPT",
            "echo -n 'REJECT: '; iptables -w -S ANTIV_FW 2>/dev/null | grep -c REJECT",
            "echo '== Cadena IPv4 (final) =='",
            "iptables -w -S ANTIV_FW 2>&1 | tail -14",
            "echo '== Cadena IPv6 =='",
            "ip6tables -w -S ANTIV_FW 2>&1 | head -20"
        ).joinToString("; ")
        val real = (runnerFor(mode).runCommand(cmd) ?: "sin respuesta del metodo privilegiado").trim()
        // v1.3.42: de donde sale el estado que pinta la interfaz, para poder
        // compararlo con las reglas de verdad
        val st = runBlocking { ServiceLocator.settingsRepository.settings.first() }
        val lanApps = rulesSnapshot().values.filter { it.lan }
        val head = StringBuilder()
        head.appendLine("== Ajustes guardados ==")
        head.appendLine("metodo=" + st.firewallMode + "  tecnica=" + st.firewallTechnique)
        head.appendLine("bloqueo LAN (oculto)=" + st.firewallLan + "  selector por app=" + st.firewallLanPick)
        head.appendLine("control servidor=" + st.firewallServerControl)
        head.appendLine("apps marcadas con acceso local: " + lanApps.size)
        lanApps.take(8).forEach { a ->
            head.appendLine("  - " + a.label + " (uid " + a.uid + ")")
        }
        head.appendLine("error al poner el salto: " + (jumpError ?: "ninguno"))
        head.appendLine("error en IPv6: " + (v6Error ?: "ninguno"))
        head.appendLine("error montando la cadena: " + (applyError ?: "ninguno"))
        val st2 = state.value
        head.appendLine(
            "servicio: " + (if (st2.running) "en marcha (" + st2.backend + " · " + st2.provider + ")" else "parado")
        )
        head.appendLine("== Lo que dice la interfaz ==")
        head.appendLine(
            if (lanApps.isEmpty()) "el chip de cada app sale BLOQUEADO"
            else "el chip sale PERMITIDO en esas " + lanApps.size + " app(s)"
        )
        head.append(real)
        head.toString()
    } catch (e: Exception) {
        e.message ?: "error desconocido"
    }

    // ===== Portal cautivo (root / Shizuku / Dhizuku) ====================

    /** Estado leído del portal cautivo; [error] = mensaje REAL del comando. */
    data class CaptiveState(val http: String?, val https: String?, val error: String?)

    /** Ejecuta con stderr unido a stdout y código de salida: (ok, mensaje real). */
    private fun runChecked(runner: PrivilegedRunner, cmd: String): Pair<Boolean, String> {
        val out = runner.runCommand("{ $cmd; } 2>&1; echo CAP_RC=\$?")
            ?: return false to "sin respuesta del método privilegiado (¿root/Shizuku/Dhizuku sin permiso o no activo?)"
        val trimmed = out.trimEnd()
        val rc = Regex("CAP_RC=(\\d+)\\s*$").find(trimmed)?.groupValues?.get(1)?.toIntOrNull()
        val msg = trimmed.replace(Regex("CAP_RC=\\d+\\s*$"), "").trim()
        val bad = rc != 0 || msg.contains("Exception") || msg.contains("denied", true)
        return !bad to msg.take(300)
    }

    /** Lee las URLs de detección de portal cautivo (settings get). */
    fun captivePortalBlocking(mode: String): CaptiveState = try {
        val runner = runnerFor(mode)
        var error: String? = null
        fun read(key: String): String? {
            val (ok, msg) = runChecked(runner, "settings get global $key")
            if (!ok) {
                if (error == null) error = msg.ifBlank { "error desconocido" }
                return null
            }
            return if (msg.isBlank() || msg == "null") "(sin valor)" else msg
        }
        val http = read("captive_portal_http_url")
        val https = read("captive_portal_https_url")
        CaptiveState(http, https, error)
    } catch (e: Exception) {
        CaptiveState(null, null, e.message ?: "error desconocido")
    }

    /**
     * Cambia las URLs o las ELIMINA (http == null → `settings delete`; Android
     * vuelve entonces a sus URLs por defecto). Devuelve null si fue bien o el
     * mensaje REAL del comando.
     */
    fun captivePortalSetBlocking(
        mode: String,
        http: String?,
        https: String?
    ): String? = try {
        val runner = runnerFor(mode)
        fun q(v: String) = "'" + v.replace("'", "'\\''") + "'"
        val commands = if (http == null) listOf(
            "settings delete global captive_portal_http_url",
            "settings delete global captive_portal_https_url"
        ) else listOf(
            "settings put global captive_portal_http_url ${q(http)}",
            "settings put global captive_portal_https_url ${q(https.orEmpty())}"
        )
        val errors = ArrayList<String>()
        for (c in commands) {
            val (ok, msg) = runChecked(runner, c)
            if (!ok) errors += msg.ifBlank { "error desconocido" }
        }
        if (errors.isEmpty()) null else
            "no se guardaron las URLs: " + errors.distinct().joinToString(" | ") +
                " (si dice SecurityException/WRITE_SECURE_SETTINGS, el método activo no tiene ese permiso)"
    } catch (e: Exception) {
        e.message ?: "error desconocido"
    }
}
