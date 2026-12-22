package com.antiv.app.service

import com.antiv.app.ServiceLocator
import com.antiv.app.engine.DnsValidation
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.TimeUnit

/**
 * Motor de filtrado DNS compartido por todos los modos de la Protección
 * activa de URL. Para cada consulta: extrae el dominio, lo comprueba contra
 * la lista blanca y las listas de bloqueo; si está bloqueado responde
 * NXDOMAIN (la conexión se bloquea por defecto) y registra el bloqueo; si no,
 * lo reenvía al upstream y devuelve la respuesta.
 *
 * FIX v1.1.23 (DNS encriptado): el upstream va CIFRADO por defecto con
 * DNS-over-HTTPS (RFC 8484: POST del mensaje DNS sin prefijo TCP, cuerpo
 * application/dns-message). Se usan endpoints por IP literal (el certificado
 * de ambos cubre la IP, documentado por los proveedores), así que la
 * resolución del propio upstream no puede entrar en bucle con la VPN:
 *   1. Cloudflare  https://1.1.1.1/dns-query
 *   2. Quad9       https://9.9.9.9:5053/dns-query  (DoH por IP)
 *   3. UDP plano   9.9.9.9 (respaldo si ambos DoH fallan)
 */
class DnsFilterEngine(
    /** v1.4.1: para leer el DNS del sistema (opción «Sistema»). */
    private val context: android.content.Context? = null,
    /** En modo VPN saca el socket del túnel; en modo shell es null. */
    private val protectSocket: ((DatagramSocket) -> Unit)? = null
) {

    /** Resuelve una consulta DNS y devuelve el payload de respuesta. */
    fun handle(dnsQuery: ByteArray): ByteArray {
        // RONDA 3: consulta malformada no se reenvía
        if (!DnsValidation.isWellFormedQuery(dnsQuery)) {
            return if (dnsQuery.size >= 12) buildDnsError(dnsQuery, 1)
            else ByteArray(0)
        }
        val repository = ServiceLocator.urlFilterRepository
        val domain = parseDomain(dnsQuery)
        repository.recordQuery()
        // v1.4.3: la sonda de conectividad de Android NUNCA se filtra. Si esta
        // consulta se bloquea o se tarda en contestar, Android marca la red
        // como "sin internet" (el "!" en la barra) aunque todo lo demas vaya.
        if (domain != null && isProbeDomain(domain)) {
            return forwardToUpstream(dnsQuery) ?: buildDnsError(dnsQuery, RCODE_SERVFAIL)
        }
        if (domain != null && repository.isBlocked(domain)) {
            repository.recordBlocked(domain)
            return buildDnsError(dnsQuery, RCODE_NXDOMAIN)
        }
        return forwardToUpstream(dnsQuery) ?: buildDnsError(dnsQuery, RCODE_SERVFAIL)
    }

    /** v1.4.3: dominios de la sonda de conectividad (Google y capas de fabricante). */
    private fun isProbeDomain(domain: String): Boolean {
        val d = domain.trimEnd('.').lowercase()
        if (d in PROBE_DOMAINS) return true
        return d.endsWith(".gstatic.com") && d.startsWith("connectivitycheck")
    }

    /** Extrae el dominio de la sección Question del mensaje DNS (RFC 1035). */
    fun parseDomain(dns: ByteArray): String? {
        return try {
            if (dns.size < 12) return null
            var idx = 12
            val parts = ArrayList<String>(4)
            while (idx < dns.size) {
                val len = dns[idx].toInt() and 0xFF
                if (len == 0) break
                if (idx + 1 + len > dns.size) return null
                parts.add(String(dns, idx + 1, len, Charsets.US_ASCII))
                idx += 1 + len
            }
            if (parts.isEmpty()) null else parts.joinToString(".")
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Reenvía la consulta al upstream: primero por los dos endpoints DoH
     * cifrados y, si ambos fallan (sin TLS, CDN caído, red muy restrictiva),
     * por el UDP plano original. En modo VPN el socket UDP se protege fuera
     * del túnel; el HTTPS no lo necesita (solo la IP del DNS entra al túnel).
     */
    /**
     * FIX v1.2.0: endpoints DoH efectivos. El personalizado de Ajustes
     * (Ajustes → Protección de URL → Servidor DoH personalizado) va primero;
     * después los automáticos (Cloudflare → Quad9 por IP). Se lee UNA vez al
     * construir el motor (al arrancar la Protección), para no tocar el
     * DataStore en cada consulta.
     */
    private val dohEndpoints: List<String> = buildList {
        val custom = runCatching {
            ServiceLocator.settingsRepository.settingsBlocking().urlDohEndpoint
        }.getOrNull().orEmpty().trim()
        if (custom.isNotBlank()) {
            var normalized = custom.trimEnd('/')
            // sin ruta (p. ej. https://dns.quad9.net) → ruta estándar RFC 8484
            if (normalized.indexOf('/', 8) < 0) normalized += "/dns-query"
            add(normalized)
        }
        addAll(DOH_ENDPOINTS)
    }

    /**
     * v1.2.7: servidor DoT (DNS-over-TLS, RFC 7766). Se usa SOLO si el usuario
     * eligió "dot" en Ajustes → Protección de URLs → Tipo de servidor DNS y
     * puso un host[:puerto] (853 por defecto); si no hay endpoint, el upstream
     * sigue siendo DoH (personalizado + automáticos) con UDP de respaldo.
     * Se lee UNA vez al construir el motor (al arrancar la Protección).
     */
    private val dotUpstream: Pair<String, Int>? = runCatching {
        val settings = ServiceLocator.settingsRepository.settingsBlocking()
        if (settings.urlDnsServerType != "dot") return@runCatching null
        val raw = settings.urlDotEndpoint.trim().trimEnd('/')
        if (raw.isBlank()) return@runCatching null
        val idx = raw.lastIndexOf(':')
        val portPart = if (idx > 0) raw.substring(idx + 1).toIntOrNull() else null
        if (idx > 0 && portPart != null && portPart in 1..65535) {
            raw.substring(0, idx) to portPart
        } else {
            raw to 853
        }
    }.getOrNull()

    // ---- v1.4.1: opción «Sistema» ------------------------------------------
    private val useSystemDns: Boolean = runCatching {
        ServiceLocator.settingsRepository.settingsBlocking().urlDnsServerType == "system"
    }.getOrDefault(true)

    private class SystemDns(val servers: List<InetAddress>, val dotHost: String?)

    @Volatile private var sysCache: SystemDns? = null
    @Volatile private var sysCacheAt = 0L

    /**
     * DNS configurado en Android, leído de una red que NO sea la VPN de AntiV
     * (la red activa en modo VPN es el túnel, cuyo DNS es el interno).
     * Devuelve los servidores DNS de la red real y, si el DNS privado está en
     * modo "hostname", ese host (DoT). Se refresca cada 30 s (cambio de red).
     */
    private fun systemDns(): SystemDns? {
        val ctx = context ?: return null
        val now = System.currentTimeMillis()
        if (now - sysCacheAt < 30_000) return sysCache
        val value = runCatching {
            val cm = ctx.getSystemService(android.content.Context.CONNECTIVITY_SERVICE)
                as android.net.ConnectivityManager
            val net = cm.allNetworks.firstOrNull { n ->
                val c = cm.getNetworkCapabilities(n)
                c != null && !c.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) &&
                    c.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
            } ?: return@runCatching null
            val lp = cm.getLinkProperties(net) ?: return@runCatching null
            val servers = lp.dnsServers.filter { it.hostAddress != "10.111.222.1" }
            // v1.4.1: host DoT del DNS privado DEL USUARIO (aunque AntiV lo haya puesto en
            // "off" temporalmente, se usa el valor guardado; clave real: private_dns_specifier)
            val host = PrivateDnsGuard.userHost(ctx)
            SystemDns(servers, host?.takeIf { it.isNotBlank() })
        }.getOrNull()
        sysCache = value
        sysCacheAt = now
        return value
    }

    private fun forwardToSystemDns(dnsQuery: ByteArray): ByteArray? {
        val sys = systemDns() ?: return null
        // DNS privado (hostname) de Android: DoT al host, como haría el sistema
        sys.dotHost?.let { h -> dotQuery(h, 853, dnsQuery)?.let { return it } }
        for (server in sys.servers) {
            val a = runCatching {
                DatagramSocket().use { socket ->
                    protectSocket?.invoke(socket)
                    socket.soTimeout = UPSTREAM_TIMEOUT_MS
                    socket.connect(server, DNS_PORT)
                    socket.send(DatagramPacket(dnsQuery, dnsQuery.size, server, DNS_PORT))
                    val buffer = ByteArray(8192)
                    val packet = DatagramPacket(buffer, buffer.size)
                    socket.receive(packet)
                    buffer.copyOf(packet.length)
                        .takeIf { DnsValidation.isMatchingResponse(dnsQuery, it) }
                }
            }.getOrNull()
            if (a != null) return a
        }
        return null
    }

    private fun forwardToUpstream(dnsQuery: ByteArray): ByteArray? {
        // v1.4.1: «Sistema»: primero el DNS de Android; si falla, el cifrado de AntiV
        if (useSystemDns) {
            forwardToSystemDns(dnsQuery)?.let { return it }
        }
        // v1.2.7: si el usuario eligió DoT, el TLS directo va primero; los
        // DoH quedan como respaldo y al final el UDP plano
        val dot = dotUpstream
        if (dot != null) {
            val answer = dotQuery(dot.first, dot.second, dnsQuery)
            if (answer != null) return answer
        }
        for (endpoint in dohEndpoints) {
            val answer = dohQuery(endpoint, dnsQuery)
            if (answer != null) return answer
        }
        return forwardToUpstreamUdp(dnsQuery)
    }

    /** Consulta DoH: devuelve el mensaje DNS de respuesta o null si falló. */
    private fun dohQuery(endpoint: String, dnsQuery: ByteArray): ByteArray? = try {
        val request = Request.Builder()
            .url(endpoint)
            .header("Accept", "application/dns-message")
            .post(dnsQuery.toRequestBody("application/dns-message".toMediaType()))
            .build()
        dohClient.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                null
            } else {
                response.body?.bytes()?.takeIf { DnsValidation.isMatchingResponse(dnsQuery, it) }
            }
        }
    } catch (_: Exception) {
        null
    }

    /**
     * v1.2.7: consulta DNS-over-TLS (RFC 7766): socket TLS al host:puerto y
     * mensaje DNS con prefijo de longitud de 2 bytes big-endian.
     */
    /** IP del host DoT, resuelta UNA vez por DoH (IP literal), sin pasar por el propio filtro. */
    @Volatile private var dotHostIp: Pair<String, InetAddress>? = null

    private fun resolveHostViaDoh(host: String): InetAddress? {
        dotHostIp?.let { if (it.first == host) return it.second }
        runCatching { if (host.all { c -> c.isDigit() || c == '.' }) return InetAddress.getByName(host) }
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        for (label in host.split('.')) { out.write(label.length); out.write(label.toByteArray(Charsets.US_ASCII)) }
        out.write(byteArrayOf(0, 0, 1, 0, 1))
        val q = out.toByteArray()
        for (endpoint in DOH_ENDPOINTS) {
            val a = dohQuery(endpoint, q) ?: continue
            runCatching {
                var i = 12
                while (a[i].toInt() != 0) i += (a[i].toInt() and 0xFF) + 1
                i += 5
                val an = ((a[6].toInt() and 0xFF) shl 8) or (a[7].toInt() and 0xFF)
                repeat(an) {
                    i += if ((a[i].toInt() and 0xC0) == 0xC0) 2 else { while (a[i].toInt() != 0) i += (a[i].toInt() and 0xFF) + 1; 1 }
                    val type = ((a[i].toInt() and 0xFF) shl 8) or (a[i + 1].toInt() and 0xFF)
                    val rd = ((a[i + 8].toInt() and 0xFF) shl 8) or (a[i + 9].toInt() and 0xFF)
                    if (type == 1 && rd == 4) {
                        val ip = InetAddress.getByAddress(a.copyOfRange(i + 10, i + 14))
                        dotHostIp = host to ip
                        return ip
                    }
                    i += 10 + rd
                }
            }
        }
        return null
    }

    private fun dotQuery(host: String, port: Int, dnsQuery: ByteArray): ByteArray? = try {
        // v1.4.1: el host DoT se resuelve por DoH (IP literal) y se conecta por IP con SNI del host:
        // antes se resolvía con el DNS del sistema, que pasa por este MISMO filtro (bucle y lentitud)
        val ip = resolveHostViaDoh(host)
        val sock: java.net.Socket = if (ip != null) {
            val raw = java.net.Socket()
            raw.connect(java.net.InetSocketAddress(ip, port), UPSTREAM_TIMEOUT_MS)
            (javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory)
                .createSocket(raw, host, port, true)
        } else {
            javax.net.ssl.SSLSocketFactory.getDefault().createSocket(host, port)
        }
        sock.use { socket ->
            // RONDA 3: verificación de hostname (antes un certificado
            // válido para otro nombre servía para MITM en DoT)
            (socket as? javax.net.ssl.SSLSocket)?.let { ssl ->
                val params = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.serverNames = listOf(javax.net.ssl.SNIHostName(host))
                ssl.sslParameters = params
                ssl.startHandshake()
            }
            socket.soTimeout = UPSTREAM_TIMEOUT_MS
            val out = java.io.DataOutputStream(socket.getOutputStream())
            out.writeShort(dnsQuery.size)
            out.write(dnsQuery)
            out.flush()
            val ins = java.io.DataInputStream(socket.getInputStream())
            val len = ins.readUnsignedShort()
            if (len < 12 || len > 65535) {
                null
            } else {
                ByteArray(len).also { ins.readFully(it) }
                    .takeIf { DnsValidation.isMatchingResponse(dnsQuery, it) }
            }
        }
    } catch (_: Exception) {
        null
    }

    private val dohClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(3, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .build()
    }

    /** UDP plano original (9.9.9.9), red de seguridad si el DoH falla. */
    private fun forwardToUpstreamUdp(dnsQuery: ByteArray): ByteArray? = try {
        DatagramSocket().use { socket ->
            protectSocket?.invoke(socket)
            socket.soTimeout = UPSTREAM_TIMEOUT_MS
            socket.connect(UPSTREAM_DNS, DNS_PORT)
            socket.send(DatagramPacket(dnsQuery, dnsQuery.size, UPSTREAM_DNS, DNS_PORT))
            val buffer = ByteArray(8192)
            val packet = DatagramPacket(buffer, buffer.size)
            socket.receive(packet)
            buffer.copyOf(packet.length)
                .takeIf { DnsValidation.isMatchingResponse(dnsQuery, it) }
        }
    } catch (_: Exception) {
        null
    }

    /** Respuesta DNS de error sintética (NXDOMAIN para bloquear, SERVFAIL si el upstream falló). */
    fun buildDnsError(query: ByteArray, rcode: Int): ByteArray {
        val response = query.copyOf()
        response[2] = (response[2].toInt() or 0x80).toByte() // QR=1: es respuesta
        response[3] = ((response[3].toInt() and 0xF0) or (rcode and 0x0F)).toByte()
        // Respuesta autoritativa sin registros: el dominio no existe
        return response
    }

    companion object {
        const val DNS_PORT = 53
        const val RCODE_NXDOMAIN = 3
        const val RCODE_SERVFAIL = 2
        private const val UPSTREAM_TIMEOUT_MS = 5000

        /** DNS upstream plano de respaldo: Quad9 (9.9.9.9). */
        private val UPSTREAM_DNS: InetAddress by lazy {
            InetAddress.getByName("9.9.9.9")
        }

        /**
         * DoH por IP literal (los certificados de ambos cubren la IP, según
         * la documentación de cada proveedor): sin resolver hostnames, el
         * upstream cifrado no puede quedar atrapado en el filtro.
         */
        private val DOH_ENDPOINTS = listOf(
            "https://1.1.1.1/dns-query",
            "https://9.9.9.9:5053/dns-query"
        )
    }

    /**
     * v1.4.3: dominios de validacion de red. Android (y las capas de los
     * fabricantes) comprueban la conexion resolviendo y pidiendo un 204 a uno
     * de estos; si la consulta DNS se bloquea o tarda, la red queda marcada
     * como sin internet aunque navegue.
     */
    private val PROBE_DOMAINS = setOf(
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "connectivitycheck.gstatic.cn",
        "connectivitycheck.platform.hicloud.com",
        "connect.rom.miui.com",
        "wifi.vivo.com.cn",
        "conn1.oppomobile.com",
        "na.probe.oppomobile.com",
        "captive.apple.com",
        "www.google.com",
        "dns.google",
        "one.one.one.one"
    )

}
