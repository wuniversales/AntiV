package com.antiv.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import androidx.core.app.NotificationCompat
import com.antiv.app.MainActivity
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.firewall.FirewallRepository
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors

/**
 * v1.4.1: UN SOLO túnel VPN compartido por la Protección de URLs (filtro DNS) y el
 * Cortafuegos (política por app). Solo se usa cuando AMBAS funciones necesitan la VPN
 * a la vez; cada una por separado sigue con su túnel sencillo de siempre.
 *
 * El túnel captura TODO el IPv4 (ruta 0.0.0.0/0) y este servicio actúa de pasarela en
 * espacio de usuario:
 *  - DNS (UDP 53 hacia 10.111.222.1) -> DnsFilterEngine (bloqueo de dominios).
 *  - Resto de UDP -> un DatagramChannel protegido (fuera del túnel) por flujo.
 *  - TCP -> el túnel termina la conexión de la app y abre otra protegida hacia el
 *    destino real, copiando los bytes (mini pila TCP; sin ventana escalada ni SACK).
 *  - El cortafuegos decide por flujo (UID del dueño con getConnectionOwnerUid): las apps
 *    bloqueadas reciben RST (TCP) o se descarta (UDP).
 *  - ICMP, IPv6 y fragmentos IP NO se reenvían (IPv6 no tiene ruta: las apps caen a IPv4).
 *
 * Todo el estado de flujos se maneja en UN hilo (selector); el lector del túnel solo
 * encola paquetes.
 */
class SharedVpnService : VpnService() {

    companion object {
        const val ACTION_STOP = "com.antiv.app.action.STOP_SHARED_VPN"
        const val ACTION_REFRESH = "com.antiv.app.action.REFRESH_SHARED_VPN"
        private const val CHANNEL_ID = "shared_vpn"
        private const val NOTIFICATION_ID = 41003
        private const val VPN_ADDRESS = "10.111.222.3"
        private val DNS_IP = byteArrayOf(10, 111, 222.toByte(), 1)
        private const val MSS = 1400
        private const val BUF_CAP = 262144
        private const val MAX_UDP_FLOWS = 600

        @Volatile var urlVpnWanted = false
        @Volatile var fwVpnWanted = false
        @Volatile var requested = false
        @Volatile var active = false
        /** El túnel compartido no se pudo crear: cada función vuelve al aviso de conflicto. */
        @Volatile var failed = false
        val monitor = Object()

        fun wantShared(): Boolean = urlVpnWanted && fwVpnWanted && !failed

        /** Arranca, refresca o para el túnel compartido según lo que pidan las dos funciones. */
        fun update(ctx: Context) {
            synchronized(monitor) {
                runCatching {
                    if (wantShared()) {
                        if (!requested) {
                            requested = true
                            ctx.startForegroundService(Intent(ctx, SharedVpnService::class.java))
                        } else {
                            ctx.startService(
                                Intent(ctx, SharedVpnService::class.java).setAction(ACTION_REFRESH)
                            )
                        }
                    } else {
                        if (!urlVpnWanted || !fwVpnWanted) failed = false
                        if (requested) {
                            requested = false
                            ctx.startService(
                                Intent(ctx, SharedVpnService::class.java).setAction(ACTION_STOP)
                            )
                        }
                    }
                }
                monitor.notifyAll()
            }
        }
    }

    // ---------------------------------------------------------------- estado
    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private var selector: Selector? = null
    private val queue = ConcurrentLinkedQueue<ByteArray>()
    private val tcp = HashMap<Long, TcpConn>()
    private val udp = HashMap<Long, UdpFlow>()
    private val writeLock = Any()
    private var out: FileOutputStream? = null
    private var engine: DnsFilterEngine? = null
    private val dnsPool = Executors.newFixedThreadPool(4)
    private val random = java.util.Random()
    private var cm: ConnectivityManager? = null

    // política del cortafuegos (se recalcula en cada REFRESH)
    private val uidBlocked = HashMap<Int, Boolean>()
    @Volatile private var refreshPending = false
    private var policyBlockAll = false
    private var screenOffBlocking = false
    private var metered = false
    private var screenOff = false
    private var droppedPackets = 0L
    private var droppedBytes = 0L
    private var lastReport = 0L
    private var lastTick = 0L
    private val readBuf = ByteBuffer.allocate(65535)

    private class TcpConn(
        val key: Long, val cIp: ByteArray, val cPort: Int, val sIp: ByteArray, val sPort: Int,
        val uid: Int
    ) {
        lateinit var ch: SocketChannel
        lateinit var skey: SelectionKey
        var state = 0 // 0 conectando, 1 establecida
        var sNext = 0
        var sMax = 0
        var finSeq = 0
        var finSeqSet = false
        var sUna = 0
        var cNext = 0
        var cWnd = 65535
        val ob = ByteArray(BUF_CAP)
        var obLen = 0
        var finQueued = false
        var finSent = false
        var finAcked = false
        var cFin = false
        var shutOut = false
        val toServer = ArrayDeque<ByteBuffer>()
        var pending = 0
        var dupAcks = 0
        var lastAckAt = 0L
        var lastActive = 0L
        var createdAt = 0L
        var dead = false
    }

    private class UdpFlow(
        val key: Long, val cIp: ByteArray, val cPort: Int, val sIp: ByteArray, val sPort: Int,
        val uid: Int, val ch: DatagramChannel
    ) {
        lateinit var skey: SelectionKey
        var lastUse = 0L
    }

    // ------------------------------------------------------------- ciclo de vida
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                shutdown()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_REFRESH -> {
                if (running) {
                    refreshPending = true
                    selector?.wakeup()
                }
                return START_NOT_STICKY
            }
        }
        ServiceLocator.notifier.foregroundFor(this, NOTIFICATION_ID, buildNotification())
        if (!running) start()
        return START_NOT_STICKY
    }

    private fun start() {
        val builder = Builder()
            .setSession(getString(R.string.shared_vpn_notif_title))
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer("10.111.222.1")
            .addRoute("0.0.0.0", 0)
        runCatching { builder.addDisallowedApplication(packageName) }
        val vpn = try { builder.establish() } catch (_: Throwable) { null }
        if (vpn == null) {
            failed = true
            requested = false
            ServiceLocator.urlFilterRepository.setLastError(getString(R.string.shared_vpn_err))
            ServiceLocator.firewallRepository.setLastError(getString(R.string.shared_vpn_err))
            synchronized(monitor) { monitor.notifyAll() }
            stopSelf()
            return
        }
        tun = vpn
        out = FileOutputStream(vpn.fileDescriptor)
        cm = getSystemService(ConnectivityManager::class.java)
        engine = DnsFilterEngine(this) { socket -> protect(socket) }
        loadPolicy()
        selector = Selector.open()
        running = true
        active = true
        ServiceLocator.urlFilterRepository.setLastError(null)
        ServiceLocator.firewallRepository.setLastError(null)
        synchronized(monitor) { monitor.notifyAll() }
        val input = FileInputStream(vpn.fileDescriptor)
        Thread({
            val buf = ByteArray(32767)
            while (running) {
                val n = try { input.read(buf) } catch (_: Exception) { break }
                if (n > 0) {
                    queue.add(buf.copyOf(n))
                    selector?.wakeup()
                }
            }
            // túnel cerrado o revocado desde fuera
            running = false
            selector?.wakeup()
        }, "antiv-shared-read").start()
        Thread({ loop() }, "antiv-shared-loop").start()
    }

    override fun onRevoke() {
        // otro VPN ocupó la ranura o se quitó el permiso
        shutdown()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
        runCatching { ServiceLocator.notifier.refreshStatusSoon() }
    }

    private fun shutdown() {
        val wasActive = active
        running = false
        active = false
        requested = false
        runCatching { selector?.wakeup() }
        runCatching { tun?.close() }
        tun = null
        synchronized(this) {
            tcp.values.forEach { runCatching { it.ch.close() } }
            udp.values.forEach { runCatching { it.ch.close() } }
            tcp.clear(); udp.clear()
        }
        runCatching { selector?.close() }
        selector = null
        runCatching { dnsPool.shutdownNow() }
        if (wasActive) {
            synchronized(monitor) { monitor.notifyAll() }
            // el cortafuegos vuelve a montar su propio túnel si sigue activo
            runCatching {
                if (fwVpnWanted) {
                    startService(
                        Intent(this, FirewallVpnService::class.java)
                            .setAction(FirewallVpnService.ACTION_REAPPLY)
                    )
                }
            }
        }
    }

    // ------------------------------------------------------------------ política
    private fun loadPolicy() {
        val s = runCatching { ServiceLocator.settingsRepository.settingsBlocking() }.getOrNull()
        policyBlockAll = s?.firewallPolicy == FirewallRepository.POLICY_BLOCK
        screenOffBlocking = s?.firewallScreenOff == true
        metered = runCatching { cm?.isActiveNetworkMetered == true }.getOrDefault(false)
        screenOff = runCatching {
            !(getSystemService(Context.POWER_SERVICE) as PowerManager).isInteractive
        }.getOrDefault(false)
        uidBlocked.clear()
    }

    private fun isBlocked(uid: Int): Boolean {
        if (uid < 0 || uid == Process.myUid()) return false
        return uidBlocked.getOrPut(uid) {
            val repo = ServiceLocator.firewallRepository
            FirewallRepository.isOutboundBlocked(
                uid = uid, metered = metered, screenOff = screenOff,
                screenOffBlocking = screenOffBlocking, policyBlockAll = policyBlockAll,
                rules = repo.rulesSnapshot()
            )
        }
    }

    private fun ownerUid(proto: Int, cIp: ByteArray, cPort: Int, sIp: ByteArray, sPort: Int): Int =
        runCatching {
            cm?.getConnectionOwnerUid(
                proto,
                InetSocketAddress(InetAddress.getByAddress(cIp), cPort),
                InetSocketAddress(InetAddress.getByAddress(sIp), sPort)
            ) ?: -1
        }.getOrDefault(-1)

    private fun countDrop(bytes: Int) {
        droppedPackets++
        droppedBytes += bytes
    }

    // --------------------------------------------------------------- bucle principal
    private fun loop() {
        val sel = selector ?: return
        try {
            while (running) {
                sel.select(500)
                if (!running) break
                if (refreshPending) {
                    refreshPending = false
                    applyRefresh()
                }
                var n = 0
                while (n < 1024) {
                    val p = queue.poll() ?: break
                    n++
                    runCatching { handlePacket(p) }
                }
                val keys = sel.selectedKeys()
                val it = keys.iterator()
                while (it.hasNext()) {
                    val k = it.next()
                    it.remove()
                    if (!k.isValid) continue
                    when (val a = k.attachment()) {
                        is TcpConn -> runCatching { onTcpKey(a, k) }.onFailure { resetConn(a) }
                        is UdpFlow -> runCatching { onUdpKey(a) }
                    }
                }
                val now = System.currentTimeMillis()
                if (now - lastTick > 400) {
                    lastTick = now
                    tick(now)
                }
                if (now - lastReport > 2000) {
                    lastReport = now
                    if (droppedPackets > 0) {
                        ServiceLocator.firewallRepository.reportDropped(droppedPackets, droppedBytes)
                        droppedPackets = 0; droppedBytes = 0
                    }
                }
            }
        } catch (_: Throwable) {
        } finally {
            if (running) {
                running = false
            }
            if (active) {
                shutdown()
                stopSelf()
            }
        }
    }

    /** Reglas nuevas / cambio de red o pantalla: recalcula y corta los flujos que ya no valen. */
    private fun applyRefresh() {
        loadPolicy()
        val dead = tcp.values.filter { isBlocked(it.uid) }
        dead.forEach { resetConn(it) }
        val deadU = udp.values.filter { isBlocked(it.uid) }
        deadU.forEach { closeUdp(it) }
    }

    private fun tick(now: Long) {
        val tcpIt = tcp.values.toList()
        for (c in tcpIt) {
            if (c.dead) { removeConn(c); continue }
            if (c.state == 0 && now - c.createdAt > 20_000) { resetConn(c); continue }
            if (c.state == 1) {
                val unacked = c.sMax != c.sUna
                if (unacked && now - c.lastAckAt > 1500) {
                    // retransmisión simple: vuelve a enviar desde lo no confirmado
                    c.sNext = c.sUna
                    c.finSent = false
                    c.lastAckAt = now
                    pump(c)
                } else if (c.obLen > 0 && c.cWnd == 0) {
                    pump(c)
                }
                if ((c.finSent || c.cFin) && now - c.lastActive > 5 * 60_000L) removeConn(c)
            }
        }
        if (udp.isNotEmpty()) {
            for (f in udp.values.toList()) {
                val idle = if (f.sPort == 53 || f.sPort == 123) 15_000L else 120_000L
                if (now - f.lastUse > idle) closeUdp(f)
            }
        }
    }

    // ----------------------------------------------------------------- paquetes
    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
    private fun u32(b: ByteArray, i: Int) =
        ((b[i].toInt() and 0xFF) shl 24) or ((b[i + 1].toInt() and 0xFF) shl 16) or
            ((b[i + 2].toInt() and 0xFF) shl 8) or (b[i + 3].toInt() and 0xFF)

    private fun ipKey(b: ByteArray, i: Int): Long = u32(b, i).toLong() and 0xFFFFFFFFL

    private fun handlePacket(p: ByteArray) {
        if (p.size < 20 || (p[0].toInt() shr 4) != 4) return
        val ihl = (p[0].toInt() and 0x0F) * 4
        if (ihl < 20 || p.size < ihl) return
        val total = minOf(u16(p, 2), p.size)
        if ((u16(p, 6) and 0x3FFF) != 0) return // fragmento
        val proto = p[9].toInt() and 0xFF
        when (proto) {
            17 -> handleUdp(p, ihl, total)
            6 -> handleTcp(p, ihl, total)
            else -> countDrop(total) // ICMP y otros: no se reenvían
        }
    }

    // ---------------------------------------------------------------------- UDP
    private fun handleUdp(p: ByteArray, ihl: Int, total: Int) {
        if (total < ihl + 8) return
        val sport = u16(p, ihl)
        val dport = u16(p, ihl + 2)
        val len = minOf(u16(p, ihl + 4), total - ihl)
        if (len < 8) return
        val payloadLen = len - 8
        val cIp = p.copyOfRange(12, 16)
        val sIp = p.copyOfRange(16, 20)
        if (sIp.contentEquals(DNS_IP) && dport == 53) {
            val q = p.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
            val eng = engine ?: return
            runCatching {
                dnsPool.execute {
                    val resp = runCatching { eng.handle(q) }.getOrNull() ?: return@execute
                    writeUdp(DNS_IP, 53, cIp, sport, resp)
                }
            }
            return
        }
        val first = sIp[0].toInt() and 0xFF
        if (first >= 224 || (first == 127)) return // multicast / broadcast / loopback
        val key = (sport.toLong() shl 48) xor (ipKey(p, 16) shl 16) xor dport.toLong()
        var f = udp[key]
        if (f == null) {
            val uid = ownerUid(17, cIp, sport, sIp, dport)
            if (isBlocked(uid)) { countDrop(total); return }
            if (udp.size >= MAX_UDP_FLOWS) {
                udp.values.minByOrNull { it.lastUse }?.let { closeUdp(it) }
            }
            val ch = try {
                DatagramChannel.open().also { c ->
                    protect(c.socket())
                    c.configureBlocking(false)
                    c.connect(InetSocketAddress(InetAddress.getByAddress(sIp), dport))
                }
            } catch (_: Throwable) { return }
            f = UdpFlow(key, cIp, sport, sIp, dport, uid, ch)
            f.skey = ch.register(selector, SelectionKey.OP_READ, f)
            udp[key] = f
        } else if (isBlocked(f.uid)) {
            countDrop(total); return
        }
        f.lastUse = System.currentTimeMillis()
        runCatching { f.ch.write(ByteBuffer.wrap(p, ihl + 8, payloadLen)) }
    }

    private fun onUdpKey(f: UdpFlow) {
        if (!f.skey.isReadable) return
        repeat(8) {
            readBuf.clear()
            val n = try { f.ch.read(readBuf) } catch (_: Exception) { closeUdp(f); return }
            if (n <= 0) return
            f.lastUse = System.currentTimeMillis()
            writeUdp(f.sIp, f.sPort, f.cIp, f.cPort, readBuf.array().copyOf(n))
        }
    }

    private fun closeUdp(f: UdpFlow) {
        udp.remove(f.key)
        runCatching { f.skey.cancel() }
        runCatching { f.ch.close() }
    }

    private fun writeUdp(srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int, data: ByteArray) {
        if (data.size > 65000) return
        val pk = ByteArray(28 + data.size)
        ipHeader(pk, 17, srcIp, dstIp, pk.size)
        pk[20] = (srcPort shr 8).toByte(); pk[21] = srcPort.toByte()
        pk[22] = (dstPort shr 8).toByte(); pk[23] = dstPort.toByte()
        val ul = 8 + data.size
        pk[24] = (ul shr 8).toByte(); pk[25] = ul.toByte()
        System.arraycopy(data, 0, pk, 28, data.size)
        // checksum UDP opcional en IPv4: 0
        writeTun(pk)
    }

    // ---------------------------------------------------------------------- TCP
    private fun seqGt(a: Int, b: Int) = (a - b) > 0

    private fun handleTcp(p: ByteArray, ihl: Int, total: Int) {
        if (total < ihl + 20) return
        val sport = u16(p, ihl)
        val dport = u16(p, ihl + 2)
        val seq = u32(p, ihl + 4)
        val ack = u32(p, ihl + 8)
        val dataOff = ((p[ihl + 12].toInt() and 0xF0) shr 4) * 4
        val flags = p[ihl + 13].toInt() and 0x3F
        val win = u16(p, ihl + 14)
        if (dataOff < 20 || total < ihl + dataOff) return
        val payloadLen = total - ihl - dataOff
        val cIp = p.copyOfRange(12, 16)
        val sIp = p.copyOfRange(16, 20)
        val key = (sport.toLong() shl 48) xor (ipKey(p, 16) shl 16) xor dport.toLong()
        val syn = flags and 0x02 != 0
        val ackF = flags and 0x10 != 0
        val rst = flags and 0x04 != 0
        val fin = flags and 0x01 != 0
        var c = tcp[key]
        if (c == null) {
            if (rst) return
            if (!(syn && !ackF)) {
                sendRaw(sIp, dport, cIp, sport, if (ackF) ack else 0, seq + payloadLen, if (ackF) 0x04 else 0x14, 0)
                return
            }
            val first = sIp[0].toInt() and 0xFF
            if (first >= 224 || first == 127) return
            val uid = ownerUid(6, cIp, sport, sIp, dport)
            if (isBlocked(uid)) {
                countDrop(total)
                sendRaw(sIp, dport, cIp, sport, 0, seq + 1, 0x14, 0) // RST|ACK: falla rápido
                return
            }
            c = TcpConn(key, cIp, sport, sIp, dport, uid)
            c.cNext = seq + 1
            c.sNext = random.nextInt()
            c.sUna = c.sNext
            c.createdAt = System.currentTimeMillis()
            c.lastActive = c.createdAt
            try {
                val ch = SocketChannel.open()
                protect(ch.socket())
                ch.configureBlocking(false)
                runCatching { ch.socket().tcpNoDelay = true; ch.socket().keepAlive = true }
                c.ch = ch
                tcp[key] = c
                val done = ch.connect(InetSocketAddress(InetAddress.getByAddress(sIp), dport))
                c.skey = ch.register(selector, SelectionKey.OP_CONNECT, c)
                if (done) onConnected(c)
            } catch (_: Throwable) {
                tcp.remove(key)
                runCatching { c.ch.close() }
                sendRaw(sIp, dport, cIp, sport, 0, seq + 1, 0x14, 0)
            }
            return
        }
        c.lastActive = System.currentTimeMillis()
        if (rst) { removeConn(c); return }
        if (syn) return // SYN repetido
        if (c.state == 0) return
        if (isBlocked(c.uid)) { resetConn(c); return }

        // --- ACK del cliente
        if (ackF) {
            c.cWnd = win
            val adv = ack - c.sUna
            if (adv > 0 && !seqGt(ack, c.sMax)) {
                var bytes = adv
                if (c.finSeqSet && ack == c.finSeq + 1) {
                    c.finAcked = true
                    c.finSent = true
                    bytes -= 1
                }
                if (seqGt(ack, c.sNext)) c.sNext = ack
                bytes = minOf(bytes, c.obLen)
                if (bytes > 0) {
                    System.arraycopy(c.ob, bytes, c.ob, 0, c.obLen - bytes)
                    c.obLen -= bytes
                }
                c.sUna = ack
                c.lastAckAt = System.currentTimeMillis()
                c.dupAcks = 0
                if (c.obLen < BUF_CAP / 2 && !c.finQueued) enableRead(c)
            } else if (adv == 0 && payloadLen == 0 && !fin && c.sNext != c.sUna) {
                if (++c.dupAcks == 3) {
                    c.sNext = c.sUna
                    c.finSent = false
                    c.lastAckAt = System.currentTimeMillis()
                }
            }
        }
        // --- datos del cliente
        var needAck = false
        if (payloadLen > 0) {
            if (seq == c.cNext) {
                if (c.pending + payloadLen <= 65535 * 4) {
                    c.toServer.add(ByteBuffer.wrap(p.copyOfRange(ihl + dataOff, ihl + dataOff + payloadLen)))
                    c.pending += payloadLen
                    c.cNext += payloadLen
                }
                needAck = true
            } else {
                needAck = true // fuera de orden o repetido: ACK duplicado
            }
        }
        if (fin && seq + payloadLen == c.cNext) {
            c.cNext += 1
            c.cFin = true
            needAck = true
        }
        flushToServer(c)
        pump(c)
        if (needAck) sendAck(c)
        if (c.cFin && c.finSent && c.finAcked) removeConn(c)
    }

    private fun onConnected(c: TcpConn) {
        c.state = 1
        c.lastAckAt = System.currentTimeMillis()
        // SYN-ACK con MSS
        val pk = ByteArray(44)
        ipHeader(pk, 6, c.sIp, c.cIp, 44)
        fillTcp(pk, c.sPort, c.cPort, c.sNext, c.cNext, 0x12, 65535, 24)
        pk[40] = 2; pk[41] = 4; pk[42] = (MSS shr 8).toByte(); pk[43] = MSS.toByte()
        tcpChecksum(pk, c.sIp, c.cIp, 24)
        writeTun(pk)
        c.sNext += 1
        c.sUna = c.sNext
        c.sMax = c.sNext
        c.skey.interestOps(SelectionKey.OP_READ)
    }

    private fun onTcpKey(c: TcpConn, k: SelectionKey) {
        if (c.dead) return
        if (c.state == 0) {
            if (k.isConnectable) {
                if (c.ch.finishConnect()) onConnected(c)
            }
            return
        }
        if (k.isValid && k.isWritable) flushToServer(c)
        if (k.isValid && k.isReadable) {
            val free = BUF_CAP - c.obLen
            if (free > 0) {
                val n = c.ch.read(ByteBuffer.wrap(c.ob, c.obLen, free))
                if (n < 0) {
                    c.finQueued = true
                    disableRead(c)
                } else if (n > 0) {
                    c.obLen += n
                    if (c.obLen >= BUF_CAP) disableRead(c)
                }
                c.lastActive = System.currentTimeMillis()
            } else disableRead(c)
            pump(c)
            if (c.cFin && c.finSent && c.finAcked) removeConn(c)
        }
    }

    private fun enableRead(c: TcpConn) {
        if (c.skey.isValid) c.skey.interestOps(c.skey.interestOps() or SelectionKey.OP_READ)
    }

    private fun disableRead(c: TcpConn) {
        if (c.skey.isValid) c.skey.interestOps(c.skey.interestOps() and SelectionKey.OP_READ.inv())
    }

    private fun flushToServer(c: TcpConn) {
        if (c.state != 1 || c.dead) return
        val before = c.pending
        try {
            while (true) {
                val b = c.toServer.peek() ?: break
                val n = c.ch.write(b)
                c.pending -= n
                if (b.hasRemaining()) break
                c.toServer.poll()
            }
        } catch (_: Exception) {
            resetConn(c); return
        }
        if (c.toServer.isEmpty()) {
            if (c.skey.isValid) c.skey.interestOps(c.skey.interestOps() and SelectionKey.OP_WRITE.inv())
            if (c.cFin && !c.shutOut) {
                c.shutOut = true
                runCatching { c.ch.shutdownOutput() }
            }
        } else if (c.skey.isValid) {
            c.skey.interestOps(c.skey.interestOps() or SelectionKey.OP_WRITE)
        }
        if (before > 32768 && c.pending < before) sendAck(c) // ventana reabierta
    }

    /** Envía al cliente lo que quepa de [ob] (y el FIN al final). */
    private fun pump(c: TcpConn) {
        if (c.state != 1 || c.dead) return
        var sent = c.sNext - c.sUna
        if (c.finSent) sent -= 1
        if (sent < 0) sent = 0
        val wnd = c.cWnd
        while (sent < c.obLen && sent < wnd) {
            val seg = minOf(MSS, c.obLen - sent, wnd - sent)
            if (seg <= 0) break
            val pk = ByteArray(40 + seg)
            ipHeader(pk, 6, c.sIp, c.cIp, pk.size)
            fillTcp(pk, c.sPort, c.cPort, c.sNext, c.cNext, 0x18, ourWindow(c), 20)
            System.arraycopy(c.ob, sent, pk, 40, seg)
            tcpChecksum(pk, c.sIp, c.cIp, 20 + seg)
            writeTun(pk)
            c.sNext += seg
            if (seqGt(c.sNext, c.sMax)) c.sMax = c.sNext
            sent += seg
        }
        if (c.finQueued && !c.finSent && sent >= c.obLen) {
            val pk = ByteArray(40)
            ipHeader(pk, 6, c.sIp, c.cIp, 40)
            fillTcp(pk, c.sPort, c.cPort, c.sNext, c.cNext, 0x11, ourWindow(c), 20)
            tcpChecksum(pk, c.sIp, c.cIp, 20)
            writeTun(pk)
            c.finSeq = c.sNext
            c.finSeqSet = true
            c.sNext += 1
            if (seqGt(c.sNext, c.sMax)) c.sMax = c.sNext
            c.finSent = true
        }
    }

    private fun ourWindow(c: TcpConn) = maxOf(0, 65535 - c.pending)

    private fun sendAck(c: TcpConn) {
        val pk = ByteArray(40)
        ipHeader(pk, 6, c.sIp, c.cIp, 40)
        fillTcp(pk, c.sPort, c.cPort, c.sNext, c.cNext, 0x10, ourWindow(c), 20)
        tcpChecksum(pk, c.sIp, c.cIp, 20)
        writeTun(pk)
    }

    /** Segmento suelto sin estado (RST de rechazo). */
    private fun sendRaw(srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int, seq: Int, ack: Int, flags: Int, win: Int) {
        val pk = ByteArray(40)
        ipHeader(pk, 6, srcIp, dstIp, 40)
        fillTcp(pk, srcPort, dstPort, seq, ack, flags, win, 20)
        tcpChecksum(pk, srcIp, dstIp, 20)
        writeTun(pk)
    }

    private fun resetConn(c: TcpConn) {
        if (!c.dead && c.state == 1) {
            sendRaw(c.sIp, c.sPort, c.cIp, c.cPort, c.sNext, c.cNext, 0x14, 0)
        } else if (!c.dead) {
            sendRaw(c.sIp, c.sPort, c.cIp, c.cPort, 0, c.cNext, 0x14, 0)
        }
        removeConn(c)
    }

    private fun removeConn(c: TcpConn) {
        c.dead = true
        tcp.remove(c.key)
        runCatching { c.skey.cancel() }
        runCatching { c.ch.close() }
    }

    // ------------------------------------------------------- construcción de paquetes
    private fun ipHeader(pk: ByteArray, proto: Int, src: ByteArray, dst: ByteArray, totalLen: Int) {
        pk[0] = 0x45
        pk[2] = (totalLen shr 8).toByte(); pk[3] = totalLen.toByte()
        pk[6] = 0x40 // DF
        pk[8] = 64
        pk[9] = proto.toByte()
        System.arraycopy(src, 0, pk, 12, 4)
        System.arraycopy(dst, 0, pk, 16, 4)
        val cs = checksum(pk, 0, 20, 0)
        pk[10] = (cs shr 8).toByte(); pk[11] = cs.toByte()
    }

    private fun fillTcp(pk: ByteArray, sport: Int, dport: Int, seq: Int, ack: Int, flags: Int, win: Int, hdrLen: Int) {
        pk[20] = (sport shr 8).toByte(); pk[21] = sport.toByte()
        pk[22] = (dport shr 8).toByte(); pk[23] = dport.toByte()
        pk[24] = (seq ushr 24).toByte(); pk[25] = (seq ushr 16).toByte()
        pk[26] = (seq ushr 8).toByte(); pk[27] = seq.toByte()
        pk[28] = (ack ushr 24).toByte(); pk[29] = (ack ushr 16).toByte()
        pk[30] = (ack ushr 8).toByte(); pk[31] = ack.toByte()
        pk[32] = ((hdrLen / 4) shl 4).toByte()
        pk[33] = flags.toByte()
        pk[34] = (win shr 8).toByte(); pk[35] = win.toByte()
    }

    /** [tcpLen] = cabecera TCP + datos. */
    private fun tcpChecksum(pk: ByteArray, src: ByteArray, dst: ByteArray, tcpLen: Int) {
        var pseudo = 0
        pseudo += ((src[0].toInt() and 0xFF) shl 8) or (src[1].toInt() and 0xFF)
        pseudo += ((src[2].toInt() and 0xFF) shl 8) or (src[3].toInt() and 0xFF)
        pseudo += ((dst[0].toInt() and 0xFF) shl 8) or (dst[1].toInt() and 0xFF)
        pseudo += ((dst[2].toInt() and 0xFF) shl 8) or (dst[3].toInt() and 0xFF)
        pseudo += 6 + tcpLen
        pk[36] = 0; pk[37] = 0
        val cs = checksum(pk, 20, tcpLen, pseudo)
        pk[36] = (cs shr 8).toByte(); pk[37] = cs.toByte()
    }

    private fun checksum(b: ByteArray, off: Int, len: Int, initial: Int): Int {
        var sum = initial.toLong() and 0xFFFFFFFFL
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (b[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun writeTun(pk: ByteArray) {
        val o = out ?: return
        synchronized(writeLock) {
            try { o.write(pk) } catch (_: Exception) { }
        }
    }

    // ------------------------------------------------------------ notificación
    private fun buildNotification(): Notification {
        if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL_ID, getString(R.string.shared_vpn_notif_title), NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pending = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.shared_vpn_notif_title))
            .setContentText(getString(R.string.shared_vpn_notif_text))
            .setContentIntent(pending)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }
}
