package com.antiv.app.service

/**
 * Construcción y parseo de paquetes IP para la VPN compartida
 * ([SharedVpnService]), sin dependencias de Android para poder probarlo
 * con tests unitarios puros.
 *
 * Soporta IPv4 (4 bytes) e IPv6 (16 bytes) según el tamaño de las
 * direcciones que se pasen:
 *  - IPv4: cabecera de 20 bytes, DF, TTL 64, checksum IP calculado y
 *    checksum UDP a 0 (opcional en IPv4, como hacía el código original).
 *  - IPv6: cabecera de 40 bytes, hop limit 64 y checksum UDP calculado
 *    (en IPv6 es obligatorio; un 0 haría que el receptor descartara el
 *    datagrama).
 */
object VpnPackets {

    /** Resultado de parsear una cabecera IPv6 (con sus cabeceras de extensión). */
    class Ipv6Header(
        /** Protocolo de la capa superior (6 TCP, 17 UDP, 58 ICMPv6…). */
        val nextHeader: Int,
        /** Bytes desde el inicio del paquete hasta la capa superior. */
        val headerLen: Int,
        /** Longitud total del paquete (acotada a lo realmente recibido). */
        val totalLen: Int,
        val src: ByteArray,
        val dst: ByteArray,
        /** true si es un fragmento (no se reenvía, igual que en IPv4). */
        val fragmented: Boolean
    )

    private fun u16(b: ByteArray, i: Int) =
        ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

    /**
     * Parsea la cabecera IPv6 y salta las cabeceras de extensión conocidas
     * (hop-by-hop, routing, destination options, fragment y AH). Devuelve
     * null si el paquete no es IPv6 válido o está truncado. Los jumbogramas
     * (payload length 0) se rechazan: no caben en el MTU del túnel.
     */
    fun parseIpv6(p: ByteArray): Ipv6Header? {
        if (p.size < 40 || (p[0].toInt() shr 4) != 6) return null
        val payloadLen = u16(p, 4)
        if (payloadLen == 0) return null
        val total = minOf(40 + payloadLen, p.size)
        var next = p[6].toInt() and 0xFF
        var off = 40
        var fragmented = false
        var hops = 0
        while (true) {
            when (next) {
                0, 43, 60 -> { // hop-by-hop, routing, destination options
                    if (off + 2 > total) return null
                    val len = ((p[off + 1].toInt() and 0xFF) + 1) * 8
                    if (off + len > total) return null
                    next = p[off].toInt() and 0xFF
                    off += len
                }
                44 -> { // fragment
                    if (off + 8 > total) return null
                    val fragField = u16(p, off + 2)
                    // offset != 0 o flag M: es un fragmento de verdad. Un
                    // "fragmento atómico" (offset 0, M 0) se trata como normal.
                    if ((fragField and 0xFFF9) != 0) fragmented = true
                    next = p[off].toInt() and 0xFF
                    off += 8
                }
                51 -> { // AH: longitud en palabras de 32 bits menos 2
                    if (off + 2 > total) return null
                    val len = ((p[off + 1].toInt() and 0xFF) + 2) * 4
                    if (off + len > total) return null
                    next = p[off].toInt() and 0xFF
                    off += len
                }
                else -> return Ipv6Header(
                    next, off, total,
                    p.copyOfRange(8, 24), p.copyOfRange(24, 40), fragmented
                )
            }
            if (++hops > 8) return null // cadena de extensiones absurda
        }
    }

    /** true si la dirección IPv6 es unicast global (2000::/3), la única enrutada al túnel. */
    fun isGlobalUnicastV6(ip: ByteArray): Boolean =
        ip.size == 16 && (ip[0].toInt() and 0xE0) == 0x20

    /**
     * Clave de flujo única para IPv4 e IPv6. RONDA 2: incluye la IP de
     * origen; sin ella, dos orígenes/UIDs con el mismo puerto efímero y
     * destino colisionaban y el segundo heredaba el veredicto del primero.
     */
    fun flowKey(sport: Int, src: ByteArray, dst: ByteArray, dport: Int): String {
        val sb = StringBuilder((src.size + dst.size) * 2 + 14)
        sb.append(sport).append(':')
        for (b in src) sb.append(Character.forDigit((b.toInt() shr 4) and 0xF, 16))
            .append(Character.forDigit(b.toInt() and 0xF, 16))
        sb.append(':')
        for (b in dst) sb.append(Character.forDigit((b.toInt() shr 4) and 0xF, 16))
            .append(Character.forDigit(b.toInt() and 0xF, 16))
        sb.append(':').append(dport)
        return sb.toString()
    }

    /** Paquete UDP completo (IPv4 o IPv6 según el tamaño de [src]/[dst]). */
    fun buildUdp(src: ByteArray, dst: ByteArray, sport: Int, dport: Int, data: ByteArray): ByteArray {
        val ipLen = if (src.size == 16) 40 else 20
        val pk = ByteArray(ipLen + 8 + data.size)
        ipHeader(pk, 17, src, dst, pk.size)
        val o = ipLen
        pk[o] = (sport shr 8).toByte(); pk[o + 1] = sport.toByte()
        pk[o + 2] = (dport shr 8).toByte(); pk[o + 3] = dport.toByte()
        val ul = 8 + data.size
        pk[o + 4] = (ul shr 8).toByte(); pk[o + 5] = ul.toByte()
        System.arraycopy(data, 0, pk, o + 8, data.size)
        if (src.size == 16) {
            // En IPv6 el checksum UDP es obligatorio (y un resultado 0 se
            // transmite como 0xFFFF, RFC 2460 §8.1).
            var cs = transportChecksum(pk, src, dst, 17, o, ul)
            if (cs == 0) cs = 0xFFFF
            pk[o + 6] = (cs shr 8).toByte(); pk[o + 7] = cs.toByte()
        }
        // En IPv4 se deja a 0 (opcional), como hacía el código original.
        return pk
    }

    /**
     * Segmento TCP completo (IPv4 o IPv6). [mss] > 0 añade la opción MSS
     * (SYN-ACK); [payload] puede ser null.
     */
    fun buildTcp(
        src: ByteArray, dst: ByteArray, sport: Int, dport: Int,
        seq: Int, ack: Int, flags: Int, win: Int,
        mss: Int = 0, payload: ByteArray? = null, payloadOff: Int = 0, payloadLen: Int = 0
    ): ByteArray {
        val ipLen = if (src.size == 16) 40 else 20
        val tcpHdrLen = if (mss > 0) 24 else 20
        val pk = ByteArray(ipLen + tcpHdrLen + payloadLen)
        ipHeader(pk, 6, src, dst, pk.size)
        val o = ipLen
        pk[o] = (sport shr 8).toByte(); pk[o + 1] = sport.toByte()
        pk[o + 2] = (dport shr 8).toByte(); pk[o + 3] = dport.toByte()
        pk[o + 4] = (seq ushr 24).toByte(); pk[o + 5] = (seq ushr 16).toByte()
        pk[o + 6] = (seq ushr 8).toByte(); pk[o + 7] = seq.toByte()
        pk[o + 8] = (ack ushr 24).toByte(); pk[o + 9] = (ack ushr 16).toByte()
        pk[o + 10] = (ack ushr 8).toByte(); pk[o + 11] = ack.toByte()
        pk[o + 12] = ((tcpHdrLen / 4) shl 4).toByte()
        pk[o + 13] = flags.toByte()
        pk[o + 14] = (win shr 8).toByte(); pk[o + 15] = win.toByte()
        if (mss > 0) {
            pk[o + 20] = 2; pk[o + 21] = 4
            pk[o + 22] = (mss shr 8).toByte(); pk[o + 23] = mss.toByte()
        }
        if (payload != null && payloadLen > 0) {
            System.arraycopy(payload, payloadOff, pk, o + tcpHdrLen, payloadLen)
        }
        val cs = transportChecksum(pk, src, dst, 6, o, tcpHdrLen + payloadLen)
        pk[o + 16] = (cs shr 8).toByte(); pk[o + 17] = cs.toByte()
        return pk
    }

    private fun ipHeader(pk: ByteArray, proto: Int, src: ByteArray, dst: ByteArray, totalLen: Int) {
        if (src.size == 16) {
            pk[0] = 0x60 // versión 6, traffic class y flow label a 0
            val payloadLen = totalLen - 40
            pk[4] = (payloadLen shr 8).toByte(); pk[5] = payloadLen.toByte()
            pk[6] = proto.toByte()
            pk[7] = 64 // hop limit
            System.arraycopy(src, 0, pk, 8, 16)
            System.arraycopy(dst, 0, pk, 24, 16)
        } else {
            pk[0] = 0x45
            pk[2] = (totalLen shr 8).toByte(); pk[3] = totalLen.toByte()
            pk[6] = 0x40 // DF
            pk[8] = 64 // TTL
            pk[9] = proto.toByte()
            System.arraycopy(src, 0, pk, 12, 4)
            System.arraycopy(dst, 0, pk, 16, 4)
            val cs = checksum(pk, 0, 20, 0)
            pk[10] = (cs shr 8).toByte(); pk[11] = cs.toByte()
        }
    }

    /** Checksum TCP/UDP con la pseudo-cabecera IPv4 o IPv6 según el tamaño. */
    private fun transportChecksum(
        pk: ByteArray, src: ByteArray, dst: ByteArray, proto: Int, off: Int, len: Int
    ): Int {
        var pseudo = 0L
        var i = 0
        while (i < src.size) {
            pseudo += ((src[i].toInt() and 0xFF) shl 8) or (src[i + 1].toInt() and 0xFF)
            pseudo += ((dst[i].toInt() and 0xFF) shl 8) or (dst[i + 1].toInt() and 0xFF)
            i += 2
        }
        pseudo += proto + len
        return checksum(pk, off, len, pseudo)
    }

    private fun checksum(b: ByteArray, off: Int, len: Int, initial: Long): Int {
        var sum = initial and 0xFFFFFFFFL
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
}
