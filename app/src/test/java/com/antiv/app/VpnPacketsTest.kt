package com.antiv.app

import com.antiv.app.service.VpnPackets
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

/**
 * La VPN compartida (cortafuegos + filtro DNS) era solo IPv4: el tráfico y
 * el DNS IPv6 se saltaban ambas protecciones. Estos tests fijan el parseo
 * y la construcción de paquetes IPv6 (y que IPv4 no cambia) que usa
 * SharedVpnService para reenviar/bloquear también IPv6.
 */
class VpnPacketsTest {

    private fun v6(s: String): ByteArray = InetAddress.getByName(s).address
    private fun v4(s: String): ByteArray = InetAddress.getByName(s).address

    /** Suma de comprobación de 16 bits sobre pseudo-cabecera + segmento; 0xFFFF si es válida. */
    private fun foldedSum(src: ByteArray, dst: ByteArray, proto: Int, seg: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = 0
        while (i < src.size) {
            sum += ((src[i].toInt() and 0xFF) shl 8) or (src[i + 1].toInt() and 0xFF)
            sum += ((dst[i].toInt() and 0xFF) shl 8) or (dst[i + 1].toInt() and 0xFF)
            i += 2
        }
        sum += proto + len
        var j = off
        val end = off + len
        while (j + 1 < end) {
            sum += ((seg[j].toInt() and 0xFF) shl 8) or (seg[j + 1].toInt() and 0xFF)
            j += 2
        }
        if (j < end) sum += (seg[j].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.toInt()
    }

    @Test
    fun `parsea UDP IPv6 simple`() {
        val src = v6("fd75:616e:7469:76::3")
        val dst = v6("fd75:616e:7469:76::1")
        val pk = VpnPackets.buildUdp(src, dst, 53000, 53, byteArrayOf(1, 2, 3))
        val h = VpnPackets.parseIpv6(pk)!!
        assertEquals(17, h.nextHeader)
        assertEquals(40, h.headerLen)
        assertEquals(pk.size, h.totalLen)
        assertArrayEquals(src, h.src)
        assertArrayEquals(dst, h.dst)
        assertFalse(h.fragmented)
    }

    @Test
    fun `checksum UDP IPv6 es obligatorio y valido`() {
        val src = v6("fd75:616e:7469:76::1")
        val dst = v6("fd75:616e:7469:76::3")
        // longitud impar a propósito (relleno en el checksum)
        val pk = VpnPackets.buildUdp(src, dst, 53, 53000, ByteArray(37) { it.toByte() })
        val cs = ((pk[46].toInt() and 0xFF) shl 8) or (pk[47].toInt() and 0xFF)
        assertNotEquals(0, cs)
        assertEquals(0xFFFF, foldedSum(src, dst, 17, pk, 40, pk.size - 40))
    }

    @Test
    fun `checksum UDP IPv4 sigue a cero y el IP es valido`() {
        val src = v4("10.111.222.1")
        val dst = v4("10.111.222.3")
        val pk = VpnPackets.buildUdp(src, dst, 53, 53000, byteArrayOf(9, 8, 7))
        assertEquals(28 + 3, pk.size)
        assertEquals(0, pk[26].toInt()); assertEquals(0, pk[27].toInt()) // checksum UDP
        assertEquals(0xFFFF, foldedSum(ByteArray(0), ByteArray(0), -20, pk, 0, 20)) // sin pseudo-cabecera
        assertArrayEquals(src, pk.copyOfRange(12, 16))
        assertArrayEquals(dst, pk.copyOfRange(16, 20))
    }

    @Test
    fun `TCP IPv6 SYN-ACK con MSS y checksum valido`() {
        val src = v6("2606:4700:4700::1111")
        val dst = v6("fd75:616e:7469:76::3")
        val pk = VpnPackets.buildTcp(src, dst, 443, 40000, 1000, 2000, 0x12, 65535, mss = 1400)
        assertEquals(40 + 24, pk.size)
        val h = VpnPackets.parseIpv6(pk)!!
        assertEquals(6, h.nextHeader)
        assertEquals(0x60, pk[0].toInt() and 0xFF) // versión 6
        assertEquals(24, ((pk[4].toInt() and 0xFF) shl 8) or (pk[5].toInt() and 0xFF)) // payload len
        assertEquals(6, pk[6].toInt()) // next header
        assertEquals(0x12, pk[40 + 13].toInt()) // flags SYN|ACK
        assertEquals(2, pk[40 + 20].toInt()); assertEquals(4, pk[40 + 21].toInt()) // opción MSS
        assertEquals(1400, ((pk[40 + 22].toInt() and 0xFF) shl 8) or (pk[40 + 23].toInt() and 0xFF))
        assertEquals(0xFFFF, foldedSum(src, dst, 6, pk, 40, 24))
    }

    @Test
    fun `TCP IPv4 no cambia de formato`() {
        val src = v4("93.184.216.34")
        val dst = v4("10.111.222.3")
        val pk = VpnPackets.buildTcp(
            src, dst, 443, 40000, 1000, 2000, 0x18, 65535,
            payload = "hola".toByteArray(), payloadLen = 4
        )
        assertEquals(20 + 20 + 4, pk.size)
        assertEquals(0x45, pk[0].toInt())
        assertEquals(0x40, pk[6].toInt()) // DF
        assertEquals(64, pk[8].toInt()) // TTL
        assertEquals(6, pk[9].toInt())
        assertEquals(0xFFFF, foldedSum(ByteArray(0), ByteArray(0), -20, pk, 0, 20)) // sin pseudo-cabecera
        assertEquals(0xFFFF, foldedSum(src, dst, 6, pk, 20, 24))
        assertEquals("hola", String(pk.copyOfRange(40, 44)))
    }

    @Test
    fun `salta cabeceras de extension IPv6`() {
        // hop-by-hop (8 bytes) + destination options (8) + UDP
        val src = v6("fd75:616e:7469:76::3")
        val dst = v6("2606:4700:4700::1111")
        val udp = VpnPackets.buildUdp(src, dst, 1234, 53, byteArrayOf(5))
        val pk = ByteArray(40 + 16 + 9)
        System.arraycopy(udp, 0, pk, 0, 40)
        pk[4] = 0; pk[5] = (16 + 9).toByte() // payload length
        pk[6] = 0 // next header: hop-by-hop
        pk[40] = 60; pk[41] = 0 // -> destination options, 8 bytes
        pk[48] = 17; pk[49] = 0 // -> UDP, 8 bytes
        System.arraycopy(udp, 40, pk, 56, 9)
        val h = VpnPackets.parseIpv6(pk)!!
        assertEquals(17, h.nextHeader)
        assertEquals(56, h.headerLen)
        assertEquals(pk.size, h.totalLen)
    }

    @Test
    fun `marca fragmentos IPv6 y acepta el atomico`() {
        val src = v6("fd75:616e:7469:76::3")
        val dst = v6("2606:4700:4700::1111")
        fun withFragment(fragField: Int): ByteArray {
            val udp = VpnPackets.buildUdp(src, dst, 1234, 53, byteArrayOf(5))
            val pk = ByteArray(40 + 8 + 9)
            System.arraycopy(udp, 0, pk, 0, 40)
            pk[5] = (8 + 9).toByte()
            pk[6] = 44 // fragment
            pk[40] = 17
            pk[42] = (fragField shr 8).toByte(); pk[43] = fragField.toByte()
            System.arraycopy(udp, 40, pk, 48, 9)
            return pk
        }
        assertTrue(VpnPackets.parseIpv6(withFragment(0x0001))!!.fragmented) // M=1
        assertTrue(VpnPackets.parseIpv6(withFragment(0x00B9))!!.fragmented) // offset != 0
        assertFalse(VpnPackets.parseIpv6(withFragment(0))!!.fragmented) // atómico
    }

    @Test
    fun `rechaza paquetes IPv6 invalidos o truncados`() {
        assertNull(VpnPackets.parseIpv6(ByteArray(0)))
        assertNull(VpnPackets.parseIpv6(ByteArray(39) { 0x60 }))
        val v4pk = VpnPackets.buildUdp(v4("10.0.0.1"), v4("10.0.0.2"), 1, 2, byteArrayOf(1))
        assertNull(VpnPackets.parseIpv6(v4pk))
        // payload length 0 (jumbograma): no se acepta
        val jumbo = VpnPackets.buildUdp(v6("2001:db8::1"), v6("2001:db8::2"), 1, 2, byteArrayOf(1))
        jumbo[4] = 0; jumbo[5] = 0
        assertNull(VpnPackets.parseIpv6(jumbo))
        // extensión que se sale del paquete
        val ext = VpnPackets.buildUdp(v6("2001:db8::1"), v6("2001:db8::2"), 1, 2, byteArrayOf(1))
        ext[6] = 0; ext[41] = 10 // hop-by-hop de 88 bytes que no caben
        assertNull(VpnPackets.parseIpv6(ext))
    }

    @Test
    fun `solo unicast global es reenviable en IPv6`() {
        assertTrue(VpnPackets.isGlobalUnicastV6(v6("2606:4700:4700::1111")))
        assertTrue(VpnPackets.isGlobalUnicastV6(v6("2001:db8::1")))
        assertFalse(VpnPackets.isGlobalUnicastV6(v6("fd75:616e:7469:76::1"))) // ULA (DNS interno)
        assertFalse(VpnPackets.isGlobalUnicastV6(v6("fe80::1"))) // link-local
        assertFalse(VpnPackets.isGlobalUnicastV6(v6("ff02::1"))) // multicast
        assertFalse(VpnPackets.isGlobalUnicastV6(v6("::1"))) // loopback
        assertFalse(VpnPackets.isGlobalUnicastV6(v4("8.8.8.8")))
    }

    @Test
    fun `la clave de flujo distingue familias y destinos`() {
        val src = v6("fd75:616e:7469:76::3")
        val a = VpnPackets.flowKey(1234, src, v6("2606:4700:4700::1111"), 443)
        val b = VpnPackets.flowKey(1234, src, v6("2606:4700:4700::1001"), 443)
        val c = VpnPackets.flowKey(1234, v4("10.111.222.2"), v4("1.1.1.1"), 443)
        val d = VpnPackets.flowKey(1235, src, v6("2606:4700:4700::1111"), 443)
        // RONDA 2: mismo puerto y destino, distinto origen = otro flujo
        val e = VpnPackets.flowKey(1234, v6("fd75:616e:7469:76::4"), v6("2606:4700:4700::1111"), 443)
        assertEquals(a, VpnPackets.flowKey(1234, src, v6("2606:4700:4700::1111"), 443))
        assertNotEquals(a, b); assertNotEquals(a, c); assertNotEquals(a, d); assertNotEquals(a, e)
    }
}
