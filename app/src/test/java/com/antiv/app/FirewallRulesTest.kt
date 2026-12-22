package com.antiv.app

import com.antiv.app.data.firewall.FirewallRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v1.2.0: veredicto del cortafuegos y codificación de reglas (lógica pura,
 * sin Android).
 */
class FirewallRulesTest {

    private fun rule(
        uid: Int,
        wifi: Boolean = false,
        mobile: Boolean = false
    ) = FirewallRepository.AppRule(uid, "pkg$uid", "App $uid", wifi, mobile)

    @Test
    fun `politica permitir - bloquea solo con el interruptor de la red activa`() {
        val rules = mapOf(1001 to rule(1001, wifi = true, mobile = false))
        // Wi-Fi (no metered): bloqueada por el interruptor de Wi-Fi
        assertTrue(
            FirewallRepository.isAppBlocked(
                1001, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = false, rules = rules
            )
        )
        // Datos móviles: el interruptor de móvil está apagado → no bloqueada
        assertFalse(
            FirewallRepository.isAppBlocked(
                1001, metered = true, screenOff = false,
                screenOffBlocking = false, policyBlockAll = false, rules = rules
            )
        )
        // App sin regla: nunca bloqueada en política "permitir"
        assertFalse(
            FirewallRepository.isAppBlocked(
                2002, metered = true, screenOff = false,
                screenOffBlocking = false, policyBlockAll = false, rules = rules
            )
        )
    }

    @Test
    fun `politica bloquear todo - el interruptor pasa a PERMITIR`() {
        val rules = mapOf(1001 to rule(1001, wifi = true, mobile = true))
        // Con excepción activa en la red actual: no bloqueada
        assertFalse(
            FirewallRepository.isAppBlocked(
                1001, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = true, rules = rules
            )
        )
        // Sin regla: bloqueada por defecto
        assertTrue(
            FirewallRepository.isAppBlocked(
                2002, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = true, rules = rules
            )
        )
        // Excepción solo en móvil: en Wi-Fi sigue bloqueada
        val parcial = mapOf(1001 to rule(1001, wifi = false, mobile = true))
        assertTrue(
            FirewallRepository.isAppBlocked(
                1001, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = true, rules = parcial
            )
        )
    }

    @Test
    fun `pantalla apagada bloquea a todos si el ajuste esta activo`() {
        val rules = mapOf(1001 to rule(1001, wifi = false, mobile = false))
        assertTrue(
            FirewallRepository.isAppBlocked(
                1001, metered = false, screenOff = true,
                screenOffBlocking = true, policyBlockAll = false, rules = rules
            )
        )
        // y con el ajuste apagado no afecta
        assertFalse(
            FirewallRepository.isAppBlocked(
                1001, metered = false, screenOff = true,
                screenOffBlocking = false, policyBlockAll = false, rules = rules
            )
        )
    }

    @Test
    fun `codificacion de reglas redonda con etiquetas problematicas`() {
        val original = listOf(
            FirewallRepository.AppRule(1001, "com.ejemplo.app", "App | rara\nmultilinea", true, false),
            FirewallRepository.AppRule(2002, "com.otro", "Otra", false, true)
        )
        val decoded = FirewallRepository.decodeRules(FirewallRepository.encodeRules(original))
        assertEquals(2, decoded.size)
        val first = decoded[1001]!!
        assertEquals("com.ejemplo.app", first.pkg)
        assertEquals(1001, first.uid)
        assertTrue(first.wifiBlocked)
        assertFalse(first.mobileBlocked)
        assertFalse(first.label.contains("|"))
        assertFalse(first.label.contains("\n"))
        assertEquals(2002, decoded[2002]!!.uid)
        assertTrue(decoded[2002]!!.mobileBlocked)
        // entrada corrupta → se ignora, no explota
        assertNull(FirewallRepository.decodeRule("no-valido"))
        assertNull(FirewallRepository.decodeRule("pkg|no-uid|1|0|etiqueta"))
        assertTrue(FirewallRepository.decodeRules(setOf("mal", "tambien mal")).isEmpty())
    }

    // ===== v1.3.9: conexiones entrantes/salientes por app ================

    @Test
    fun `salida bloqueada - veredicto clasico mas el chip salientes`() {
        // App con Wi-Fi bloqueado: salida bloqueada por el veredicto clásico
        val reglas = mapOf(
            1001 to rule(1001, wifi = true, mobile = false),
            2002 to FirewallRepository.AppRule(
                2002, "pkg2002", "App 2002",
                wifiBlocked = false, mobileBlocked = false,
                inboundBlocked = false, outboundBlocked = true
            ),
            3003 to FirewallRepository.AppRule(
                3003, "pkg3003", "App 3003",
                wifiBlocked = false, mobileBlocked = false,
                inboundBlocked = true, outboundBlocked = false
            )
        )
        assertTrue(
            FirewallRepository.isOutboundBlocked(
                1001, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = false, rules = reglas
            )
        )
        // chip "Salientes" marcado: bloquea SALIENDO en cualquier red
        assertTrue(
            FirewallRepository.isOutboundBlocked(
                2002, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = false, rules = reglas
            )
        )
        // solo "Entrantes" marcado: la SALIDA sigue permitida
        assertFalse(
            FirewallRepository.isOutboundBlocked(
                3003, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = false, rules = reglas
            )
        )
        // app sin regla: salida permitida
        assertFalse(
            FirewallRepository.isOutboundBlocked(
                4004, metered = false, screenOff = false,
                screenOffBlocking = false, policyBlockAll = false, rules = reglas
            )
        )
    }

    @Test
    fun `entrada bloqueada - solo con el chip entrantes`() {
        val reglas = mapOf(
            1001 to rule(1001, wifi = true, mobile = true),
            2002 to FirewallRepository.AppRule(
                2002, "pkg2002", "App 2002",
                wifiBlocked = false, mobileBlocked = false,
                inboundBlocked = true, outboundBlocked = false
            )
        )
        // "Entrantes" marcado: bloquea RECIBIR (regla INPUT de iptables)
        assertTrue(FirewallRepository.isInboundBlocked(2002, reglas))
        // el bloqueo clásico de Wi-Fi/datos NO bloquea entrantes
        assertFalse(FirewallRepository.isInboundBlocked(1001, reglas))
        // app sin regla: entrantes permitidas
        assertFalse(FirewallRepository.isInboundBlocked(3003, reglas))
    }

    @Test
    fun `codificacion v2 - entrantes y salientes se descartan al leer (v1.4.0)`() {
        val original = listOf(
            FirewallRepository.AppRule(
                1001, "com.servidor", "Servidor FTP",
                wifiBlocked = false, mobileBlocked = false,
                inboundBlocked = true, outboundBlocked = false
            ),
            FirewallRepository.AppRule(
                2002, "com.p2p", "P2P",
                wifiBlocked = false, mobileBlocked = false,
                inboundBlocked = false, outboundBlocked = true
            ),
            FirewallRepository.AppRule(
                3003, "com.normal", "App normal",
                wifiBlocked = true, mobileBlocked = false,
                inboundBlocked = false, outboundBlocked = false
            )
        )
        val decoded = FirewallRepository.decodeRules(
            FirewallRepository.encodeRules(original)
        )
        assertEquals(3, decoded.size)
        // v1.4.0: los chips Entrantes/Salientes desaparecieron, así que al
        // leer una regla antigua esos dos valores se descartan a propósito
        // (no deben quedar reglas invisibles que el usuario no puede tocar).
        val servidor = decoded[1001]!!
        assertFalse(servidor.inboundBlocked)
        assertFalse(servidor.outboundBlocked)
        assertEquals("Servidor FTP", servidor.label)
        val p2p = decoded[2002]!!
        assertFalse(p2p.inboundBlocked)
        assertFalse(p2p.outboundBlocked)
        val normal = decoded[3003]!!
        assertFalse(normal.inboundBlocked)
        assertFalse(normal.outboundBlocked)
        assertTrue(normal.wifiBlocked)
    }

    @Test
    fun `formato antiguo de reglas se decodifica sin entrantes ni salientes`() {
        // cadena escrita por versiones <= 1.3.8: pkg|uid|wifi|mobile|etiqueta
        val decoded = FirewallRepository.decodeRule("com.ejemplo|1001|1|0|Mi app")
        assertEquals("com.ejemplo", decoded!!.pkg)
        assertEquals(1001, decoded.uid)
        assertTrue(decoded.wifiBlocked)
        assertFalse(decoded.mobileBlocked)
        assertEquals("Mi app", decoded.label)
        assertFalse(decoded.inboundBlocked)
        assertFalse(decoded.outboundBlocked)
        // etiqueta vacía en formato nuevo (in|out|vacío)
        val vacia = FirewallRepository.decodeRule("com.otro|2002|0|1|0|1|")
        assertEquals("com.otro", vacia!!.pkg)
        assertTrue(vacia.mobileBlocked)
        // v1.4.0: in/out se descartan al leer; el resto se conserva
        assertFalse(vacia.inboundBlocked)
        assertFalse(vacia.outboundBlocked)
        assertEquals("", vacia.label)
    }

    // ===== v1.3.12: exclusión total del cortafuegos (bypass) ==============

    @Test
    fun `bypass - gana a todas las reglas y condiciones`() {
        // Servidor FTP excluido: aunque tenga el chip Salientes marcado, la
        // política global sea "bloquear todo" sin excepción, haya pantalla
        // apagada con bloqueo activo y hasta con el chip Entrantes marcado,
        // la app pasa siempre
        val reglas = mapOf(
            1001 to FirewallRepository.AppRule(
                1001, "com.ftp", "Servidor FTP",
                wifiBlocked = false, mobileBlocked = false,
                inboundBlocked = true, outboundBlocked = true,
                bypass = true
            )
        )
        // política "bloquear todo" sin excepción + pantalla apagada
        for (metered in listOf(false, true)) {
            assertFalse(
                FirewallRepository.isOutboundBlocked(
                    1001, metered = metered, screenOff = true,
                    screenOffBlocking = true, policyBlockAll = true, rules = reglas
                )
            )
        }
        // y los entrantes tampoco se bloquean (el bypass anula el chip)
        assertFalse(FirewallRepository.isInboundBlocked(1001, reglas))
        // una app NORMAL sin bypass sigue bloqueada con la misma política
        val normal = mapOf(
            2002 to FirewallRepository.AppRule(2002, "com.app", "App", wifiBlocked = false, mobileBlocked = false)
        )
        assertTrue(
            FirewallRepository.isOutboundBlocked(
                2002, metered = false, screenOff = true,
                screenOffBlocking = true, policyBlockAll = true, rules = normal
            )
        )
    }

    @Test
    fun `codificacion v3 - bypass e in-out se descartan al leer, resto intacto`() {
        val original = listOf(
            FirewallRepository.AppRule(
                1001, "com.ftp", "Servidor FTP",
                wifiBlocked = false, mobileBlocked = false,
                inboundBlocked = false, outboundBlocked = false,
                bypass = true
            ),
            FirewallRepository.AppRule(
                2002, "com.p2p", "P2P",
                wifiBlocked = true, mobileBlocked = false,
                inboundBlocked = true, outboundBlocked = true,
                bypass = false
            )
        )
        val decoded = FirewallRepository.decodeRules(
            FirewallRepository.encodeRules(original)
        )
        assertEquals(2, decoded.size)
        // v1.4.0: "Excluir" (bypass) y los chips Entrantes/Salientes ya no
        // existen; al leer una regla antigua esos campos salen en false y el
        // resto (wifi, datos, etiqueta) se conserva tal cual.
        val ftp = decoded[1001]!!
        assertFalse(ftp.bypass)
        assertFalse(ftp.wifiBlocked)
        assertEquals("Servidor FTP", ftp.label)
        val p2p = decoded[2002]!!
        assertFalse(p2p.bypass)
        assertTrue(p2p.wifiBlocked)
        assertFalse(p2p.inboundBlocked)
        assertFalse(p2p.outboundBlocked)
        // regla escrita por v1.3.9/1.3.10/1.3.11 (sin bypass) sigue valiendo
        val vieja = FirewallRepository.decodeRule("com.vieja|3003|0|1|0|1|App vieja")
        assertEquals("com.vieja", vieja!!.pkg)
        assertTrue(vieja.mobileBlocked)
        assertFalse(vieja.outboundBlocked)
        assertFalse(vieja.bypass)
        assertEquals("App vieja", vieja.label)
    }
}
