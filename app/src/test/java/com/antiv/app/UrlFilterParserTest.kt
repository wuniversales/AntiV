package com.antiv.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tests del parser y matcher de listas de filtros de la Protección activa
 * de URL (formato Adblock de oisd.nl y formato hosts).
 */
class UrlFilterParserTest {

    @Test
    fun `parse extrae dominios de formato adblock`() {
        val text = """
            ! título de la lista
            [Adblock Plus 2.0]
            ||ads.example.com^
            ||tracker.evil.net^${'$'}third-party
            ||solo.subdominio.org^*algo
        """.trimIndent()
        val result = com.antiv.app.data.urlfilter.UrlFilterParser.parse(text)
        assertEquals(
            setOf("ads.example.com", "tracker.evil.net", "solo.subdominio.org"),
            result.blocked
        )
        assertTrue(result.allowed.isEmpty())
    }

    @Test
    fun `parse separa excepciones y formato hosts`() {
        val text = """
            @@||safe.example.org^
            0.0.0.0 bad.hosts.net
            127.0.0.1 another.hosts.net
            # comentario
        """.trimIndent()
        val result = com.antiv.app.data.urlfilter.UrlFilterParser.parse(text)
        assertEquals(setOf("bad.hosts.net", "another.hosts.net"), result.blocked)
        assertEquals(setOf("safe.example.org"), result.allowed)
    }

    @Test
    fun `matches cubre dominio exacto y subdominios`() {
        val blocked = setOf("example.com", "nsfw.net")
        val matches = com.antiv.app.data.urlfilter.UrlFilterParser::matches
        assertTrue(matches("example.com", blocked))
        assertTrue(matches("ads.example.com", blocked))
        assertTrue(matches("deep.ads.example.com", blocked))
        assertFalse(matches("notexample.com", blocked))
        assertFalse(matches("example.org", blocked))
        // "nsfw.net" no bloquea subdominios de otros dominios que contienen "net"
        assertFalse(matches("porn.net.evil.com", blocked))
    }

    @Test
    fun `fileNameFor es estable por URL`() {
        val parser = com.antiv.app.data.urlfilter.UrlFilterParser
        val a = parser.fileNameFor("https://small.oisd.nl")
        val b = parser.fileNameFor("https://small.oisd.nl")
        assertEquals(a, b)
        assertTrue(a.startsWith("filter_") && a.endsWith(".txt"))
    }

    @Test
    fun `extractDomain limpia la entrada del usuario`() {
        val parser = com.antiv.app.data.urlfilter.UrlFilterParser
        assertEquals("ejemplo.com", parser.extractDomain("https://ejemplo.com/pagina"))
        assertEquals("ejemplo.com", parser.extractDomain("http://ejemplo.com:8080/x"))
        assertEquals("ejemplo.com", parser.extractDomain("  .ejemplo.com.  "))
        assertEquals("sub.ejemplo.com", parser.extractDomain("sub.ejemplo.com"))
        assertEquals(null, parser.extractDomain("sin-punto"))
        assertEquals(null, parser.extractDomain(""))
    }

    @Test
    fun `la cache plana se relee sin perder dominios fix v1_1_20`() {
        val text = """
            ! oisd
            ||ads.example.com^
            ||tracker.evil.net^
        """.trimIndent()
        val downloaded = com.antiv.app.data.urlfilter.UrlFilterParser.parse(text).blocked
        // el repositorio guarda un dominio por línea; releerlo con el parser
        // ABP devolvía vacío ("las listas llegaron vacías")
        val cacheFile = downloaded.sorted().joinToString("\n")
        assertEquals(
            downloaded,
            com.antiv.app.data.urlfilter.UrlFilterParser.parsePlainDomains(cacheFile)
        )
    }

    @Test
    fun `parse acepta hosts con comentario y alias y listas planas`() {
        val text = """
            0.0.0.0 con-comentario.example.com # rastreador
            127.0.0.1 con-alias.example.net alias.example.net
            plano.example.org
            palabra-suelta
        """.trimIndent()
        val result = com.antiv.app.data.urlfilter.UrlFilterParser.parse(text)
        assertEquals(
            setOf("con-comentario.example.com", "con-alias.example.net", "plano.example.org"),
            result.blocked
        )
    }

    @Test
    fun `extractDomain resuelve userinfo y rechaza etiquetas invalidas`() {
        val parser = com.antiv.app.data.urlfilter.UrlFilterParser
        // El host real va tras la '@': no debe blanquearse el dominio señuelo
        assertEquals("malo.example.com", parser.extractDomain("https://ejemplo.com@malo.example.com/x"))
        assertEquals("ejemplo.com", parser.extractDomain("ejemplo.com?pagina=1"))
        assertEquals(null, parser.extractDomain("a..b.com"))
        assertEquals(null, parser.extractDomain("-malo.com"))
        assertEquals(null, parser.extractDomain("malo-.com"))
    }

    @Test
    fun `las excepciones tienen su propio archivo de cache`() {
        val parser = com.antiv.app.data.urlfilter.UrlFilterParser
        val url = "https://small.oisd.nl"
        assertTrue(parser.allowFileNameFor(url).startsWith("allow_"))
        assertTrue(parser.allowFileNameFor(url) != parser.fileNameFor(url))
        // Ida y vuelta: las excepciones parseadas sobreviven al formato plano
        val result = parser.parse("@@||seguro.example.com^\n||malo.example.com^")
        assertEquals(
            result.allowed,
            parser.parsePlainDomains(result.allowed.sorted().joinToString("\n"))
        )
    }
}
