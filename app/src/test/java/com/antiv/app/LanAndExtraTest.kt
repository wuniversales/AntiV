package com.antiv.app

import com.antiv.app.data.extra.Ed25519Verify
import com.antiv.app.data.extra.ExtraSources
import com.antiv.app.data.lan.LanShareLogic
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LanAndExtraTest {

    private fun entry(name: String, version: Int) = LanShareLogic.Entry(
        name, version, "01 Jan 2026", 1000, 12345, "a".repeat(64)
    )

    @Test
    fun `manifiesto LAN ida y vuelta y rechazo de nombres no permitidos`() {
        val manifest = LanShareLogic.Manifest(
            "TV salón", listOf(entry("main.cvd", 10), entry("daily.cvd", 20))
        )
        val parsed = LanShareLogic.decodeManifest(LanShareLogic.encodeManifest(manifest))
        assertNotNull(parsed)
        assertEquals(2, parsed!!.entries.size)
        // custom.cvd y rutas con traversal nunca se aceptan
        val evil = LanShareLogic.encodeManifest(manifest)
            .replace("main.cvd", "custom.cvd")
        assertNull(LanShareLogic.decodeManifest(evil))
        val traversal = LanShareLogic.encodeManifest(manifest)
            .replace("main.cvd", "../main.cvd")
        assertNull(LanShareLogic.decodeManifest(traversal))
        // duplicados y hash inválido
        val dup = LanShareLogic.encodeManifest(
            LanShareLogic.Manifest("x", listOf(entry("main.cvd", 1), entry("main.cvd", 2)))
        )
        assertNull(LanShareLogic.decodeManifest(dup))
    }

    @Test
    fun `anti retroceso solo versiones estrictamente mas nuevas`() {
        val installed = mapOf("main.cvd" to 10, "daily.cvd" to 20)
        val offered = listOf(
            entry("main.cvd", 10), entry("daily.cvd", 19)
        )
        assertTrue(
            LanShareLogic.selectNewer(
                LanShareLogic.Manifest("x", offered), installed
            ).isEmpty()
        )
        val newer = LanShareLogic.selectNewer(
            LanShareLogic.Manifest(
                "x", listOf(entry("main.cvd", 11), entry("daily.cvd", 20))
            ), installed
        )
        assertEquals(listOf("main.cvd"), newer.map { it.name })
        // sin base instalada se acepta cualquiera válida
        assertEquals(
            1, LanShareLogic.selectNewer(
                LanShareLogic.Manifest("x", listOf(entry("main.cvd", 1))), emptyMap()
            ).size
        )
    }

    @Test
    fun `SAS simetrico y ventana de emparejamiento con intentos y TTL`() {
        val a = LanShareLogic.pairingSas("aa".repeat(32), "bb".repeat(32), "nonce")
        val b = LanShareLogic.pairingSas("bb".repeat(32), "aa".repeat(32), "nonce")
        assertEquals(a, b)
        assertEquals(6, a.length)
        val window = LanShareLogic.PairingWindow()
        assertFalse(window.isOpen(1000L))
        window.open(1000L)
        assertTrue(window.isOpen(1000L))
        repeat(3) { window.registerAttempt(1000L) }
        assertFalse(window.isOpen(1000L))
        window.open(1000L)
        assertFalse(window.isOpen(1000L + 5 * 60_000L + 1))
    }

    @Test
    fun `parser Echap yaml y csv`() {
        val yaml = """
            - name: SpyApp
              names:
                - Spy
              type: stalkerware
              packages:
                - com.spy.app
              certificates:
                - ${"ab".repeat(20)}
              websites:
                - https://spy.example.com/path
        """.trimIndent()
        val fromYaml = ExtraSources.parseEchapYaml(yaml)
        assertEquals(3, fromYaml.size)
        assertTrue(fromYaml.any { it.kind == ExtraSources.Kind.PACKAGE })
        assertTrue(fromYaml.any { it.kind == ExtraSources.Kind.CERT_SHA1 })
        assertTrue(fromYaml.any { it.value == "spy.example.com" })

        val csv = "SHA256,Package Name,Certificate,Version,App\n" +
            "${"cd".repeat(32)},com.spy.app,${"ef".repeat(20)},1.0,SpyApp\n"
        val fromCsv = ExtraSources.parseEchapSamplesCsv(csv)
        assertEquals(3, fromCsv.size)
        assertTrue(fromCsv.all { it.source == ExtraSources.Source.ECHAP })
    }

    @Test
    fun `parser Amnesty indice y STIX`() {
        val index = """
            - name: Test
              type: github
              owner: AmnestyTech
              repo: investigations
              branch: master
              path: 2024-01-01_test/test.stix2
        """.trimIndent()
        val refs = ExtraSources.parseAmnestyIndex(index)
        assertEquals(1, refs.size)
        assertTrue(refs[0].rawUrl.startsWith("https://raw.githubusercontent.com/"))
        val stix = """{"pattern":"[domain-name:value = 'evil.example.org']",
            "pattern2":"[app:id = 'com.evil.app']",
            "pattern3":"[file:hashes.sha256 = '${"12".repeat(32)}']"}"""
        val indicators = ExtraSources.parseAmnestyStix(stix, "Test")
        assertEquals(3, indicators.size)
    }

    @Test
    fun `parsers iRepair y ESET con procedencia`() {
        val hashes = """{"version":20261222,"hashes":{"${"34".repeat(32)}":["Trojan.Test","x"]}}"""
        val parsedHashes = ExtraSources.parseIrepairHashes(hashes)
        assertEquals(1, parsedHashes.size)
        assertEquals(20261222, ExtraSources.irepairVersion(hashes))
        assertTrue(parsedHashes[0].signatureName.contains("iRepair"))
        val signatures = """{"com.bad.app":{"name":"BadApp","risk":"high"}}"""
        assertEquals(1, ExtraSources.parseIrepairSignatures(signatures).size)
        val eset = ExtraSources.parseEsetSamples(
            "${"56".repeat(16)}\nno-es-hash\n${"78".repeat(32)}\n", "research"
        )
        assertEquals(2, eset.size)
        assertTrue(eset.all { it.source == ExtraSources.Source.ESET })
    }

    @Test
    fun `mezcla deduplica conservando primera procedencia`() {
        val hash = "90".repeat(32)
        val echap = listOf(
            ExtraSources.Indicator(
                ExtraSources.Kind.SHA256, hash, "Spy", ExtraSources.Source.ECHAP
            )
        )
        val eset = listOf(
            ExtraSources.Indicator(
                ExtraSources.Kind.SHA256, hash, "Other", ExtraSources.Source.ESET
            ),
            ExtraSources.Indicator(
                ExtraSources.Kind.PACKAGE, "com.bad.app", "Bad", ExtraSources.Source.ESET
            )
        )
        val merged = ExtraSources.merge(listOf(echap, eset))
        assertEquals(2, merged.size)
        assertEquals(ExtraSources.Source.ECHAP, merged[0].source)
        // ida y vuelta del formato en disco
        val decoded = ExtraSources.decode(
            ExtraSources.encode(merged), ExtraSources.Source.ECHAP
        )
        assertEquals(merged.size, decoded.size)
    }

    @Test
    fun `Ed25519 vector RFC 8032 y rechazo de firma alterada`() {
        fun hex(text: String): ByteArray =
            text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        // RFC 8032 TEST 1: mensaje vacío
        val publicKey = hex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        val signature = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        assertTrue(Ed25519Verify.verify(publicKey, ByteArray(0), signature))
        val tampered = signature.copyOf()
        tampered[10] = (tampered[10].toInt() xor 1).toByte()
        assertFalse(Ed25519Verify.verify(publicKey, ByteArray(0), tampered))
        assertFalse(Ed25519Verify.verify(publicKey, byteArrayOf(1), signature))
    }
}
