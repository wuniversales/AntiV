package com.antiv.app

import com.antiv.app.engine.ApkAnalyzer
import com.antiv.app.engine.CvdParser
import com.antiv.app.engine.PatternMatcher
import com.antiv.app.engine.SignatureIndex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Cobertura de firmas: priorización al recortar las bases por memoria,
 * conteo honesto (cargadas frente a leídas) y escaneo de patrones por
 * bloques en entradas ZIP grandes.
 */
class SignatureCoverageTest {

    private fun md5(n: Int): String = "%032x".format(n + 1)

    @Test
    fun `relevancia clasifica android genericas y de otro sistema`() {
        assertEquals(3, SignatureIndex.relevance("Andr.Trojan.Agent-1"))
        assertEquals(3, SignatureIndex.relevance("Trojan.Android.SmsSend-1"))
        assertEquals(3, SignatureIndex.relevance("PUA.Andr.Adware-1"))
        assertEquals(2, SignatureIndex.relevance("Java.Trojan.Adwind-1"))
        assertEquals(2, SignatureIndex.relevance("Trojan.Generic-1"))
        assertEquals(2, SignatureIndex.relevance("Unix.Trojan.Mirai-1"))
        assertEquals(0, SignatureIndex.relevance("Win.Trojan.VB-1"))
        assertEquals(0, SignatureIndex.relevance("Trojan.Win32.Agent-1"))
        assertEquals(0, SignatureIndex.relevance("PUA.Win.Packer-1"))
        assertEquals(0, SignatureIndex.relevance("MSIL.Trojan-1"))
        assertEquals(0, SignatureIndex.relevance("OSX.Trojan-1"))
    }

    @Test
    fun `con el tope lleno una firma android expulsa a la win mas antigua`() {
        val builder = SignatureIndex.Builder(SignatureIndex.LoadLimits(maxMd5 = 3))
        builder.addHash("Win.Trojan.A-1", md5(1))
        builder.addHash("Win.Trojan.B-1", md5(2))
        builder.addHash("Win.Trojan.C-1", md5(3))
        builder.addHash("Andr.Trojan.D-1", md5(4))
        builder.addHash("Java.Trojan.E-1", md5(5))
        val index = builder.build()
        // Mismo techo de memoria (3), pero la cobertura útil gana
        assertEquals(3, index.md5.size)
        assertFalse(index.md5.containsKey(md5(1)))
        assertFalse(index.md5.containsKey(md5(2)))
        assertEquals("Win.Trojan.C-1", index.md5[md5(3)])
        assertEquals("Andr.Trojan.D-1", index.md5[md5(4)])
        assertEquals("Java.Trojan.E-1", index.md5[md5(5)])
        assertEquals(5, builder.seenSignatures)
    }

    @Test
    fun `una firma win no desplaza a una android y el margen extra sigue`() {
        val builder = SignatureIndex.Builder(SignatureIndex.LoadLimits(maxMd5 = 1))
        builder.addHash("Andr.Trojan.A-1", md5(1))
        builder.addHash("Win.Trojan.B-1", md5(2))
        assertEquals(1, builder.build().md5.size)
        // Sin nada expulsable, Android aún puede usar el margen extra
        builder.addHash("Andr.Trojan.C-1", md5(3))
        val index = builder.build()
        assertEquals(2, index.md5.size)
        assertEquals("Andr.Trojan.C-1", index.md5[md5(3)])
    }

    @Test
    fun `patron android expulsa a un patron win con el tope lleno`() {
        val builder = SignatureIndex.Builder(SignatureIndex.LoadLimits(maxPatterns = 2))
        builder.addPattern("Win.Test.A-1", "1111111111111111")
        builder.addPattern("Win.Test.B-1", "2222222222222222")
        builder.addPattern("Andr.Test.C-1", "3333333333333333")
        val names = builder.build().patterns.map { it.name }
        assertEquals(2, names.size)
        assertTrue("Andr.Test.C-1" in names)
        assertTrue("Win.Test.B-1" in names)
    }

    @Test
    fun `mismo hash con nombre android sustituye al nombre win`() {
        val builder = SignatureIndex.Builder()
        builder.addHash("Win.Trojan.A-1", md5(1))
        builder.addHash("Andr.Trojan.A-1", md5(1))
        val index = builder.build()
        assertEquals(1, index.md5.size)
        assertEquals("Andr.Trojan.A-1", index.md5[md5(1)])
    }

    @Test
    fun `conteo leidas frente a cargadas tras los topes`() {
        val builder = SignatureIndex.Builder(SignatureIndex.LoadLimits(maxMd5 = 2))
        val content = listOf(
            "${md5(1)}:10:Win.Trojan.A-1",
            "${md5(2)}:10:Win.Trojan.B-1",
            "${md5(3)}:10:Andr.Trojan.C-1",
            "${md5(4)}:10:Win.Trojan.D-1"
        ).joinToString("\n")
        val seen = CvdParser.parseText("main.hdb", content, builder)
        assertEquals(4, seen)
        assertEquals(4, builder.seenSignatures)
        // Cargadas: 2 (la Android expulsó a una Win; la última Win no entró)
        assertEquals(2, builder.currentSize)
        assertEquals(2, builder.build().size)
    }

    @Test
    fun `scanStream detecta un patron a caballo entre bloques`() {
        val builder = SignatureIndex.Builder()
        builder.addPattern("Andr.Test.Borde-1", "deadbeefcafebabe00112233")
        val patterns = builder.build().patterns
        val pattern = byteArrayOf(
            0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte(),
            0xca.toByte(), 0xfe.toByte(), 0xba.toByte(), 0xbe.toByte(),
            0x00, 0x11, 0x22, 0x33
        )
        val data = ByteArray(3000)
        System.arraycopy(pattern, 0, data, 1024 - 5, pattern.size)
        val hits = ArrayList<String>()
        var bytesSeen = 0L
        val completed = PatternMatcher.scanStream(
            ByteArrayInputStream(data), patterns, blockBytes = 1024,
            onBytes = { _, n -> bytesSeen += n }
        ) { hits.add(it) }
        assertTrue(completed)
        assertEquals(3000L, bytesSeen)
        assertEquals(listOf("Andr.Test.Borde-1"), hits.distinct())
    }

    @Test
    fun `entrada zip mayor de 32 MB recibe escaneo de patrones`() {
        val builder = SignatureIndex.Builder()
        builder.addPattern("Andr.Test.Grande-1", "deadbeefcafebabe00112233")
        val index = builder.build()
        val pattern = byteArrayOf(
            0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte(),
            0xca.toByte(), 0xfe.toByte(), 0xba.toByte(), 0xbe.toByte(),
            0x00, 0x11, 0x22, 0x33
        )
        val apk = File.createTempFile("grande", ".apk")
        try {
            ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("classes.dex"))
                val zeros = ByteArray(1024 * 1024)
                repeat(33) { zip.write(zeros) } // 33 MB descomprimidos
                zip.write(pattern) // patrón al final, tras el antiguo tope
                zip.closeEntry()
            }
            val hits = ArrayList<String>()
            val outcome = ApkAnalyzer(index).scanApk(apk.absolutePath) { hits.add(it.signature) }
            assertEquals(null, outcome.error)
            assertEquals(listOf("Andr.Test.Grande-1"), hits)
        } finally {
            apk.delete()
        }
    }
}
