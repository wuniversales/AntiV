package com.antiv.app

import com.antiv.app.engine.ApkAnalyzer
import com.antiv.app.engine.SignatureIndex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Ronda 2: presupuesto real anti-zip-bomb, errores que no salen «limpio»,
 *  META-INF escaneado salvo metadatos de firma, patrones deduplicados. */
class Round2Test {

    private val patternHex = "deadbeefcafebabe00112233"
    private val patternBytes = byteArrayOf(
        0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte(),
        0xca.toByte(), 0xfe.toByte(), 0xba.toByte(), 0xbe.toByte(),
        0x00, 0x11, 0x22, 0x33
    )

    private fun indexWithPattern(): SignatureIndex {
        val b = SignatureIndex.Builder()
        b.addPattern("Andr.Test.Ronda2-1", patternHex)
        return b.build()
    }

    private fun zipFile(entries: List<Pair<String, ByteArray>>): File {
        val f = File.createTempFile("antiv-round2", ".apk")
        ZipOutputStream(f.outputStream()).use { zip ->
            for ((name, data) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(data)
                zip.closeEntry()
            }
        }
        f.deleteOnExit()
        return f
    }

    @Test
    fun `el presupuesto corta por bytes reales descomprimidos`() {
        // Entrada de 1 MB de ceros con el patrón al principio y presupuesto
        // de 10 KB: debe cortar con budget-exceeded (antes se procesaba
        // entera porque el presupuesto solo se miraba entre entradas)
        val data = patternBytes + ByteArray(1024 * 1024)
        val apk = zipFile(listOf("classes.dex" to data))
        val hits = ArrayList<String>()
        val outcome = ApkAnalyzer(indexWithPattern())
            .scanApk(apk.absolutePath, maxUncompressedBytes = 10_000) { hits += it.signature }
        assertEquals("budget-exceeded", outcome.error)
    }

    @Test
    fun `meta-inf se escanea salvo metadatos de firma`() {
        val apk = zipFile(
            listOf(
                "META-INF/services/payload.bin" to patternBytes,
                "META-INF/CERT.SF" to patternBytes
            )
        )
        val hits = ArrayList<String>()
        ApkAnalyzer(indexWithPattern()).scanApk(apk.absolutePath) { hits += it.signature }
        // Una sola detección (deduplicada) y viene de la entrada no-firma
        assertEquals(listOf("Andr.Test.Ronda2-1"), hits)
    }

    @Test
    fun `entrada ilegible propaga error y no sale limpia`() {
        val data = patternBytes + ByteArray(8192) { (it % 251).toByte() }
        val f = zipFile(listOf("classes.dex" to data))
        val bytes = f.readBytes()
        // Corromper los datos deflate tras la cabecera local: ZipFile abre,
        // pero leer la entrada lanza; el error debe propagarse
        val nameAt = String(bytes, Charsets.ISO_8859_1).indexOf("classes.dex")
        val dataAt = nameAt + "classes.dex".length
        for (i in dataAt until minOf(dataAt + 64, bytes.size)) bytes[i] = 0xFF.toByte()
        f.writeBytes(bytes)
        val hits = ArrayList<String>()
        val outcome = ApkAnalyzer(indexWithPattern()).scanApk(f.absolutePath) { hits += it.signature }
        assertTrue(
            outcome.error?.startsWith("entry-unreadable") == true ||
                outcome.error?.startsWith("zip-invalid") == true
        )
    }

    @Test
    fun `patrones duplicados no ocupan dos huecos`() {
        val b = SignatureIndex.Builder(SignatureIndex.LoadLimits(maxPatterns = 2))
        b.addPattern("Win.Test.A-1", patternHex)
        b.addPattern("Andr.Test.A-1", patternHex) // mismos bytes, nombre útil
        b.addPattern("Andr.Test.B-1", "1111111111111111")
        val patterns = b.build().patterns
        assertEquals(2, patterns.size)
        assertEquals("Andr.Test.A-1", patterns[0].name)
    }

    @Test
    fun `relevancia por tokens sin falsos android`() {
        assertEquals(3, SignatureIndex.relevance("Trojan.AndroidOS.Agent-1"))
        assertTrue(SignatureIndex.relevance("Andromeda.Trojan-1") != 3)
        assertTrue(SignatureIndex.relevance("Win.Latest.Description-1") == 0)
    }

    @Test
    fun `ignoradas no ocupan tope`() {
        val b = SignatureIndex.Builder(SignatureIndex.LoadLimits(maxMd5 = 1))
        b.ignored += "Win.Trojan.Ignorada-1"
        b.addHash("Win.Trojan.Ignorada-1", "%032x".format(7))
        b.addHash("Andr.Trojan.Util-1", "%032x".format(8))
        assertEquals(1, b.build().md5.size)
        assertEquals("Andr.Trojan.Util-1", b.build().md5.values.first())
    }
}
