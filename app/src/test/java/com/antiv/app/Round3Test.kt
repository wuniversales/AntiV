package com.antiv.app

import com.antiv.app.data.DatabaseFiles
import com.antiv.app.engine.CvdParser
import com.antiv.app.engine.DnsValidation
import com.antiv.app.engine.ShareCopy
import com.antiv.app.engine.SignatureIndex
import com.antiv.app.service.PolicyRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.zip.GZIPOutputStream

/** RONDA 3: bases transaccionales, DNS validado, compartir con topes. */
class Round3Test {

    private fun tempDir(): File = Files.createTempDirectory("antiv-r3").toFile()

    @Test
    fun `metadatos part solo reanudan la misma url`() {
        val meta = DatabaseFiles.PartMetadata("https://a/main.cvd", "\"etag\"", null, 1000)
        assertEquals(meta, DatabaseFiles.PartMetadata.decode(meta.encode()))
        assertTrue(DatabaseFiles.canResume(meta, "https://a/main.cvd", 500))
        assertFalse(DatabaseFiles.canResume(meta, "https://b/main.cvd", 500))
        assertFalse(DatabaseFiles.canResume(meta, "https://a/main.cvd", 1000))
        assertFalse(DatabaseFiles.canResume(null, "https://a/main.cvd", 500))
        assertEquals("\"etag\"", DatabaseFiles.ifRangeValue(meta))
    }

    @Test
    fun `if-modified-since nunca en el futuro`() {
        val now = 1_700_000_000_000L
        assertNull(DatabaseFiles.ifModifiedSince(now + 60_000, now))
        assertNull(DatabaseFiles.ifModifiedSince(0, now))
        assertNotNull(DatabaseFiles.ifModifiedSince(now - 60_000, now))
    }

    @Test
    fun `commit y rollback de bases`() {
        val dir = tempDir()
        File(dir, "main.cvd").writeText("vieja-main")
        File(dir, "daily.cvd").writeText("vieja-daily")
        DatabaseFiles.stagingFile(dir, "main.cvd").writeText("nueva-main")
        DatabaseFiles.stagingFile(dir, "daily.cvd").writeText("nueva-daily")
        assertTrue(DatabaseFiles.commitStaged(dir, listOf("main.cvd", "daily.cvd")))
        assertEquals("nueva-main", File(dir, "main.cvd").readText())
        assertTrue(DatabaseFiles.hasBackups(dir, listOf("main.cvd")))
        DatabaseFiles.restoreBackups(dir, listOf("main.cvd", "daily.cvd"))
        assertEquals("vieja-main", File(dir, "main.cvd").readText())
        assertEquals("vieja-daily", File(dir, "daily.cvd").readText())
        assertFalse(DatabaseFiles.hasBackups(dir, listOf("main.cvd", "daily.cvd")))
    }

    @Test
    fun `validacion countOnly no carga firmas`() {
        val dir = tempDir()
        val f = File(dir, "daily.cvd")
        // gzip con firmas planas .hdb dentro de un tar mínimo no: texto
        // plano con extensión de firmas mediante nombre custom.hdb
        val plain = File(dir, "custom.hdb")
        plain.writeText(
            "44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature\n" +
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:10:Win.Test.Uno\n"
        )
        val builder = SignatureIndex.Builder(SignatureIndex.LoadLimits(0, 0, 0, 0))
        builder.countOnly = true
        val info = CvdParser.parse(plain, "custom.hdb", builder)
        assertEquals(2, info?.signatures)
        assertEquals(0, builder.currentSize)
        assertFalse(f.exists())
    }

    @Test
    fun `gzip truncado no parsea como valido`() {
        val dir = tempDir()
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(ByteArray(4096) { 65 }) }
        val bytes = out.toByteArray()
        val f = File(dir, "daily.cvd")
        f.writeBytes(bytes.copyOf(bytes.size / 2))
        val builder = SignatureIndex.Builder()
        builder.countOnly = true
        assertNull(CvdParser.parse(f, "daily.cvd", builder))
    }

    @Test
    fun `copia compartida con tope borra el parcial`() {
        val dir = tempDir()
        val dest = File(dir, "x.bin")
        val copied = ShareCopy.copyLimited(
            ByteArrayInputStream(ByteArray(10_000)), dest, maxBytes = 1_000
        )
        assertEquals(-1L, copied)
        assertFalse(dest.exists())
        val ok = ShareCopy.copyLimited(
            ByteArrayInputStream(ByteArray(500)), dest, maxBytes = 1_000
        )
        assertEquals(500L, ok)
        assertEquals(500L, dest.length())
    }

    private fun dnsQuery(id: Int, domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(id shr 8); out.write(id and 0xFF)
        out.write(byteArrayOf(0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(byteArrayOf(0, 0, 1, 0, 1))
        return out.toByteArray()
    }

    @Test
    fun `dns respuesta debe casar id y pregunta`() {
        val query = dnsQuery(0x1234, "example.com")
        assertTrue(DnsValidation.isWellFormedQuery(query))
        val response = query.copyOf()
        response[2] = (response[2].toInt() or 0x80).toByte()
        assertTrue(DnsValidation.isMatchingResponse(query, response))
        val wrongId = response.copyOf(); wrongId[1] = 0x99.toByte()
        assertFalse(DnsValidation.isMatchingResponse(query, wrongId))
        val other = dnsQuery(0x1234, "malo.example")
        other[2] = (other[2].toInt() or 0x80).toByte()
        assertFalse(DnsValidation.isMatchingResponse(query, other))
        assertFalse(DnsValidation.isWellFormedQuery(byteArrayOf(1, 2, 3)))
        assertFalse(DnsValidation.isWellFormedQuery(response))
    }

    @Test
    fun `registro de politicas ida y vuelta`() {
        val dir = tempDir()
        val entry = PolicyRegistry.Entry("connmgr", pkgs = setOf("com.ejemplo.app"))
        PolicyRegistry.save(dir, entry)
        assertEquals(entry, PolicyRegistry.load(dir))
        PolicyRegistry.clear(dir)
        assertNull(PolicyRegistry.load(dir))
        assertNull(PolicyRegistry.decode("otro\n1\ncom.ejemplo.app"))
    }
}
