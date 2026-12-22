package com.antiv.app

import com.antiv.app.data.Cdiff
import com.antiv.app.data.CdiffException
import com.antiv.app.data.CvdArchive
import com.antiv.app.engine.CvdParser
import com.antiv.app.engine.SignatureIndex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.zip.GZIPOutputStream

/**
 * Actualizaciones incrementales .cdiff: aplicador puro, contenedor real
 * (cabecera ClamAV-Diff + gzip + firma), decisión incremental y
 * desempaquetar/reempaquetar el CVD. Todo lo dudoso debe lanzar
 * [CdiffException]/[com.antiv.app.data.CvdArchiveException] para que el
 * descargador caiga a la descarga completa.
 */
class CdiffTest {

    private fun tempDir(): File = Files.createTempDirectory("antiv-cdiff").toFile()

    private fun assertCdiffFails(block: () -> Unit) {
        try {
            block()
            fail("se esperaba CdiffException")
        } catch (expected: CdiffException) {
            // correcto: inconsistencia = fallback a descarga completa
        }
    }

    @Test
    fun `add del xchg sobre un bloque open-close`() {
        val dir = tempDir()
        File(dir, "daily.hdb").writeText(
            "aaaa:10:Win.Test.Uno\n" +
                "bbbb:20:Win.Test.Dos\n" +
                "cccc:30:Win.Test.Tres\n" +
                "dddd:40:Win.Test.Cuatro\n"
        )
        // DEL/XCHG desordenados a propósito: las líneas se refieren al
        // archivo original y los ADD van al final, tras los cambios
        Cdiff.applyScript(
            """
            # comentario
            OPEN daily.hdb
            ADD eeee:50:Win.Test.Cinco
            DEL 2 bbbb:20
            XCHG 4 dddd:40 dddd:41:Win.Test.CuatroBis
            ADD ffff:60:Win.Test.Seis
            CLOSE
            """.trimIndent(),
            dir
        )
        assertEquals(
            "aaaa:10:Win.Test.Uno\n" +
                "cccc:30:Win.Test.Tres\n" +
                "dddd:41:Win.Test.CuatroBis\n" +
                "eeee:50:Win.Test.Cinco\n" +
                "ffff:60:Win.Test.Seis\n",
            File(dir, "daily.hdb").readText()
        )
    }

    @Test
    fun `add crea el archivo si no existe y close vacio no`() {
        val dir = tempDir()
        Cdiff.applyScript(
            "OPEN daily.ign2\nADD Win.Test.Ignorada\nCLOSE\n" +
                "OPEN daily.ftm\nCLOSE\n",
            dir
        )
        assertEquals("Win.Test.Ignorada\n", File(dir, "daily.ign2").readText())
        assertFalse(File(dir, "daily.ftm").exists())
    }

    @Test
    fun `move traslada el rango al final de destino y unlink borra`() {
        val dir = tempDir()
        File(dir, "daily.ndb").writeText("uno\n dos\n".replace(" ", "") + "tres\ncuatro\ncinco\n")
        File(dir, "daily.ldb").writeText("previa\n")
        File(dir, "daily.info").writeText("info\n")
        Cdiff.applyScript(
            "MOVE daily.ndb daily.ldb 2 dos 4 cuatro\nUNLINK daily.info\n",
            dir
        )
        assertEquals("uno\ncinco\n", File(dir, "daily.ndb").readText())
        assertEquals("previa\ndos\ntres\ncuatro\n", File(dir, "daily.ldb").readText())
        assertFalse(File(dir, "daily.info").exists())
    }

    @Test
    fun `move de una sola linea crea destino`() {
        val dir = tempDir()
        File(dir, "daily.hdb").writeText("uno\ndos\n")
        Cdiff.applyScript("MOVE daily.hdb daily.hsb 2 dos 2 dos\n", dir)
        assertEquals("uno\n", File(dir, "daily.hdb").readText())
        assertEquals("dos\n", File(dir, "daily.hsb").readText())
    }

    @Test
    fun `prefijo erroneo en del xchg y move deja los archivos intactos`() {
        val dir = tempDir()
        val original = "aaaa:10:Uno\nbbbb:20:Dos\ncccc:30:Tres\n"
        File(dir, "daily.hdb").writeText(original)
        assertCdiffFails {
            Cdiff.applyScript("OPEN daily.hdb\nDEL 2 zzzz\nCLOSE\n", dir)
        }
        assertEquals(original, File(dir, "daily.hdb").readText())
        assertCdiffFails {
            Cdiff.applyScript("OPEN daily.hdb\nXCHG 1 zzzz nueva\nCLOSE\n", dir)
        }
        assertEquals(original, File(dir, "daily.hdb").readText())
        // MOVE con el prefijo final mal: ni origen ni destino se tocan
        File(dir, "daily.ldb").writeText("previa\n")
        assertCdiffFails {
            Cdiff.applyScript("MOVE daily.hdb daily.ldb 1 aaaa 2 zzzz\n", dir)
        }
        assertEquals(original, File(dir, "daily.hdb").readText())
        assertEquals("previa\n", File(dir, "daily.ldb").readText())
        assertCdiffFails {
            Cdiff.applyScript("MOVE daily.hdb daily.ldb 2 zzzz 3 cccc\n", dir)
        }
        assertEquals(original, File(dir, "daily.hdb").readText())
    }

    @Test
    fun `linea fuera de rango duplicados y comandos fuera de sitio fallan`() {
        val dir = tempDir()
        File(dir, "daily.hdb").writeText("uno\ndos\n")
        assertCdiffFails { Cdiff.applyScript("OPEN daily.hdb\nDEL 3 tres\nCLOSE\n", dir) }
        assertCdiffFails { Cdiff.applyScript("OPEN daily.hdb\nDEL 0 uno\nCLOSE\n", dir) }
        assertCdiffFails {
            Cdiff.applyScript("OPEN daily.hdb\nDEL 1 uno\nDEL 1 uno\nCLOSE\n", dir)
        }
        assertCdiffFails {
            Cdiff.applyScript("OPEN daily.hdb\nDEL 1 uno\nXCHG 1 uno nuevo\nCLOSE\n", dir)
        }
        assertCdiffFails { Cdiff.applyScript("MOVE daily.hdb daily.ldb 1 uno 9 nueve\n", dir) }
        assertCdiffFails { Cdiff.applyScript("ADD firma\n", dir) }
        assertCdiffFails { Cdiff.applyScript("CLOSE\n", dir) }
        assertCdiffFails { Cdiff.applyScript("OPEN daily.hdb\nADD firma\n", dir) }
        assertCdiffFails {
            Cdiff.applyScript("OPEN daily.hdb\nOPEN daily.ndb\nCLOSE\n", dir)
        }
        assertCdiffFails {
            Cdiff.applyScript("OPEN daily.hdb\nUNLINK daily.hdb\nCLOSE\n", dir)
        }
        assertCdiffFails { Cdiff.applyScript("UNLINK daily.noexiste\n", dir) }
        assertCdiffFails { Cdiff.applyScript("OPEN ../evil.hdb\nCLOSE\n", dir) }
        assertCdiffFails { Cdiff.applyScript("OPEN daily.hdb\nDEL 1\nCLOSE\n", dir) }
        assertCdiffFails { Cdiff.applyScript("INVENTADO algo\n", dir) }
        // Nada de lo anterior ha tocado el archivo
        assertEquals("uno\ndos\n", File(dir, "daily.hdb").readText())
    }

    /** Contenedor .cdiff real: cabecera + gzip del script + :firma. */
    private fun buildCdiff(version: Int, script: String): ByteArray {
        val scriptBytes = script.toByteArray(Charsets.ISO_8859_1)
        val gzip = ByteArrayOutputStream()
        GZIPOutputStream(gzip).use { it.write(scriptBytes) }
        val header = "ClamAV-Diff:$version:${scriptBytes.size}:"
            .toByteArray(Charsets.US_ASCII)
        return header + gzip.toByteArray() + ":ZmFrZS1zaWduYXR1cmU=".toByteArray(Charsets.US_ASCII)
    }

    @Test
    fun `contenedor cdiff real se aplica y el dudoso se rechaza`() {
        val dir = tempDir()
        File(dir, "daily.hdb").writeText("aaaa:10:Uno\n")
        val good = File(dir, "daily-101.cdiff")
        good.writeBytes(buildCdiff(101, "OPEN daily.hdb\nADD bbbb:20:Dos\nCLOSE\n"))
        Cdiff.applyContainer(good, dir, expectedVersion = 101)
        assertEquals("aaaa:10:Uno\nbbbb:20:Dos\n", File(dir, "daily.hdb").readText())

        // Versión distinta de la esperada
        assertCdiffFails { Cdiff.applyContainer(good, dir, expectedVersion = 102) }
        // Cero bytes: señal de descarga completa
        val empty = File(dir, "vacio.cdiff").apply { writeBytes(ByteArray(0)) }
        assertCdiffFails { Cdiff.applyContainer(empty, dir, expectedVersion = 101) }
        // Texto plano no es un cdiff servido por el espejo
        val plain = File(dir, "plano.cdiff").apply {
            writeText("OPEN daily.hdb\nCLOSE\n")
        }
        assertCdiffFails { Cdiff.applyContainer(plain, dir, expectedVersion = 101) }
        // Longitud declarada que no casa con el script
        val script = "OPEN daily.hdb\nCLOSE\n"
        val lying = buildCdiff(101, script).let { bytes ->
            val text = String(bytes, Charsets.ISO_8859_1)
                .replaceFirst("ClamAV-Diff:101:${script.length}:", "ClamAV-Diff:101:999:")
            text.toByteArray(Charsets.ISO_8859_1)
        }
        val lyingFile = File(dir, "mentiroso.cdiff").apply { writeBytes(lying) }
        assertCdiffFails { Cdiff.applyContainer(lyingFile, dir, expectedVersion = 101) }
        // Gzip corrupto (CRC): se toca un byte del cuerpo comprimido
        val corrupt = buildCdiff(101, "OPEN daily.hdb\nADD cccc:30:Tres\nCLOSE\n")
        corrupt[corrupt.size - 30] = (corrupt[corrupt.size - 30].toInt() xor 0xFF).toByte()
        val corruptFile = File(dir, "corrupto.cdiff").apply { writeBytes(corrupt) }
        assertCdiffFails { Cdiff.applyContainer(corruptFile, dir, expectedVersion = 101) }
        assertEquals("aaaa:10:Uno\nbbbb:20:Dos\n", File(dir, "daily.hdb").readText())
    }

    @Test
    fun `decision incremental solo con versiones conocidas y salto acotado`() {
        assertEquals(Cdiff.Plan.UpToDate, Cdiff.plan(100, 100))
        assertEquals(
            Cdiff.Plan.Incremental(listOf(101, 102, 103)),
            Cdiff.plan(100, 103)
        )
        assertTrue(Cdiff.plan(100, 131) is Cdiff.Plan.Full) // 31 > tope 30
        assertTrue(Cdiff.plan(100, 130) is Cdiff.Plan.Incremental)
        assertTrue(Cdiff.plan(100, 99) is Cdiff.Plan.Full)
        assertTrue(Cdiff.plan(null, 100) is Cdiff.Plan.Full)
        assertTrue(Cdiff.plan(100, null) is Cdiff.Plan.Full)
        assertTrue(Cdiff.plan(0, 100) is Cdiff.Plan.Full)
    }

    /** CVD oficial de mentira pero íntegro: cabecera 512 + gzip + tar. */
    private fun buildCvd(
        version: Int,
        entries: Map<String, String>,
        md5Override: String? = null
    ): ByteArray {
        val tar = ByteArrayOutputStream()
        for ((name, content) in entries) {
            val body = content.toByteArray(Charsets.ISO_8859_1)
            val header = ByteArray(512)
            val nameBytes = name.toByteArray(Charsets.US_ASCII)
            System.arraycopy(nameBytes, 0, header, 0, nameBytes.size)
            val sizeOctal = String.format("%011o", body.size).toByteArray(Charsets.US_ASCII)
            System.arraycopy(sizeOctal, 0, header, 124, sizeOctal.size)
            header[156] = '0'.code.toByte()
            // Checksum tar: campo a espacios durante la suma
            for (i in 148 until 156) header[i] = ' '.code.toByte()
            var sum = 0
            for (b in header) sum += b.toInt() and 0xFF
            val sumOctal = String.format("%06o", sum).toByteArray(Charsets.US_ASCII)
            System.arraycopy(sumOctal, 0, header, 148, sumOctal.size)
            header[154] = 0
            header[155] = ' '.code.toByte()
            tar.write(header)
            tar.write(body)
            tar.write(ByteArray(((body.size + 511) / 512) * 512 - body.size))
        }
        tar.write(ByteArray(1024))
        val gzip = ByteArrayOutputStream()
        GZIPOutputStream(gzip).use { it.write(tar.toByteArray()) }
        val body = gzip.toByteArray()
        val md5 = md5Override ?: MessageDigest.getInstance("MD5").digest(body)
            .joinToString("") { "%02x".format(it) }
        val line = "ClamAV-VDB:22 Dec 2026 00-00 +0000:$version:12345:90:$md5:fake-dsig:builder:123\n"
        val headerBlock = ByteArray(512) { ' '.code.toByte() }
        val lineBytes = line.toByteArray(Charsets.US_ASCII)
        System.arraycopy(lineBytes, 0, headerBlock, 0, lineBytes.size)
        return headerBlock + body
    }

    @Test
    fun `cvd se desempaqueta se parchea se reempaqueta y el parser lo acepta`() {
        val dir = tempDir()
        val eicarMd5 = "44d88612fea8a8f36de82e1278abb02f"
        val cvd = File(dir, "daily.cvd")
        cvd.writeBytes(
            buildCvd(
                version = 100,
                entries = mapOf(
                    "daily.hdb" to "$eicarMd5:68:Eicar-Test-Signature\n",
                    "daily.ndb" to "Win.Test.Uno-1:0:*:48656c6c6f20416e64726f6964\n"
                )
            )
        )
        assertEquals(100, CvdArchive.readHeader(cvd)?.version)

        val work = File(dir, "work").apply { mkdirs() }
        val header = CvdArchive.unpack(cvd, work)
        assertEquals(100, header.version)
        assertEquals(
            "$eicarMd5:68:Eicar-Test-Signature\n",
            File(work, "daily.hdb").readText()
        )

        // Dos cdiffs seguidos, como haría el descargador
        val cdiff101 = File(dir, "daily-101.cdiff").apply {
            writeBytes(
                buildCdiff(
                    101,
                    "OPEN daily.hdb\n" +
                        "ADD aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:10:Win.Test.Nueva\nCLOSE\n"
                )
            )
        }
        val cdiff102 = File(dir, "daily-102.cdiff").apply {
            writeBytes(
                buildCdiff(
                    102,
                    "OPEN daily.ndb\nDEL 1 Win.Test.Uno-1\n" +
                        "ADD Win.Test.Dos-2:0:*:deadbeefcafebabe0011\nCLOSE\n"
                )
            )
        }
        Cdiff.applyContainer(cdiff101, work, expectedVersion = 101)
        Cdiff.applyContainer(cdiff102, work, expectedVersion = 102)

        // Reempaquetar con la cabecera remota de la versión 102
        val remoteTemplate = CvdArchive.Header(
            date = "23 Dec 2026 00-00 +0000",
            version = 102,
            signatures = 12346,
            functionalityLevel = 90,
            md5 = "0".repeat(32),
            builder = "builder"
        )
        val staged = File(dir, "daily.cvd.new")
        CvdArchive.pack(work, staged, remoteTemplate, newVersion = 102)

        val packedHeader = CvdArchive.readHeader(staged)
        assertNotNull(packedHeader)
        assertEquals(102, packedHeader!!.version)
        assertEquals(12346L, packedHeader.signatures)
        // MD5 de cabecera = MD5 del cuerpo reempaquetado
        val bodyMd5 = MessageDigest.getInstance("MD5")
            .digest(staged.readBytes().copyOfRange(512, staged.length().toInt()))
            .joinToString("") { "%02x".format(it) }
        assertEquals(bodyMd5, packedHeader.md5)

        // El parser de la app lo acepta y ve las firmas parcheadas
        val builder = SignatureIndex.Builder()
        val info = CvdParser.parse(staged, "daily.cvd", builder)
        assertNotNull(info)
        assertEquals(3, info!!.signatures)
        val index = builder.build()
        assertEquals("Eicar-Test-Signature", index.md5[eicarMd5])
        assertEquals(
            "Win.Test.Nueva",
            index.md5["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        )
        assertEquals(listOf("Win.Test.Dos-2"), index.patterns.map { it.name })

        // Y se puede volver a desempaquetar para el siguiente incremental
        val work2 = File(dir, "work2").apply { mkdirs() }
        assertEquals(102, CvdArchive.unpack(staged, work2).version)
        assertTrue(File(work2, "daily.hdb").readText().contains("Win.Test.Nueva"))
    }

    @Test
    fun `cvd con md5 malo o entrada con ruta se rechaza al desempaquetar`() {
        val dir = tempDir()
        val badMd5 = File(dir, "daily.cvd").apply {
            writeBytes(
                buildCvd(
                    version = 100,
                    entries = mapOf("daily.hdb" to "aaaa:10:Uno\n"),
                    md5Override = "0".repeat(32)
                )
            )
        }
        val work = File(dir, "work").apply { mkdirs() }
        try {
            CvdArchive.unpack(badMd5, work)
            fail("se esperaba CvdArchiveException por MD5")
        } catch (expected: com.antiv.app.data.CvdArchiveException) {
            // correcto
        }

        val traversal = File(dir, "main.cvd").apply {
            writeBytes(
                buildCvd(
                    version = 63,
                    entries = mapOf("../evil.hdb" to "aaaa:10:Uno\n")
                )
            )
        }
        val work2 = File(dir, "work2").apply { mkdirs() }
        try {
            CvdArchive.unpack(traversal, work2)
            fail("se esperaba CvdArchiveException por ruta en el tar")
        } catch (expected: com.antiv.app.data.CvdArchiveException) {
            // correcto
        }
        assertFalse(File(dir, "evil.hdb").exists())
        assertNull(CvdArchive.readHeader(File(dir, "no-existe.cvd")))
    }
}
