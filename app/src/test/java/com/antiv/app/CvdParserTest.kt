package com.antiv.app

import com.antiv.app.engine.CvdParser
import com.antiv.app.engine.FileScanner
import com.antiv.app.engine.SignatureIndex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPOutputStream

/**
 * Pruebas del parser de firmas ClamAV.
 *
 * v1.3.1: los formatos se verificaron contra main.cvd/daily.cvd REALES de
 * database.clamav.net. El parser antiguo asumía "nombre:...:hash" (invertía
 * el orden) y en .ndb tomaba el campo OFFSET como firma hexadecimal →
 * "patrones" de 1-3 bytes que coincidían en cualquier APK (falsos positivos
 * masivos y detecciones repetidas). Estos tests fijan el formato real.
 */
class CvdParserTest {

    private val eicarMd5 = "44d88612fea8a8f36de82e1278abb02f"
    private val eicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    private val eicarBody =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"

    @Test
    fun `parsea hdb con el formato real hash-size-nombre`() {
        val builder = SignatureIndex.Builder()
        // Líneas REALES de main.cvd / daily.cvd (hash primero)
        val content = """
            $eicarMd5:68:Eicar-Test-Signature
            03de6c57e2c81beb92903c43908229d37e0a71e5:456:Worm.Android.Demo
            ba78bf6f8a95cd0e4d0f0d0b6b3d9f0f2f4e8b3a1f0d5c6b7a8e9f0d1c2b3a4b:789:Ransom.Android.Big
        """.trimIndent()
        val count = CvdParser.parseText("main.hdb", content, builder)
        val index = builder.build()

        assertEquals(3, count)
        assertEquals("Eicar-Test-Signature", index.md5[eicarMd5])
        assertEquals("Worm.Android.Demo", index.sha1["03de6c57e2c81beb92903c43908229d37e0a71e5"])
        assertEquals(
            "Ransom.Android.Big",
            index.sha256["ba78bf6f8a95cd0e4d0f0d0b6b3d9f0f2f4e8b3a1f0d5c6b7a8e9f0d1c2b3a4b"]
        )
    }

    @Test
    fun `parsea mdb con el formato real size-hash-nombre`() {
        val builder = SignatureIndex.Builder()
        // Línea REAL de main.mdb
        val count = CvdParser.parseText(
            "main.mdb",
            "45056:3ea7d00dedd30bcdf46191358c36ffa4:Win.Trojan.VB-1770",
            builder
        )
        assertEquals(1, count)
        assertEquals(
            "Win.Trojan.VB-1770",
            builder.build().md5["3ea7d00dedd30bcdf46191358c36ffa4"]
        )
    }

    @Test
    fun `ndb real target 0 con hex largo entra y firmas PE y offsets no`() {
        val builder = SignatureIndex.Builder()
        val content = """
            Win.Test.AnySig-1:0:*:48656c6c6f20416e64726f6964
            Win.Trojan.Mybot-5231:1:129701:3151f55a29e063e6a16a0b0ea66a5bde63e151de235d6a2365457a5d68e0235ddea6446a6969697e8814de7dff6a01a93e2
            Win.Test.OffsetSig-2:0:25165824:48656c6c6f20416e64726f6964
            Win.Test.Short-3:0:*:41424344
            Java.Trojan.Adwind-0-6015334-0:12:*:6a6176612f6c616e672f436c6173734c6f61646572*6a6176612f6c616e672f7
        """.trimIndent()
        CvdParser.parseText("main.ndb", content, builder)
        val index = builder.build()

        // SOLO las firmas de target 0 con hex real (≥ 8 bytes) entran. Las
        // líneas Win.Trojan.Mybot-5231 (target 1 = PE) y Java.Trojan.Adwind
        // (target 12 = Java, con comodín *) se ignoran; el OFFSET 25165824
        // ya no se convierte en un "patrón" de bytes arbitrarios (aunque la
        // firma AnySig y la OffsetSig comparten el mismo hex real)
        // RONDA 2: la de offset concreto ya no entra (antes se cargaba
        // como «en cualquier posición») y los bytes duplicados se deduplican
        assertEquals(1, index.patterns.size)
        assertEquals("Win.Test.AnySig-1", index.patterns[0].name)
        assertTrue(index.patterns[0].bytes.contentEquals("Hello Android".toByteArray(Charsets.US_ASCII)))
    }

    @Test
    fun `addPattern exige un minimo de 8 bytes por firma`() {
        val builder = SignatureIndex.Builder()
        builder.addPattern("Too.Short-1", "41424344") // 2 bytes
        builder.addPattern("Ok.Test-2", "deadbeefcafebabe") // 8 bytes
        val index = builder.build()
        assertEquals(1, index.patterns.size)
        assertEquals("Ok.Test-2", index.patterns[0].name)
    }

    @Test
    fun `scanBytes con el archivo EICAR real detecta por hash del archivo`() {
        val builder = SignatureIndex.Builder()
        // Línea REAL de main.hdb: hash:size:nombre
        CvdParser.parseText("main.hdb", "$eicarMd5:68:Eicar-Test-Signature", builder)
        val index = builder.build()
        val outcome = FileScanner.scanBytes(
            "eicar.com",
            eicarBody.toByteArray(Charsets.US_ASCII),
            index
        )
        assertEquals(listOf("Eicar-Test-Signature"), outcome.signatures)
        assertEquals(eicarSha256, outcome.sha256)
    }

    @Test
    fun `un patron que coincide varias veces reporta una sola deteccion`() {
        val builder = SignatureIndex.Builder()
        CvdParser.parseText(
            "main.ndb",
            "Win.Test.Repeat-1:0:*:deadbeefcafebabe\nWin.Test.Other-2:0:*:1234567890abcdef",
            builder
        )
        val index = builder.build()
        // bytes que contienen el patrón 1 DOS veces y el patrón 2 una vez
        // (los patrones son bytes, no el texto hexadecimal)
        val p1 = byteArrayOf(
            0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte(),
            0xca.toByte(), 0xfe.toByte(), 0xba.toByte(), 0xbe.toByte()
        )
        val p2 = byteArrayOf(
            0x12, 0x34, 0x56, 0x78, 0x90.toByte(), 0xab.toByte(), 0xcd.toByte(), 0xef.toByte()
        )
        val file = ByteArray(200) + p1 + ByteArray(50) + p2 + ByteArray(50) + p1 + ByteArray(30)
        val outcome = FileScanner.scanBytes("test.bin", file, index)
        // UNA detección por firma única, sin repeticiones
        assertEquals(listOf("Win.Test.Repeat-1", "Win.Test.Other-2"), outcome.signatures)
    }

    /** Construye un .cvd real en memoria: gzip + tar (cabecera 512 + cuerpo + bloques cero). */
    private fun buildFakeCvd(entryName: String, content: String): ByteArray {
        val tar = ByteArrayOutputStream()
        val header = ByteArray(512)
        val nameBytes = entryName.toByteArray(Charsets.US_ASCII)
        System.arraycopy(nameBytes, 0, header, 0, nameBytes.size)
        val body = content.toByteArray(Charsets.ISO_8859_1)
        val sizeOctal = String.format("%011o", body.size).toByteArray(Charsets.US_ASCII)
        System.arraycopy(sizeOctal, 0, header, 124, sizeOctal.size) // 12 bytes con NUL final
        tar.write(header)
        tar.write(body)
        tar.write(ByteArray(((body.size + 511) / 512) * 512 - body.size))
        tar.write(ByteArray(1024)) // bloques cero de fin
        val gzip = ByteArrayOutputStream()
        GZIPOutputStream(gzip).use { it.write(tar.toByteArray()) }
        return gzip.toByteArray()
    }

    /**
     * Variante oficial: bloque de cabecera de 512 bytes ("ClamAV-VDB:..." +
     * relleno de espacios, como en database.clamav.net) y el gzip a partir del
     * offset 512 exacto.
     */
    private fun buildFakeCvdWithHeader(entryName: String, content: String): ByteArray {
        val gzip = buildFakeCvd(entryName, content)
        val header = ByteArray(512)
        val line = "ClamAV-VDB:16 Dec 2025 23-18 +0000:63:3287027:90:9c353a6b\n"
            .toByteArray(Charsets.US_ASCII)
        System.arraycopy(line, 0, header, 0, line.size)
        java.util.Arrays.fill(header, line.size, header.size, ' '.code.toByte())
        return header + gzip
    }

    @Test
    fun `parsea el formato oficial cvd con cabecera ClamAV-VDB`() {
        val builder = SignatureIndex.Builder()
        val file = File.createTempFile("main", ".cvd").apply {
            writeBytes(
                buildFakeCvdWithHeader(
                    "daily.hdb",
                    "$eicarMd5:68:Eicar-Test-Signature\n"
                )
            )
        }
        try {
            val info = CvdParser.parse(file, "daily.cvd", builder)
            assertNotNull(info)
            assertEquals(1, info!!.signatures)
            assertEquals("Eicar-Test-Signature", builder.build().md5[eicarMd5])
        } finally {
            file.delete()
        }
    }

    @Test
    fun `rechaza contenido que no es base ClamAV`() {
        val builder = SignatureIndex.Builder()
        val file = File.createTempFile("main", ".cvd").apply {
            writeBytes("<html><body>Forbidden</body></html>".toByteArray())
        }
        try {
            val info = CvdParser.parse(file, "daily.cvd", builder)
            // Una página HTML de error no aporta firmas (info puede ser null
            // o con 0 firmas; el índice construido queda vacío)
            val index = builder.build()
            assertTrue(info == null || index.isEmpty)
        } finally {
            file.delete()
        }
    }

    @Test
    fun `parse streaming lee un cvd gzip con tar interno sin cargarlo en memoria`() {
        val content = "$eicarMd5:68:Eicar-Test-Signature\n"
        val cvd = buildFakeCvd("daily.hdb", content)
        val tmp = File.createTempFile("daily", ".cvd")
        tmp.writeBytes(cvd)
        try {
            val builder = SignatureIndex.Builder()
            val info = CvdParser.parse(tmp, "daily.cvd", builder)
            assertNotNull(info)
            assertEquals(1, info!!.signatures)
            assertEquals("Eicar-Test-Signature", builder.build().md5[eicarMd5])
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun `parse streaming salta entradas no relevantes y sigue alineado`() {
        val noise = "esto-no-es-una-base ".repeat(30)
        val signature = "03de6c57e2c81beb92903c43908229d37e0a71e5:456:Worm.Android.Stream\n"
        val tar = ByteArrayOutputStream()
        fun appendEntry(name: String, body: ByteArray) {
            val header = ByteArray(512)
            val nameBytes = name.toByteArray(Charsets.US_ASCII)
            System.arraycopy(nameBytes, 0, header, 0, nameBytes.size)
            val sizeOctal = String.format("%011o", body.size).toByteArray(Charsets.US_ASCII)
            System.arraycopy(sizeOctal, 0, header, 124, sizeOctal.size)
            tar.write(header)
            tar.write(body)
            tar.write(ByteArray(((body.size + 511) / 512) * 512 - body.size))
        }
        appendEntry("irrelevant.txt", noise.toByteArray(Charsets.ISO_8859_1))
        appendEntry("daily.hdb", signature.toByteArray(Charsets.ISO_8859_1))
        tar.write(ByteArray(1024))
        val gzip = ByteArrayOutputStream()
        GZIPOutputStream(gzip).use { it.write(tar.toByteArray()) }
        val tmp = File.createTempFile("daily", ".cvd")
        tmp.writeBytes(gzip.toByteArray())
        try {
            val builder = SignatureIndex.Builder()
            val info = CvdParser.parse(tmp, "daily.cvd", builder)
            assertNotNull(info)
            assertEquals(1, info!!.signatures)
            assertEquals(
                "Worm.Android.Stream",
                builder.build().sha1["03de6c57e2c81beb92903c43908229d37e0a71e5"]
            )
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun `eicar dentro de una entrada zip de un apk se detecta`() {
        // Como un APK real: ZIP con classes.dex inocuo y el EICAR escondido
        // en assets. El hash de la ENTRADA debe casar con la firma .hdb.
        val builder = SignatureIndex.Builder()
        CvdParser.parseText("main.hdb", "$eicarMd5:68:Eicar-Test-Signature", builder)
        val index = builder.build()
        val apk = File.createTempFile("falso", ".apk")
        try {
            java.util.zip.ZipOutputStream(apk.outputStream()).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("classes.dex"))
                zip.write(ByteArray(4096))
                zip.closeEntry()
                zip.putNextEntry(java.util.zip.ZipEntry("assets/carga.bin"))
                zip.write(eicarBody.toByteArray(Charsets.US_ASCII))
                zip.closeEntry()
            }
            val hits = ArrayList<String>()
            val outcome = com.antiv.app.engine.ApkAnalyzer(index)
                .scanApk(apk.absolutePath) { hits.add(it.signature) }
            assertEquals(null, outcome.error)
            assertEquals(listOf("Eicar-Test-Signature"), hits)
        } finally {
            apk.delete()
        }
    }

    @Test
    fun `un patron que cruza el borde de ventana se detecta`() {
        // PatternMatcher trabaja en ventanas de 64 KiB con solape: un patrón
        // a caballo entre dos ventanas no debe perderse (ni duplicarse el
        // acierto importa: FileScanner deduplica por firma)
        val builder = SignatureIndex.Builder()
        CvdParser.parseText("main.ndb", "Win.Test.Borde-1:0:*:deadbeefcafebabe00112233", builder)
        val index = builder.build()
        val pattern = byteArrayOf(
            0xde.toByte(), 0xad.toByte(), 0xbe.toByte(), 0xef.toByte(),
            0xca.toByte(), 0xfe.toByte(), 0xba.toByte(), 0xbe.toByte(),
            0x00, 0x11, 0x22, 0x33
        )
        val data = ByteArray(64 * 1024 + 1024)
        System.arraycopy(pattern, 0, data, 64 * 1024 - 5, pattern.size)
        val outcome = FileScanner.scanBytes("borde.bin", data, index)
        assertEquals(listOf("Win.Test.Borde-1"), outcome.signatures)
    }
}
