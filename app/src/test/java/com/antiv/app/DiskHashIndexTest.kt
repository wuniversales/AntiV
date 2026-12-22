package com.antiv.app

import com.antiv.app.engine.DiskHashIndex
import com.antiv.app.engine.SignatureIndex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

/**
 * Índice de hashes en disco de main.cvd: generar, buscar presente/ausente,
 * deduplicar, filtrar ignoradas, invalidación por huella, corrupción y
 * Bloom sin falsos negativos.
 */
class DiskHashIndexTest {

    private fun hash(algo: String, seed: String): String =
        MessageDigest.getInstance(algo).digest(seed.toByteArray())
            .joinToString("") { "%02x".format(it) }

    private fun fingerprint(size: Long = 1234, mtime: Long = 99, version: String = "62") =
        DiskHashIndex.SourceFingerprint(size, mtime, version)

    @Test
    fun generarYBuscarTodosLosTipos() {
        val dir = Files.createTempDirectory("avhi").toFile()
        try {
            val collector = DiskHashIndex.Collector(dir)
            val md5 = hash("MD5", "uno")
            val sha1 = hash("SHA-1", "dos")
            val sha256 = hash("SHA-256", "tres")
            // Desordenados a propósito y con duplicado Win/Android
            collector.add("Win.Trojan.Dup", md5)
            collector.add("Andr.Trojan.Dup", md5)
            collector.add("Trojan.Sha1", sha1)
            collector.add("Trojan.Sha256", sha256)
            collector.add("Ignorada.Firma", hash("MD5", "ignorada"))
            for (i in 0 until 5_000) collector.add("Win.Bulk.$i", hash("MD5", "bulk-$i"))
            val target = File(dir, "main-hashes.idx")
            val index = collector.finish(target, fingerprint(), setOf("Ignorada.Firma"))
            assertNotNull(index)
            index!!
            assertEquals(5_003, index.totalHashes) // 5000 + md5 + sha1 + sha256
            assertEquals("Andr.Trojan.Dup", index.lookup(md5))
            assertEquals("Trojan.Sha1", index.lookup(sha1))
            assertEquals("Trojan.Sha256", index.lookup(sha256))
            assertNull(index.lookup(hash("MD5", "ignorada")))
            assertNull(index.lookup(hash("MD5", "no-esta")))
            assertNull(index.lookup(hash("SHA-256", "tampoco")))
            // Bloom sin falsos negativos: todo lo metido se encuentra
            for (i in 0 until 5_000) {
                assertEquals("Win.Bulk.$i", index.lookup(hash("MD5", "bulk-$i")))
            }
            assertTrue(index.bloomBytes <= 2 * 1024 * 1024)
            // Reabrir con la misma huella funciona
            val reopened = DiskHashIndex.open(target, fingerprint())
            assertNotNull(reopened)
            assertEquals("Andr.Trojan.Dup", reopened!!.lookup(md5))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun invalidacionPorHuellaYCorrupcion() {
        val dir = Files.createTempDirectory("avhi").toFile()
        try {
            val collector = DiskHashIndex.Collector(dir)
            collector.add("Trojan.Uno", hash("MD5", "uno"))
            val target = File(dir, "main-hashes.idx")
            assertNotNull(collector.finish(target, fingerprint(), emptySet()))
            // Otra versión/tamaño/mtime de main.cvd: índice no válido
            assertNull(DiskHashIndex.open(target, fingerprint(version = "63")))
            assertNull(DiskHashIndex.open(target, fingerprint(size = 9999)))
            assertNull(DiskHashIndex.open(target, fingerprint(mtime = 100)))
            // Archivo truncado/corrupto: null, sin excepciones (respaldo)
            val bytes = target.readBytes()
            target.writeBytes(bytes.copyOf(bytes.size / 2))
            assertNull(DiskHashIndex.open(target, fingerprint()))
            target.writeBytes(ByteArray(100) { 0x41 })
            assertNull(DiskHashIndex.open(target, fingerprint()))
            assertNull(DiskHashIndex.open(File(dir, "no-existe.idx"), fingerprint()))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun builderConSumideroNoLlenaMemoriaYLookupConsultaDisco() {
        val dir = Files.createTempDirectory("avhi").toFile()
        try {
            val collector = DiskHashIndex.Collector(dir)
            val builder = SignatureIndex.Builder()
            builder.hashSink = collector::add
            val md5 = hash("MD5", "en-disco")
            builder.addHash("Andr.Trojan.Disco", md5)
            builder.hashSink = null
            builder.addHash("Andr.Trojan.Memoria", hash("MD5", "en-memoria"))
            val disk = collector.finish(File(dir, "main-hashes.idx"), fingerprint(), emptySet())
            val index = builder.build(disk)
            assertEquals(1, index.md5.size) // solo la de memoria
            assertEquals(2, index.size) // memoria + disco
            assertEquals("Andr.Trojan.Disco", index.lookupHash(md5))
            assertEquals("Andr.Trojan.Memoria", index.lookupHash(hash("MD5", "en-memoria")))
            assertNull(index.lookupHash(hash("MD5", "ausente")))
        } finally {
            dir.deleteRecursively()
        }
    }
}
