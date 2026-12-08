package com.antiv.app.engine

import com.antiv.app.data.db.EngineIds
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Analizador de APK del motor Kotlin:
 *  1. Calcula MD5/SHA-1/SHA-256 del APK completo y los compara con las bases
 *     de hash de ClamAV (.hdb/.hsb).
 *  2. Recorre las entradas del ZIP (dex, librerías .so, recursos…): hash de
 *     cada entrada contra las bases + firmas hexadecimales (.ndb/.db) sobre
 *     el contenido descomprimido.
 */
class ApkAnalyzer(private val index: SignatureIndex) {

    data class RawHit(val signature: String, val engine: String)

    data class Outcome(val sha256: String?, val error: String?)

    /** v1.4.1: presupuesto de bytes descomprimidos por archivo (anti zip-bomb) en archivos personales */
    private var budget = Long.MAX_VALUE

    fun scanApk(
        apkPath: String,
        isCancelled: () -> Boolean = { false },
        maxUncompressedBytes: Long = Long.MAX_VALUE,
        sink: (RawHit) -> Unit
    ): Outcome {
        budget = maxUncompressedBytes
        val file = File(apkPath)
        if (!file.exists() || !file.canRead()) {
            return Outcome(null, "apk-unreadable:$apkPath")
        }
        val md5 = MessageDigest.getInstance("MD5")
        val sha1 = MessageDigest.getInstance("SHA-1")
        val sha256 = MessageDigest.getInstance("SHA-256")
        try {
            file.inputStream().use { input ->
                val buffer = ByteArray(READ_BUFFER)
                while (true) {
                    if (isCancelled()) return Outcome(null, "cancelled")
                    val n = input.read(buffer)
                    if (n < 0) break
                    md5.update(buffer, 0, n)
                    sha1.update(buffer, 0, n)
                    sha256.update(buffer, 0, n)
                }
            }
        } catch (e: Exception) {
            return Outcome(null, "hash-failed:${e.message ?: e.javaClass.simpleName}")
        }
        val md5Hex = md5.digest().toHex()
        val sha1Hex = sha1.digest().toHex()
        val sha256Hex = sha256.digest().toHex()

        index.md5[md5Hex]?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.sha1[sha1Hex]?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.sha256[sha256Hex]?.let { sink(RawHit(it, EngineIds.CLAMAV)) }

        var zipError: String? = null
        try {
            ZipFile(file).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    if (isCancelled()) return Outcome(sha256Hex, "cancelled")
                    val entry = entries.nextElement()
                    if (entry.isDirectory || entry.name.startsWith("META-INF/")) continue
                    if (budget <= 0) { zipError = "budget-exceeded"; break }
                    scanEntry(zip, entry, isCancelled, sink)
                }
            }
        } catch (e: Exception) {
            zipError = "zip-invalid:${e.message ?: e.javaClass.simpleName}"
            // v1.4.1: no es un ZIP (PDF, ejecutable, documento antiguo…): firmas sobre el contenido
            // en bruto, solo si cabe en memoria
            if (file.length() in 1..MAX_ENTRY_BUFFER_BYTES / 2) {
                try {
                    val data = file.readBytes()
                    PatternMatcher.scan(data, index.patterns) { name -> sink(RawHit(name, EngineIds.CLAMAV)) }
                    index.logical.scan(data) { name -> sink(RawHit(name, EngineIds.CLAMAV)) }
                    zipError = null
                } catch (_: Throwable) { /* OOM o lectura: queda solo el hash */ }
            }
        }
        return Outcome(sha256Hex, zipError)
    }

    private fun scanEntry(zip: ZipFile, entry: ZipEntry, isCancelled: () -> Boolean, sink: (RawHit) -> Unit) {
        val md5 = MessageDigest.getInstance("MD5")
        val sha1 = MessageDigest.getInstance("SHA-1")
        val sha256 = MessageDigest.getInstance("SHA-256")
        var total = 0L
        if (budget != Long.MAX_VALUE) budget -= maxOf(entry.size, 0L).coerceAtLeast(1L)
        var inMemory: ByteArrayOutputStream? = null
        var hexPossible = true
        try {
            zip.getInputStream(entry).use { input ->
                val chunk = ByteArray(READ_BUFFER)
                while (true) {
                    if (isCancelled()) return
                    val n = input.read(chunk)
                    if (n < 0) break
                    md5.update(chunk, 0, n)
                    sha1.update(chunk, 0, n)
                    sha256.update(chunk, 0, n)
                    if (hexPossible && total + n <= MAX_ENTRY_BUFFER_BYTES) {
                        if (inMemory == null) inMemory = ByteArrayOutputStream(1 shl 20)
                        inMemory!!.write(chunk, 0, n)
                    } else {
                        // Entrada demasiado grande para escaneo hex en memoria:
                        // se termina de calcular el hash y se omite el escaneo de bytes.
                        hexPossible = false
                        inMemory = null
                    }
                    total += n
                }
            }
        } catch (_: Exception) {
            return // entrada corrupta o ilegible: se ignora
        }
        val md5Hex = md5.digest().toHex()
        val sha1Hex = sha1.digest().toHex()
        val sha256Hex = sha256.digest().toHex()
        index.md5[md5Hex]?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.sha1[sha1Hex]?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.sha256[sha256Hex]?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        if (!hexPossible) return
        val data = inMemory!!.toByteArray()
        PatternMatcher.scan(data, index.patterns) { name -> sink(RawHit(name, EngineIds.CLAMAV)) }
        // v1.3.14: firmas lógicas y con comodines de Android sobre cada entrada
        index.logical.scan(data) { name -> sink(RawHit(name, EngineIds.CLAMAV)) }
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    companion object {
        private const val READ_BUFFER = 65536

        /** Tamaño máximo de entrada descomprimida para escaneo hexadecimal en memoria. */
        const val MAX_ENTRY_BUFFER_BYTES: Long = 32L * 1024 * 1024

        /** SHA-256 rápido de un archivo (para lista de confianza y motores online). */
        fun quickSha256(file: File): String? = try {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(READ_BUFFER)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }
}
