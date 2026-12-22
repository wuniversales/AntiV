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
        // RONDA 2: hits deduplicados y con tope (un APK con millones de
        // entradas duplicadas agotaba memoria en la lista del llamador)
        val emitted = HashSet<String>()
        val rawSink = sink
        val sink: (RawHit) -> Unit = { hit ->
            if (emitted.size < MAX_HITS && emitted.add(hit.engine + "|" + hit.signature)) {
                rawSink(hit)
            }
        }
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

        index.lookupHash(md5Hex)?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.lookupHash(sha1Hex)?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.lookupHash(sha256Hex)?.let { sink(RawHit(it, EngineIds.CLAMAV)) }

        var zipError: String? = null
        try {
            ZipFile(file).use { zip ->
                val entries = zip.entries()
                var entryCount = 0
                while (entries.hasMoreElements()) {
                    if (isCancelled()) return Outcome(sha256Hex, "cancelled")
                    val entry = entries.nextElement()
                    if (entry.isDirectory || isSignatureMetadata(entry.name)) continue
                    if (++entryCount > MAX_ENTRIES) { zipError = "too-many-entries"; break }
                    if (budget <= 0) { zipError = "budget-exceeded"; break }
                    val err = scanEntry(zip, entry, isCancelled, sink)
                    if (err != null && zipError == null) zipError = err
                    if (err == "budget-exceeded") break
                }
            }
        } catch (e: Exception) {
            zipError = "zip-invalid:${e.message ?: e.javaClass.simpleName}"
            // No es un ZIP (PDF, ejecutable, documento antiguo…): firmas
            // sobre el contenido en bruto. Patrones por bloques con solape
            // sea cual sea el tamaño; lógicas solo si cabe en memoria.
            try {
                val hits = LinkedHashSet<String>()
                file.inputStream().use { input ->
                    PatternMatcher.scanStream(input, index.patterns, isCancelled = isCancelled) {
                        hits.add(it)
                    }
                }
                if (file.length() in 1..MAX_ENTRY_BUFFER_BYTES) {
                    index.logical.scan(file.readBytes()) { hits.add(it) }
                }
                hits.forEach { sink(RawHit(it, EngineIds.CLAMAV)) }
                zipError = null
            } catch (_: Throwable) { /* lectura: queda solo el hash */ }
        }
        return Outcome(sha256Hex, zipError)
    }

    /** Solo se saltan los metadatos de firma; el resto de META-INF se escanea. */
    private fun isSignatureMetadata(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val upper = name.uppercase()
        return upper == "META-INF/MANIFEST.MF" ||
            upper.endsWith(".SF") || upper.endsWith(".RSA") ||
            upper.endsWith(".DSA") || upper.endsWith(".EC")
    }

    private class BudgetExceeded : Exception()

    private fun scanEntry(zip: ZipFile, entry: ZipEntry, isCancelled: () -> Boolean, sink: (RawHit) -> Unit): String? {
        val md5 = MessageDigest.getInstance("MD5")
        val sha1 = MessageDigest.getInstance("SHA-1")
        val sha256 = MessageDigest.getInstance("SHA-256")
        // RONDA 2: el presupuesto se descuenta con los bytes REALES
        // descomprimidos (en onBytes), no con el tamaño declarado, que
        // puede mentir (-1 contaba como 1) y dejaba pasar la zip-bomb
        // Patrones hex por bloques con solape: también en entradas >32 MB
        // (antes un classes.dex grande quedaba solo con hash). El contenido
        // se retiene en memoria solo hasta 32 MB para las firmas lógicas,
        // que necesitan la entrada entera; por encima de eso se descartan
        // las lógicas pero los patrones siguen escaneándose.
        var inMemory: ByteArrayOutputStream? = ByteArrayOutputStream(1 shl 20)
        var logicalPossible = true
        val patternHits = LinkedHashSet<String>()
        val completed = try {
            zip.getInputStream(entry).use { input ->
                PatternMatcher.scanStream(
                    input, index.patterns,
                    isCancelled = isCancelled,
                    onBytes = { chunk, n ->
                        if (budget != Long.MAX_VALUE) {
                            budget -= n
                            if (budget < 0) throw BudgetExceeded()
                        }
                        md5.update(chunk, 0, n)
                        sha1.update(chunk, 0, n)
                        sha256.update(chunk, 0, n)
                        if (logicalPossible) {
                            if ((inMemory?.size() ?: 0) + n <= MAX_ENTRY_BUFFER_BYTES) {
                                inMemory?.write(chunk, 0, n)
                            } else {
                                logicalPossible = false
                                inMemory = null
                            }
                        }
                    }
                ) { patternHits.add(it) }
            }
        } catch (e: BudgetExceeded) {
            // hits parciales fuera antes de cortar por presupuesto
            patternHits.forEach { sink(RawHit(it, EngineIds.CLAMAV)) }
            return "budget-exceeded"
        } catch (_: Exception) {
            // RONDA 2: entrada corrupta (CRC, cifrada…): los hits ya
            // encontrados NO se descartan y el error se propaga (antes
            // corromper el CRC de classes.dex borraba la detección)
            patternHits.forEach { sink(RawHit(it, EngineIds.CLAMAV)) }
            return "entry-unreadable:" + entry.name
        }
        if (!completed) return null
        val md5Hex = md5.digest().toHex()
        val sha1Hex = sha1.digest().toHex()
        val sha256Hex = sha256.digest().toHex()
        index.lookupHash(md5Hex)?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.lookupHash(sha1Hex)?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        index.lookupHash(sha256Hex)?.let { sink(RawHit(it, EngineIds.CLAMAV)) }
        patternHits.forEach { sink(RawHit(it, EngineIds.CLAMAV)) }
        if (logicalPossible) {
            val data = inMemory!!.toByteArray()
            // Firmas lógicas y con comodines de Android sobre la entrada
            index.logical.scan(data) { name -> sink(RawHit(name, EngineIds.CLAMAV)) }
        }
        return null
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    companion object {
        private const val READ_BUFFER = 65536

        /** Tamaño máximo de entrada retenida en memoria para firmas lógicas (los patrones van por bloques). */
        const val MAX_ENTRY_BUFFER_BYTES: Long = 32L * 1024 * 1024
        const val MAX_ENTRIES = 100_000
        const val MAX_HITS = 200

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
