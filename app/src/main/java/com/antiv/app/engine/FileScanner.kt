package com.antiv.app.engine

import java.io.File
import java.security.MessageDigest

/** Resultado del análisis de un archivo. */
data class FileScanOutcome(val sha256: String, val signatures: List<String>)

/**
 * Escáner de archivos sueltos con el índice de firmas ClamAV:
 *  - SHA-256/MD5/SHA-1 del archivo contra las bases .hdb/.hsb;
 *  - firmas hexadecimales (.ndb/.db) sobre los primeros bytes del archivo.
 */
object FileScanner {

    /** Bytes de un archivo analizados para firmas hexadecimales (el resto solo hash). */
    const val MAX_PATTERN_SCAN_BYTES = 32L * 1024 * 1024

    /** Tope de detecciones por archivo. */
    const val MAX_DETECTIONS_PER_FILE = 20

    /** v1.4.1: bloque de lectura (archivos grandes se analizan por bloques con solape). */
    private const val BLOCK_BYTES = 16 * 1024 * 1024
    private const val BLOCK_OVERLAP = 4096

    /**
     * v1.4.1: analiza TODO el contenido del archivo (cualquier tipo, imágenes
     * incluidas) por bloques de 16 MB con 4 KB de solape: hashes del archivo
     * entero + firmas hex y lógicas sobre cada bloque. Memoria acotada.
     */
    fun scan(
        file: File,
        index: SignatureIndex,
        isCancelled: () -> Boolean = { false }
    ): FileScanOutcome {
        val r = runCatching {
        val md5 = MessageDigest.getInstance("MD5")
        val sha1 = MessageDigest.getInstance("SHA-1")
        val sha256 = MessageDigest.getInstance("SHA-256")
        val hits = LinkedHashSet<String>()
        file.inputStream().use { input ->
            var carry = ByteArray(0)
            val buf = ByteArray(BLOCK_BYTES)
            while (true) {
                // v1.4.2: punto de control por bloque para que Pausar/Detener
                // aborte el archivo al instante, sin esperar a que termine
                if (isCancelled()) throw FileScanAbortedException()
                var n = 0
                while (n < buf.size) {
                    val r = input.read(buf, n, buf.size - n)
                    if (r < 0) break
                    n += r
                }
                if (n <= 0) break
                md5.update(buf, 0, n); sha1.update(buf, 0, n); sha256.update(buf, 0, n)
                val data = if (carry.isEmpty()) buf.copyOf(n) else carry + buf.copyOf(n)
                scanContent(data, index, hits)
                carry = if (n < buf.size) ByteArray(0) else data.copyOfRange(data.size - BLOCK_OVERLAP, data.size)
                if (n < buf.size) break
            }
        }
        val sha256Hex = sha256.digest().toHex()
        val all = LinkedHashSet<String>()
        index.lookupHash(md5.digest().toHex())?.let { all.add(it) }
        index.lookupHash(sha1.digest().toHex())?.let { all.add(it) }
        index.lookupHash(sha256Hex)?.let { all.add(it) }
        all.addAll(hits)
        FileScanOutcome(sha256Hex, all.take(MAX_DETECTIONS_PER_FILE))
        }
        // El aborto por Pausar/Detener NO se traga: sube al llamador para que
        // aparque y rehaga el archivo; el resto de errores cuentan como antes
        r.exceptionOrNull()?.let { if (it is FileScanAbortedException) throw it }
        return r.getOrElse { FileScanOutcome("", emptyList()) }
    }

    private fun scanContent(data: ByteArray, index: SignatureIndex, hits: MutableSet<String>) {
        if (data.isEmpty()) return
        PatternMatcher.scan(data, index.patterns) { name ->
            if (hits.size < MAX_DETECTIONS_PER_FILE) hits.add(name)
        }
        index.logical.scan(data) { name ->
            if (hits.size < MAX_DETECTIONS_PER_FILE) hits.add(name)
        }
    }

    /** Analiza bytes ya leídos (escaneo privilegiado vía base64). */
    fun scanBytes(path: String, bytes: ByteArray, index: SignatureIndex): FileScanOutcome = runCatching {
        val md5 = MessageDigest.getInstance("MD5").apply { update(bytes) }
        val sha1 = MessageDigest.getInstance("SHA-1").apply { update(bytes) }
        val sha256 = MessageDigest.getInstance("SHA-256").apply { update(bytes) }
        // v1.3.1: los digests se calculan UNA vez y se reutilizan — antes el
        // sha256.digest() se llamaba de nuevo en el resultado y digest()
        // resetea el objeto: el SHA-256 guardado era el de un array vacío
        // (e3b0c442…) para TODAS las detecciones del escaneo privilegiado
        val md5Hex = md5.digest().toHex()
        val sha1Hex = sha1.digest().toHex()
        val sha256Hex = sha256.digest().toHex()
        val signatures = matchBytes(bytes, md5Hex, sha1Hex, sha256Hex, index)
        FileScanOutcome(sha256Hex, signatures)
    }.getOrElse { FileScanOutcome("", emptyList()) }

    private fun matchBytes(
        bytes: ByteArray,
        md5Hex: String,
        sha1Hex: String,
        sha256Hex: String,
        index: SignatureIndex
    ): List<String> {
        val hits = ArrayList<String>()
        // v1.3.1: UNA detección por FIRMA ÚNICA por archivo — antes, un patrón
        // que coincidía en varias posiciones se reportaba repetido ("20
        // amenazas" alternando dos firmas en el mismo APK)
        index.lookupHash(md5Hex)?.let { hits.add(it) }
        index.lookupHash(sha1Hex)?.let { if (it !in hits && hits.size < MAX_DETECTIONS_PER_FILE) hits.add(it) }
        index.lookupHash(sha256Hex)?.let { if (it !in hits && hits.size < MAX_DETECTIONS_PER_FILE) hits.add(it) }
        if (bytes.isNotEmpty()) {
            PatternMatcher.scan(bytes, index.patterns) { name ->
                if (name !in hits && hits.size < MAX_DETECTIONS_PER_FILE) hits.add(name)
            }
            index.logical.scan(bytes) { name ->
                if (name !in hits && hits.size < MAX_DETECTIONS_PER_FILE) hits.add(name)
            }
        }
        return hits
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}

/** v1.4.2: análisis de archivo abortado a mitad (Pausar/Detener). */
class FileScanAbortedException : RuntimeException()
