package com.antiv.app.data

import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/** CVD local/remoto que no se puede desempaquetar o reempaquetar con seguridad. */
class CvdArchiveException(message: String) : Exception(message)

/**
 * Desempaquetado y reempaquetado de un .cvd oficial para aplicarle cdiffs,
 * en lógica pura (sin Android).
 *
 * Un .cvd es: bloque de cabecera de 512 bytes
 * `ClamAV-VDB:<fecha>:<versión>:<firmas>:<flevel>:<md5>:<firma>:<builder>:<buildtime>`
 * + gzip con un tar de archivos de firmas (daily.hdb, daily.ndb, ...).
 *
 * [unpack] es estricto (MD5 del cuerpo, CRC del gzip, checksum y nombres
 * del tar, sin rutas ni duplicados): si la base local no es exactamente un
 * CVD oficial íntegro, lanza y el llamante baja la base completa.
 *
 * [pack] reconstruye un .cvd que el parser de la app acepta igual que el
 * oficial, con la cabecera tomada de la remota (fecha/versión/firmas/flevel
 * de la versión nueva) y el MD5 recalculado sobre el cuerpo reempaquetado.
 * La firma digital va VACÍA y el builder es "AntiV": es una base
 * reconstruida localmente (como el .cld sin firmar de freshclam), no se
 * finge la firma de ClamAV. La versión en cabecera permite que la siguiente
 * actualización vuelva a ser incremental.
 */
object CvdArchive {

    const val HEADER_BYTES = 512
    private const val TAR_BLOCK = 512

    /** Topes defensivos de desempaquetado (daily/main reales: cientos de MB). */
    private const val MAX_ENTRY_BYTES = 2L * 1024 * 1024 * 1024
    private const val MAX_TOTAL_BYTES = 3L * 1024 * 1024 * 1024
    private const val MAX_ENTRIES = 256

    private val ENTRY_NAME = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,99}")

    data class Header(
        val date: String,
        val version: Int,
        val signatures: Long,
        val functionalityLevel: Int,
        val md5: String,
        val builder: String
    )

    /** Lee la cabecera de un .cvd local; null si no es un CVD oficial. */
    fun readHeader(file: File): Header? {
        if (!file.isFile || file.length() < HEADER_BYTES) return null
        val head = ByteArray(HEADER_BYTES)
        FileInputStream(file).use { input ->
            var got = 0
            while (got < HEADER_BYTES) {
                val n = input.read(head, got, HEADER_BYTES - got)
                if (n <= 0) return null
                got += n
            }
        }
        return parseHeader(head)
    }

    /**
     * Parsea un bloque de cabecera de 512 bytes (local o traído con Range).
     * Devuelve null ante cualquier campo dudoso: sin versión fiable no hay
     * incremental.
     */
    fun parseHeader(head: ByteArray): Header? {
        if (head.size < HEADER_BYTES) return null
        val text = String(head, 0, HEADER_BYTES, Charsets.US_ASCII).trim()
        val fields = text.split(":")
        if (fields.size < 6 || fields[0] != "ClamAV-VDB") return null
        val version = fields[2].trim().toIntOrNull() ?: return null
        val signatures = fields[3].trim().toLongOrNull() ?: return null
        val flevel = fields[4].trim().toIntOrNull() ?: return null
        val md5 = fields[5].trim().lowercase()
        if (version <= 0 || signatures < 0 || flevel < 0) return null
        if (md5.length != 32 || md5.any { Character.digit(it, 16) < 0 }) return null
        if (fields[1].isBlank() || fields[1].any { it == '\n' || it == '\r' }) return null
        return Header(
            date = fields[1].trim(),
            version = version,
            signatures = signatures,
            functionalityLevel = flevel,
            md5 = md5,
            builder = fields.getOrNull(7)?.trim().orEmpty()
        )
    }

    /**
     * Descomprime el tar del CVD [cvd] en [dir] (debe existir y estar
     * vacío), verificando MD5, gzip y tar. Devuelve la cabecera.
     */
    fun unpack(
        cvd: File,
        dir: File,
        isCancelled: () -> Boolean = { false }
    ): Header {
        val header = readHeader(cvd)
            ?: throw CvdArchiveException("${cvd.name} no tiene cabecera CVD válida")
        if (!dir.isDirectory) throw CvdArchiveException("directorio temporal inexistente")
        if (!dir.list().isNullOrEmpty()) {
            throw CvdArchiveException("directorio temporal no vacío")
        }
        val md5 = MessageDigest.getInstance("MD5")
        FileInputStream(cvd).use { raw ->
            skipFully(raw, HEADER_BYTES.toLong())
            val digestStream = DigestInputStream(raw, md5)
            val gzip = try {
                GZIPInputStream(digestStream, 64 * 1024)
            } catch (e: Exception) {
                throw CvdArchiveException("cuerpo del CVD no es gzip: ${e.message}")
            }
            gzip.use { tar ->
                unpackTar(tar, dir, isCancelled)
                // Drenar hasta EOF: verifica CRC/ISIZE del gzip y hace que
                // el MD5 cubra todo el cuerpo (si sobra algo tras el tar,
                // unpackTar ya lo ha rechazado si no son ceros)
                val drain = ByteArray(64 * 1024)
                while (true) {
                    val n = try {
                        tar.read(drain)
                    } catch (e: Exception) {
                        throw CvdArchiveException("gzip del CVD corrupto: ${e.message}")
                    }
                    if (n < 0) break
                    if (drain.take(n).any { it != 0.toByte() }) {
                        throw CvdArchiveException("basura tras el fin del tar del CVD")
                    }
                }
            }
            // Bytes que el gzip ni siquiera leyó: también cuentan para el
            // MD5 y, si existen, el cuerpo no es solo el gzip esperado
            val rest = ByteArray(64 * 1024)
            var trailing = 0L
            while (true) {
                val n = digestStream.read(rest)
                if (n < 0) break
                trailing += n
            }
            if (trailing > 0) {
                throw CvdArchiveException("bytes sobrantes tras el gzip del CVD")
            }
        }
        val actual = md5.digest().joinToString("") { "%02x".format(it) }
        if (actual != header.md5) {
            throw CvdArchiveException("MD5 del CVD local no coincide (base corrupta o alterada)")
        }
        return header
    }

    private fun unpackTar(tar: InputStream, dir: File, isCancelled: () -> Boolean) {
        val block = ByteArray(TAR_BLOCK)
        val seen = HashSet<String>()
        var entries = 0
        var total = 0L
        while (true) {
            if (isCancelled()) throw CvdArchiveException("cancelado")
            val read = readFully(tar, block)
            if (read == 0) {
                throw CvdArchiveException("tar del CVD sin bloque de fin (truncado)")
            }
            if (read < TAR_BLOCK) throw CvdArchiveException("tar del CVD truncado")
            if (block.all { it == 0.toByte() }) break // fin del tar
            verifyTarChecksum(block)
            val rawName = readTarString(block, 0, 100)
                ?: throw CvdArchiveException("entrada tar sin nombre")
            val prefix = readTarString(block, 345, 155)
            if (!prefix.isNullOrEmpty()) {
                throw CvdArchiveException("entrada tar con prefijo ustar no soportado: $rawName")
            }
            val size = readTarOctal(block, 124, 12)
                ?: throw CvdArchiveException("entrada tar con tamaño no válido: $rawName")
            if (size < 0 || size > MAX_ENTRY_BYTES) {
                throw CvdArchiveException("entrada tar demasiado grande: $rawName")
            }
            val type = block[156].toInt().toChar()
            val name = rawName.removePrefix("./")
            if (type == '5') { // directorio: solo se acepta vacío y se ignora
                if (size != 0L) throw CvdArchiveException("directorio tar con contenido: $rawName")
                continue
            }
            if (type != '0' && type != '\u0000') {
                throw CvdArchiveException("tipo de entrada tar no soportado ($type): $rawName")
            }
            if (!ENTRY_NAME.matches(name) || name.contains("..")) {
                throw CvdArchiveException("nombre de entrada no permitido: $rawName")
            }
            if (!seen.add(name)) throw CvdArchiveException("entrada tar duplicada: $name")
            if (++entries > MAX_ENTRIES) throw CvdArchiveException("demasiadas entradas en el CVD")
            total += size
            if (total > MAX_TOTAL_BYTES) {
                throw CvdArchiveException("CVD desempaquetado demasiado grande")
            }
            val out = File(dir, name)
            BufferedOutputStream(FileOutputStream(out), 64 * 1024).use { sink ->
                copyExactly(tar, sink, size, isCancelled)
            }
            skipFully(tar, paddingOf(size))
        }
        if (entries == 0) throw CvdArchiveException("CVD sin archivos de firmas")
    }

    /**
     * Reempaqueta los archivos de [dir] como .cvd en [out], con cabecera
     * basada en [template] (la remota de la versión nueva) y versión
     * [newVersion]. Escribe a temporales y renombra al final; si algo
     * falla, [out] no queda a medias.
     */
    fun pack(
        dir: File,
        out: File,
        template: Header,
        newVersion: Int,
        isCancelled: () -> Boolean = { false }
    ) {
        val files = dir.listFiles()?.filter { it.isFile }?.sortedBy { it.name }
            ?: throw CvdArchiveException("directorio de firmas inexistente")
        if (files.isEmpty()) throw CvdArchiveException("sin archivos que reempaquetar")
        for (file in files) {
            if (!ENTRY_NAME.matches(file.name) || file.name.contains("..")) {
                throw CvdArchiveException("nombre no reempaquetable: ${file.name}")
            }
            if (file.length() > MAX_ENTRY_BYTES) {
                throw CvdArchiveException("archivo demasiado grande: ${file.name}")
            }
        }
        if (template.date.any { it == ':' || it == '\n' || it == '\r' } ||
            template.signatures < 0 || template.functionalityLevel < 0 || newVersion <= 0
        ) {
            throw CvdArchiveException("plantilla de cabecera no válida")
        }
        val parent = out.parentFile ?: throw CvdArchiveException("destino sin directorio")
        val bodyTmp = File(parent, out.name + ".body.tmp")
        val outTmp = File(parent, out.name + ".pack.tmp")
        try {
            // 1) Cuerpo gzip+tar a temporal (el MD5 de cabecera lo necesita)
            BufferedOutputStream(FileOutputStream(bodyTmp), 64 * 1024).use { sink ->
                GZIPOutputStream(sink, 64 * 1024).use { gzip ->
                    val buffer = ByteArray(64 * 1024)
                    for (file in files) {
                        if (isCancelled()) throw CvdArchiveException("cancelado")
                        gzip.write(tarHeader(file.name, file.length()))
                        FileInputStream(file).use { input ->
                            while (true) {
                                if (isCancelled()) throw CvdArchiveException("cancelado")
                                val n = input.read(buffer)
                                if (n < 0) break
                                gzip.write(buffer, 0, n)
                            }
                        }
                        val padding = paddingOf(file.length())
                        if (padding > 0) gzip.write(ByteArray(padding.toInt()))
                    }
                    gzip.write(ByteArray(TAR_BLOCK * 2)) // fin del tar
                }
            }
            // 2) Cabecera con MD5 del cuerpo + cuerpo, a temporal y renombrar
            val md5 = MessageDigest.getInstance("MD5")
            FileInputStream(bodyTmp).use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    md5.update(buffer, 0, n)
                }
            }
            val md5Hex = md5.digest().joinToString("") { "%02x".format(it) }
            val line = "ClamAV-VDB:${template.date}:$newVersion:${template.signatures}:" +
                "${template.functionalityLevel}:$md5Hex::AntiV:${System.currentTimeMillis() / 1000}"
            val lineBytes = line.toByteArray(Charsets.US_ASCII)
            if (lineBytes.size >= HEADER_BYTES) {
                throw CvdArchiveException("cabecera CVD reempaquetada demasiado larga")
            }
            val headerBlock = ByteArray(HEADER_BYTES) { ' '.code.toByte() }
            System.arraycopy(lineBytes, 0, headerBlock, 0, lineBytes.size)
            headerBlock[lineBytes.size] = '\n'.code.toByte()
            BufferedOutputStream(FileOutputStream(outTmp), 64 * 1024).use { sink ->
                sink.write(headerBlock)
                FileInputStream(bodyTmp).use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        if (isCancelled()) throw CvdArchiveException("cancelado")
                        val n = input.read(buffer)
                        if (n < 0) break
                        sink.write(buffer, 0, n)
                    }
                }
            }
            if (out.exists() && !out.delete()) {
                throw CvdArchiveException("no se pudo sustituir ${out.name}")
            }
            if (!outTmp.renameTo(out)) {
                outTmp.copyTo(out, overwrite = true)
                outTmp.delete()
            }
        } finally {
            bodyTmp.delete()
            outTmp.delete()
        }
    }

    private fun tarHeader(name: String, size: Long): ByteArray {
        val block = ByteArray(TAR_BLOCK)
        fun put(text: String, offset: Int, length: Int) {
            val bytes = text.toByteArray(Charsets.US_ASCII)
            System.arraycopy(bytes, 0, block, offset, minOf(bytes.size, length))
        }
        fun putOctal(value: Long, offset: Int, length: Int) {
            // Formato tar: octal con ceros a la izquierda y NUL final
            put(value.toString(8).padStart(length - 1, '0'), offset, length - 1)
        }
        put(name, 0, 100)
        putOctal(0b110100100, 100, 8) // 0644
        putOctal(0, 108, 8) // uid
        putOctal(0, 116, 8) // gid
        putOctal(size, 124, 12)
        putOctal(0, 136, 12) // mtime
        block[156] = '0'.code.toByte()
        put("ustar", 257, 6)
        put("00", 263, 2)
        // Checksum: suma con el campo a espacios, en octal + NUL + espacio
        for (i in 148 until 156) block[i] = ' '.code.toByte()
        var sum = 0
        for (b in block) sum += b.toInt() and 0xFF
        put(sum.toString(8).padStart(6, '0'), 148, 6)
        block[154] = 0
        block[155] = ' '.code.toByte()
        return block
    }

    private fun verifyTarChecksum(block: ByteArray) {
        val stored = readTarOctal(block, 148, 8)
            ?: throw CvdArchiveException("checksum tar no válido")
        var sum = 0
        for (i in block.indices) {
            sum += if (i in 148 until 156) ' '.code else block[i].toInt() and 0xFF
        }
        if (sum.toLong() != stored) {
            throw CvdArchiveException("checksum tar no coincide")
        }
    }

    private fun readTarString(block: ByteArray, offset: Int, length: Int): String? {
        var end = offset
        val max = offset + length
        while (end < max && block[end] != 0.toByte()) end++
        if (end == offset) return null
        return String(block, offset, end - offset, Charsets.US_ASCII).trim()
    }

    private fun readTarOctal(block: ByteArray, offset: Int, length: Int): Long? {
        // Codificación base-256 (GNU) no soportada: a descarga completa
        if (block[offset].toInt() and 0x80 != 0) return null
        var value = 0L
        var any = false
        for (i in offset until offset + length) {
            val b = block[i].toInt() and 0xFF
            if (b == 0 || b == ' '.code) {
                if (any) break else continue
            }
            if (b < '0'.code || b > '7'.code) return null
            value = value * 8 + (b - '0'.code)
            any = true
        }
        return if (any) value else null
    }

    private fun paddingOf(size: Long): Long =
        (TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK

    private fun readFully(input: InputStream, buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val n = input.read(buffer, offset, buffer.size - offset)
            if (n <= 0) break
            offset += n
        }
        return offset
    }

    private fun copyExactly(
        input: InputStream,
        sink: java.io.OutputStream,
        size: Long,
        isCancelled: () -> Boolean
    ) {
        var remaining = size
        val buffer = ByteArray(64 * 1024)
        while (remaining > 0) {
            if (isCancelled()) throw CvdArchiveException("cancelado")
            val n = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
            if (n <= 0) throw CvdArchiveException("tar del CVD truncado en una entrada")
            sink.write(buffer, 0, n)
            remaining -= n
        }
    }

    private fun skipFully(input: InputStream, total: Long) {
        var remaining = total
        val buffer = ByteArray(8192)
        while (remaining > 0) {
            val skipped = input.skip(remaining)
            if (skipped > 0) {
                remaining -= skipped
                continue
            }
            val n = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
            if (n <= 0) throw CvdArchiveException("fin inesperado desempaquetando el CVD")
            remaining -= n
        }
    }

    /** InputStream que va alimentando el MD5 con todo lo que se lee. */
    private class DigestInputStream(
        private val source: InputStream,
        private val digest: MessageDigest
    ) : InputStream() {
        override fun read(): Int {
            val value = source.read()
            if (value >= 0) digest.update(value.toByte())
            return value
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            val n = source.read(buffer, offset, length)
            if (n > 0) digest.update(buffer, offset, n)
            return n
        }

        // No propagar el cierre del gzip: tras drenarlo hay que poder leer
        // lo que quede del archivo para el MD5 y detectar bytes sobrantes
        override fun close() { /* no-op */ }
    }
}
