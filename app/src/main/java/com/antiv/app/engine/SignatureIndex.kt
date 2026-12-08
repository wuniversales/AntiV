package com.antiv.app.engine

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.io.SequenceInputStream
import java.util.zip.GZIPInputStream

/** Una base de datos procesada (conteo de firmas por archivo). */
data class DatabaseInfo(val name: String, val signatures: Int)

/**
 * Índice de firmas ClamAV en memoria:
 *  - mapas de hash (md5/sha1/sha256, en minúsculas) para firmas .hdb/.hsb;
 *  - patrones hexadecimales para firmas .ndb/.db, buscados con un pre-filtro
 *    de 3 bytes (rápido y con poca memoria) sobre los bytes de cada fichero del APK.
 *
 * Los límites (LoadLimits) priorizan daily.cvd (amenazas recientes) y recortan
 * main.cvd para no superar el heap de los móviles; se documentan en el README.
 */
class SignatureIndex private constructor(
    val md5: Map<String, String>,
    val sha1: Map<String, String>,
    val sha256: Map<String, String>,
    val patterns: List<HexPattern>,
    val infos: List<DatabaseInfo>,
    /** v1.3.14: firmas lógicas y con comodines de Android. */
    val logical: LogicalIndex = LogicalIndex.EMPTY
) {
    val size: Int get() = md5.size + sha1.size + sha256.size + patterns.size + logical.size
    val isEmpty: Boolean get() = size == 0

    data class HexPattern(val name: String, val bytes: ByteArray)

    /** Límites de carga por categoría (protege la memoria del dispositivo).
     *  v1.3.1: ahora el parser SÍ extrae las firmas (antes quedaban vacías),
     *  así que estos límites se alcanzan de verdad; se dimensionan para un
     *  índice de ~185k firmas (~45 MB de heap) priorizando daily.cvd, que
     *  llega completa. */
    data class LoadLimits(
        val maxMd5: Int = 80_000,
        val maxSha1: Int = 60_000,
        val maxSha256: Int = 30_000,
        val maxPatterns: Int = 15_000,
        val maxPatternBytes: Int = 64
    )

    class Builder(private val limits: LoadLimits = LoadLimits()) {
        val md5 = HashMap<String, String>()
        val sha1 = HashMap<String, String>()
        val sha256 = HashMap<String, String>()
        val patterns = ArrayList<SignatureIndex.HexPattern>()
        val infos = ArrayList<DatabaseInfo>()
        val logical = ArrayList<LogicalSig>()

        /** v1.3.14: firmas de Android (nombres "Andr…"/"Android…"/"PUA.Andr…")
         *  tienen prioridad: se admiten aunque se haya alcanzado el tope
         *  normal, hasta un margen extra, para que las de otros sistemas
         *  (Win/Linux, que son la mayoría) no desplacen a las útiles. */
        private fun isAndroid(name: String): Boolean = isAndroidSig(name)

        /** Firmas lógicas/con comodines de Android (pocas: ~300 en las bases reales). */
        fun addLogical(sig: LogicalSig) {
            if (logical.size < MAX_LOGICAL) logical.add(sig)
        }

        private fun room(size: Int, limit: Int, name: String): Boolean =
            size < limit || (size < limit + ANDROID_EXTRA && isAndroid(name))

        /** v1.4.1: firmas que ClamAV marca como ignoradas (daily.ign2 / .ign) */
        val ignored = HashSet<String>()

        fun addHash(name: String, hash: String) {
            // FIX v1.4.1: el hash de un contenido VACÍO (md5 d41d8cd9…, etc.)
            // casaba con cualquier entrada vacía de cualquier APK (ClamAV lo
            // evita comprobando también el tamaño, que aquí no se guarda):
            // «Andr.Malware.Android_0294-3» saltaba en casi todas las apps
            if (hash in EMPTY_HASHES) return
            when (hash.length) {
                32 -> if (room(md5.size, limits.maxMd5, name)) md5[hash] = name
                40 -> if (room(sha1.size, limits.maxSha1, name)) sha1[hash] = name
                64 -> if (room(sha256.size, limits.maxSha256, name)) sha256[hash] = name
            }
        }

        fun addPattern(name: String, hex: String) {
            if (!room(patterns.size, limits.maxPatterns, name)) return
            if (hex.length % 2 != 0 || hex.isEmpty()) return
            // v1.3.1: mínimo de 8 BYTES (16 caracteres hex) por firma, como
            // el ClamAV real: patrones más cortos coinciden casualmente en
            // cualquier archivo grande (un APK de 20 MB tiene 20 millones de
            // posiciones) y producen falsos positivos masivos
            if (hex.length < 16) return
            val bytes = ByteArray(hex.length / 2)
            var ok = true
            for (i in bytes.indices) {
                val high = Character.digit(hex[i * 2], 16)
                val low = Character.digit(hex[i * 2 + 1], 16)
                if (high < 0 || low < 0) { ok = false; break }
                bytes[i] = ((high shl 4) or low).toByte()
            }
            if (!ok || bytes.size > limits.maxPatternBytes || bytes.isEmpty()) return
            patterns.add(SignatureIndex.HexPattern(name, bytes))
        }

        fun addInfo(info: DatabaseInfo) { infos.add(info) }

        fun build(): SignatureIndex {
            if (ignored.isNotEmpty()) {
                md5.values.removeAll(ignored)
                sha1.values.removeAll(ignored)
                sha256.values.removeAll(ignored)
                patterns.removeAll { it.name in ignored }
                logical.removeAll { it.name in ignored }
            }
            return SignatureIndex(md5, sha1, sha256, patterns, infos, if (logical.isEmpty()) LogicalIndex.EMPTY else LogicalIndex(logical.toList()))
        }
    }

    companion object {
        /** Margen extra por categoría reservado a firmas de Android (v1.3.14). */
        internal const val ANDROID_EXTRA = 50_000
        internal const val MAX_LOGICAL = 5_000

        /** MD5 / SHA-1 / SHA-256 del contenido vacío: nunca son firmas útiles. */
        internal val EMPTY_HASHES = setOf(
            "d41d8cd98f00b204e9800998ecf8427e",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )

        /** ¿El nombre de firma es de Android (Andr.*, PUA.Andr.*, *.Android.*)? */
        fun isAndroidSig(name: String): Boolean {
            val n = name.lowercase()
            return n.startsWith("andr") || n.startsWith("pua.andr") || n.contains("android.")
        }

        fun empty(): SignatureIndex =
            SignatureIndex(emptyMap(), emptyMap(), emptyMap(), emptyList(), emptyList())
    }
}

/**
 * Parser de bases ClamAV: acepta .cvd (gzip + tar con .hdb/.hsb/.ndb/.db dentro)
 * y archivos sueltos .hdb/.hsb/.ndb/.db (planos o gzip).
 *
 * FIX v1.1.1: el parseo es COMPLETAMENTE streaming (antes `file.readBytes()`
 * cargaba el .cvd entero en RAM, ~1 GB descomprimido para daily.cvd, y el
 * dispositivo se quedaba sin memoria al actualizar). La memoria pico ahora es
 * el buffer de lectura + el índice de firmas.
 */
object CvdParser {

    private val RELEVANT_EXTENSIONS = listOf(
        // v1.3.1: extensiones reales de las bases ClamAV (verificado contra
        // database.clamav.net): hash-dbs y byte-dbs (con variantes "u")
        "ign", "ign2",
        "hdb", "hsb", "hdu", "hsu",
        "mdb", "msb", "mdu", "msu",
        "ndb", "ndu",
        // v1.3.14: firmas lógicas (solo se conservan las de Android)
        "ldb", "ldu"
    )
    private val HASH_LENGTHS = listOf(32, 40, 64)
    private const val TAR_BLOCK = 512

    fun parse(file: File, name: String, builder: SignatureIndex.Builder): DatabaseInfo? = runCatching {
        var count = 0
        val raw = BufferedInputStream(file.inputStream(), 64 * 1024)
        raw.mark(16)
        val head = ByteArray(16)
        val headRead = raw.read(head)
        raw.reset()
        val isGzip = headRead >= 2 && head[0] == 0x1f.toByte() && head[1] == 0x8b.toByte()
        // FIX v1.1.10: los .cvd oficiales (database.clamav.net y espejos) van
        // precedidos de una cabecera de texto "ClamAV-VDB:..." de una línea y
        // después llevan el gzip con el tar de bases. Antes solo se aceptaba
        // gzip puro y toda descarga del servidor oficial se rechazaba o se
        // parseaba como texto binario.
        val isCvdHeader = headRead >= 10 &&
            String(head, 0, 10, Charsets.US_ASCII) == "ClamAV-VDB"
        if (isGzip) {
            GZIPInputStream(raw, 64 * 1024).use { decompressed ->
                count += parseTarOrLooseStream(decompressed, name, builder)
            }
        } else if (isCvdHeader) {
            // FIX v1.1.11: la cabecera del CVD oficial es SIEMPRE un bloque de
            // 512 bytes (línea "ClamAV-VDB:..." + relleno de espacios) y el
            // gzip empieza exactamente en el offset 512 (verificado byte a
            // byte contra database.clamav.net: od -A d | 1f 8b en 512). Antes
            // se saltaba hasta el salto de línea y el relleno de espacios que
            // sigue al '\n' rompía el gzip ("Not in GZIP format") → índice
            // vacío → "las bases descargadas no contienen firmas".
            var skipped = 0L
            while (skipped < 512) {
                val s = raw.skip(512 - skipped)
                if (s <= 0) break
                skipped += s
            }
            // Tolerancia: localiza el magic gzip en los siguientes bytes por
            // si un espejo rellena la cabecera de forma distinta
            var gzipStart = -1
            raw.mark(1026)
            val probe = ByteArray(1024)
            val probeRead = raw.read(probe, 0, probe.size)
            raw.reset()
            var p = 0
            while (p + 1 < probeRead) {
                if (probe[p] == 0x1f.toByte() && probe[p + 1] == 0x8b.toByte()) {
                    gzipStart = p
                    break
                }
                p++
            }
            if (gzipStart >= 0) {
                var toGzip = gzipStart.toLong()
                while (toGzip > 0) {
                    val s = raw.skip(toGzip)
                    if (s <= 0) break
                    toGzip -= s
                }
                GZIPInputStream(raw, 64 * 1024).use { decompressed ->
                    count += parseTarOrLooseStream(decompressed, name, builder)
                }
            }
        } else {
            BufferedReader(InputStreamReader(raw, Charsets.ISO_8859_1), 64 * 1024).use { reader ->
                count += parseTextLines(name, reader.lineSequence(), builder)
            }
        }
        DatabaseInfo(name, count)
    }.getOrNull()

    /** Procesa el stream descomprimido: tar de bases o un archivo de firmas suelto. */
    private fun parseTarOrLooseStream(
        input: InputStream,
        fallbackName: String,
        builder: SignatureIndex.Builder
    ): Int {
        val header = ByteArray(TAR_BLOCK)
        val first = readFully(input, header)
        if (first == 0) return 0
        val firstName = if (first >= TAR_BLOCK) readString(header, 0, 100) else null
        val firstSize = if (first >= TAR_BLOCK) readOctal(header, 124, 12) else -1

        // ¿Parece un tar? (nombre válido + tamaño octal válido en la cabecera)
        if (first >= TAR_BLOCK && !firstName.isNullOrEmpty() && firstSize >= 0) {
            var count = processEntry(input, firstName, firstSize, builder)
            while (true) {
                val read = readFully(input, header)
                if (read < TAR_BLOCK) break
                val entryName = readString(header, 0, 100)
                if (entryName.isNullOrEmpty()) break // bloque cero → fin del tar
                val size = readOctal(header, 124, 12)
                if (size < 0) break
                count += processEntry(input, entryName, size, builder)
            }
            return count
        }

        // No es un tar: archivo de firmas suelto (cabecera leída + resto del stream)
        SequenceInputStream(
            ByteArrayInputStream(header, 0, first),
            input
        ).use { combined ->
            BufferedReader(InputStreamReader(combined, Charsets.ISO_8859_1), 64 * 1024).use { reader ->
                return parseTextLines(fallbackName, reader.lineSequence(), builder)
            }
        }
    }

    /** Lee una entrada del tar (o la salta si no es relevante) y sigue alineado a 512. */
    private fun processEntry(
        input: InputStream,
        entryName: String,
        size: Int,
        builder: SignatureIndex.Builder
    ): Int {
        if (size <= 0) {
            skipFully(input, paddingOf(size))
            return 0
        }
        if (!isRelevant(entryName)) {
            skipFully(input, size.toLong() + paddingOf(size))
            return 0
        }
        var count = 0
        LimitInputStream(input, size.toLong()).use { limited ->
            BufferedReader(InputStreamReader(limited, Charsets.ISO_8859_1), 64 * 1024).use { reader ->
                count = parseTextLines(entryName, reader.lineSequence(), builder)
            }
        }
        skipFully(input, paddingOf(size))
        return count
    }

    private fun paddingOf(size: Int): Long = ((TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK).toLong()

    private fun readFully(input: InputStream, buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read <= 0) break
            offset += read
        }
        return offset
    }

    private fun skipFully(input: InputStream, total: Long) {
        var remaining = total
        while (remaining > 0) {
            val skipped = input.skip(remaining)
            if (skipped > 0) {
                remaining -= skipped
                continue
            }
            // skip() devolvió 0: leer y descartar manualmente
            val chunk = input.read(ByteArray(minOf(64 * 1024, remaining).toInt()))
            if (chunk <= 0) break
            remaining -= chunk
        }
    }

    /** Envuelve un InputStream cortando el flujo exactamente tras [limit] bytes (no cierra el origen). */
    private class LimitInputStream(
        private val source: InputStream,
        private val limit: Long
    ) : InputStream() {

        private var remaining = limit

        override fun read(): Int {
            if (remaining <= 0) return -1
            val value = source.read()
            if (value >= 0) remaining--
            return value
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (remaining <= 0) return -1
            val read = source.read(buffer, offset, minOf(length.toLong(), remaining).toInt())
            if (read > 0) remaining -= read
            return read
        }

        override fun skip(total: Long): Long {
            val skipped = source.skip(minOf(total, remaining))
            if (skipped > 0) remaining -= skipped
            return skipped
        }

        override fun available(): Int = minOf(source.available().toLong(), remaining).toInt()

        // Importante: no propagar close() al stream del tar (el flujo continúa)
        override fun close() { /* no-op */ }
    }

    /** Mantenido para compatibilidad y pruebas: gzip en memoria. */
    fun gunzipIfCompressed(data: ByteArray): ByteArray {
        if (data.size > 2 && data[0] == 0x1f.toByte() && data[1] == 0x8b.toByte()) {
            return runCatching {
                GZIPInputStream(data.inputStream()).use { input -> input.readBytes() }
            }.getOrElse { data }
        }
        return data
    }

    /** Lee las entradas de un tar estándar (cabeceras de 512 bytes). */
    fun tarEntries(data: ByteArray): List<Pair<String, ByteArray>> {
        val entries = ArrayList<Pair<String, ByteArray>>()
        var offset = 0
        while (offset + 512 <= data.size) {
            val name = readString(data, offset, 100)
            if (name.isNullOrEmpty()) break
            val size = readOctal(data, offset + 124, 12)
            val bodyStart = offset + 512
            if (size < 0 || bodyStart + size > data.size) break
            if (isRelevant(name)) {
                entries.add(name to data.copyOfRange(bodyStart, bodyStart + size))
            }
            offset = bodyStart + ((size + 511) / 512) * 512
        }
        return entries
    }

    /**
     * Parsea un archivo de firmas por líneas según su extensión.
     *
     * v1.3.1: el formato REAL de las bases ClamAV se verificó descargando
     * main.cvd y daily.cvd de database.clamav.net. Antes se asumía
     * "nombre:...:hash" y en .ndb se tomaba el campo OFFSET como firma
     * hexadecimal: quedaban "patrones" de 1-3 bytes que coincidían en
     * cualquier archivo → falsos positivos masivos ("20 amenazas Win.*
     * repetidas" en apps de sistema). Formatos reales:
     *  - .hdb/.hsb (y .hdu/.hsu):  hash : size : nombre [: mínimo]
     *  - .mdb/.msb (y .mdu/.msu):  size : hash : nombre
     *  - .ndb/.ndu:                nombre : tipo : offset : hex...
     */
    fun parseText(entryName: String, content: String, builder: SignatureIndex.Builder): Int =
        parseTextLines(entryName, content.lineSequence(), builder)

    private fun parseTextLines(
        entryName: String,
        lines: Sequence<String>,
        builder: SignatureIndex.Builder
    ): Int {
        val extension = entryName.substringAfterLast('.', "").lowercase()
        if (extension !in RELEVANT_EXTENSIONS) return 0
        var count = 0
        for (line in lines) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            if (extension == "ign" || extension == "ign2") {
                // lista de firmas ignoradas de ClamAV: «nombre» (o «db:línea:nombre»)
                val nm = trimmed.split(':').let { if (extension == "ign") it.getOrNull(2) else it.getOrNull(0) }
                    ?.trim().orEmpty()
                if (nm.isNotEmpty() && nm != "fake_dont_remove_this_line") builder.ignored.add(nm)
                continue
            }
            // v1.3.14: las líneas .ldb son enormes y se separan por ';'
            val fields = if (extension == "ldb" || extension == "ldu") emptyList() else trimmed.split(':')
            when (extension) {
                "ldb", "ldu" -> {
                    val sigName = trimmed.substringBefore(';')
                    if (SignatureIndex.isAndroidSig(sigName)) {
                        LogicalSigParser.parseLdb(trimmed)?.let { builder.addLogical(it); count++ }
                    }
                }
                // El hash va PRIMERO: hash:size:name (antes se invertía el
                // orden y el índice no matcheaba nada real)
                "hdb", "hsb", "hdu", "hsu" -> {
                    if (fields.size < 3) continue
                    val hash = fields[0]
                    if (hash.length !in HASH_LENGTHS || !hash.isHexString()) continue
                    val name = fields[2].trim()
                    if (name.isEmpty()) continue
                    builder.addHash(name, hash.lowercase())
                    count++
                }
                // El size va primero: size:hash:name
                "mdb", "msb", "mdu", "msu" -> {
                    if (fields.size < 3) continue
                    val hash = fields[1]
                    if (hash.length !in HASH_LENGTHS || !hash.isHexString()) continue
                    val name = fields[2].trim()
                    if (name.isEmpty()) continue
                    builder.addHash(name, hash.lowercase())
                    count++
                }
                "ndb", "ndu" -> {
                    // nombre:tipo:offset:hex... — el HEX es el primer campo
                    // desde el tipo que sea hexadecimal puro de 8+ bytes; el
                    // offset ("*", "EP+0", un número) nunca llega a 16
                    // caracteres. El tipo de archivo distinto de 0 (1=PE,
                    // 12=Java, …) NO se carga: esas firmas solo aplican a su
                    // tipo concreto en el ClamAV real y los APK/archivos que
                    // analiza AntiV nunca son binarios Windows.
                    if (fields.size < 4) continue
                    val name = fields[0]
                    if (name.isEmpty()) continue
                    if (fields[1].trim() != "0") continue
                    val hex = fields.drop(2).firstOrNull {
                        it.length in 16..128 && it.isHexString()
                    }?.lowercase()
                    if (hex == null) {
                        // v1.3.14: firmas Android con comodines (offset "*")
                        if (SignatureIndex.isAndroidSig(name) && fields.size >= 4 && fields[2].trim() == "*") {
                            LogicalSigParser.fromWildcardHex(name, fields[3].trim())
                                ?.let { builder.addLogical(it); count++ }
                        }
                        continue
                    }
                    val before = builder.patterns.size
                    builder.addPattern(name, hex)
                    if (builder.patterns.size > before) count++
                }
            }
        }
        return count
    }

    /** Solo dígitos hexadecimales (valida el campo antes de convertirlo). */
    private fun String.isHexString(): Boolean =
        isNotEmpty() && all { c -> Character.digit(c, 16) >= 0 }

    private fun isRelevant(name: String): Boolean {
        val extension = name.substringAfterLast('.', "").lowercase()
        return extension in RELEVANT_EXTENSIONS
    }

    private fun readString(data: ByteArray, offset: Int, length: Int): String? {
        var end = offset
        val max = offset + length
        while (end < max && data[end] != 0.toByte()) end++
        if (end == offset) return null
        return String(data, offset, end - offset, Charsets.ISO_8859_1).trim()
    }

    private fun readOctal(data: ByteArray, offset: Int, length: Int): Int {
        var value = 0
        for (i in 0 until length) {
            val b = data[offset + i].toInt() and 0xFF
            if (b == 0.toByte().toInt() || b == ' '.code) break
            if (b < '0'.code || b > '7'.code) return -1
            value = value * 8 + (b - '0'.code)
        }
        return value
    }
}
