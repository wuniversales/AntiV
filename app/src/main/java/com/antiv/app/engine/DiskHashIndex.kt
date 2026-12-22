package com.antiv.app.engine

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.util.PriorityQueue

/**
 * Índice de hashes en disco para main.cvd (la base grande de ClamAV, que
 * cambia rara vez): TODAS sus firmas hash quedan consultables sin cargarlas
 * en RAM. daily.cvd sigue en memoria completa (se actualiza a diario).
 *
 * Formato binario (big-endian):
 *  - cabecera: magic "AVHI", versión de formato, huella de la base origen
 *    (tamaño, mtime y versión del CVD), conteos por tipo, offsets de sección
 *    y tamaño del filtro Bloom;
 *  - por tipo (md5/sha1/sha256): entradas ordenadas por hash
 *    (hash fijo + offset int al blob de nombres);
 *  - blob de nombres (UTF-8 con longitud short delante de cada nombre);
 *  - filtro Bloom (~10 bits/firma, máx. 2 MB) para descartar ausentes sin
 *    tocar disco.
 *
 * La consulta mapea el archivo (mmap, solo lectura) y hace búsqueda binaria;
 * la memoria residente es el Bloom más las páginas que el SO decida cachear.
 * La generación usa ordenación externa por tramos (runs) para no disparar el
 * heap en TV/móviles con poca RAM, y escribe a un temporal + rename atómico:
 * nunca queda un índice a medias. Si algo falla, el llamante vuelve al modo
 * en memoria con topes (respaldo).
 */
class DiskHashIndex private constructor(
    private val buffer: ByteBuffer,
    val counts: IntArray, // md5, sha1, sha256
    private val sectionOffsets: LongArray,
    private val namesOffset: Long,
    private val bloom: ByteArray,
    private val bloomBits: Int,
    val sourceSize: Long,
    val sourceMtime: Long,
    val sourceVersion: String
) {
    val totalHashes: Int get() = counts.sum()
    val bloomBytes: Int get() = bloom.size

    /** Nombre de la firma para [hashHex] (minúsculas) o null si no está. */
    fun lookup(hashHex: String): String? {
        val type = when (hashHex.length) {
            32 -> 0; 40 -> 1; 64 -> 2; else -> return null
        }
        val hash = hexToBytes(hashHex) ?: return null
        if (!bloomMightContain(hash)) return null
        val hashLen = HASH_LENS[type]
        val entrySize = hashLen + 4
        var lo = 0
        var hi = counts[type] - 1
        val base = sectionOffsets[type]
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val pos = base + mid.toLong() * entrySize
            var cmp = 0
            for (i in 0 until hashLen) {
                val a = buffer.get((pos + i).toInt()).toInt() and 0xFF
                val b = hash[i].toInt() and 0xFF
                if (a != b) { cmp = a - b; break }
            }
            when {
                cmp == 0 -> {
                    val nameOff = buffer.getInt((pos + hashLen).toInt())
                    val namePos = (namesOffset + nameOff).toInt()
                    val nameLen = buffer.getShort(namePos).toInt() and 0xFFFF
                    val bytes = ByteArray(nameLen)
                    for (i in 0 until nameLen) bytes[i] = buffer.get(namePos + 2 + i)
                    return String(bytes, Charsets.UTF_8)
                }
                cmp < 0 -> lo = mid + 1
                else -> hi = mid - 1
            }
        }
        return null
    }

    private fun bloomMightContain(hash: ByteArray): Boolean {
        if (bloomBits == 0) return true
        val (h1, h2) = bloomHashes(hash)
        for (k in 0 until BLOOM_K) {
            val bit = (((h1 + k.toLong() * h2) and Long.MAX_VALUE) % bloomBits).toInt()
            if (bloom[bit ushr 3].toInt() and (1 shl (bit and 7)) == 0) return false
        }
        return true
    }

    /** Huella barata de la base origen: tamaño + mtime + versión CVD. */
    data class SourceFingerprint(val size: Long, val mtime: Long, val version: String)


    /**
     * Recolector para generar el índice durante el parseo de main.cvd.
     * Acumula tramos ordenados en temporales y al [finish] los fusiona
     * (deduplicando por hash, quedándose el nombre más relevante y
     * filtrando [ignored]) escribiendo el índice final de forma atómica.
     */
    class Collector(private val workDir: File) {
        private data class Entry(val hash: ByteArray, val name: String)

        private val buffer = ArrayList<Entry>(RUN_SIZE)
        private val runs = ArrayList<File>()
        var collected: Int = 0
            private set
        private var failed = false

        fun add(name: String, hashHex: String) {
            if (failed) return
            val hash = hexToBytes(hashHex) ?: return
            if (hash.size !in HASH_LENS) return
            buffer.add(Entry(hash, name))
            collected++
            if (buffer.size >= RUN_SIZE) flushRun()
        }

        private fun flushRun() {
            if (buffer.isEmpty()) return
            runCatching {
                buffer.sortWith { a, b -> compareHashes(a.hash, b.hash) }
                val runFile = File.createTempFile("avhi-run-", ".tmp", workDir)
                DataOutputStream(BufferedOutputStream(FileOutputStream(runFile), 64 * 1024)).use { out ->
                    for (entry in buffer) {
                        out.writeByte(entry.hash.size)
                        out.write(entry.hash)
                        val nameBytes = entry.name.toByteArray(Charsets.UTF_8)
                        out.writeShort(nameBytes.size)
                        out.write(nameBytes)
                    }
                }
                runs.add(runFile)
                buffer.clear()
            }.onFailure { failed = true }
        }

        /**
         * Fusiona y escribe [target] atómicamente. Devuelve el índice
         * abierto, o null si algo falló (el llamante usa el respaldo).
         */
        fun finish(
            target: File,
            fingerprint: SourceFingerprint,
            ignored: Set<String>
        ): DiskHashIndex? {
            if (failed) { cleanup(); return null }
            flushRun()
            if (failed) { cleanup(); return null }
            val tmp = File(target.parentFile, target.name + ".tmp")
            val result = runCatching {
                writeIndex(tmp, fingerprint, ignored)
                if (target.exists()) target.delete()
                check(tmp.renameTo(target)) { "rename del índice falló" }
                open(target, fingerprint)
            }.getOrNull()
            if (result == null) tmp.delete()
            cleanup()
            return result
        }

        fun abort() = cleanup()

        private fun cleanup() {
            runs.forEach { it.delete() }
            runs.clear()
            buffer.clear()
        }

        private class RunReader(file: File) {
            private val input = DataInputStream(BufferedInputStream(FileInputStream(file), 64 * 1024))
            var hash: ByteArray? = null
                private set
            var name: String = ""
                private set

            init { advance() }

            fun advance(): Boolean {
                val len = runCatching { input.readUnsignedByte() }.getOrNull()
                if (len == null) { hash = null; input.close(); return false }
                val bytes = ByteArray(len)
                input.readFully(bytes)
                val nameLen = input.readUnsignedShort()
                val nameBytes = ByteArray(nameLen)
                input.readFully(nameBytes)
                hash = bytes
                name = String(nameBytes, Charsets.UTF_8)
                return true
            }
        }

        private fun writeIndex(tmp: File, fingerprint: SourceFingerprint, ignored: Set<String>) {
            // 1) Fusión k-vías a un temporal intermedio ya deduplicado,
            //    contando por tipo y acumulando el Bloom.
            val merged = File.createTempFile("avhi-merged-", ".tmp", workDir)
            try {
                val counts = IntArray(3)
                val bloomBits = minOf(MAX_BLOOM_BITS, maxOf(65_536, collected * 10))
                val bloom = ByteArray((bloomBits + 7) / 8)
                val readers = runs.map { RunReader(it) }.filter { it.hash != null }
                val queue = PriorityQueue<RunReader> { a, b ->
                    compareHashes(a.hash!!, b.hash!!)
                }
                queue.addAll(readers)
                DataOutputStream(BufferedOutputStream(FileOutputStream(merged), 64 * 1024)).use { out ->
                    while (queue.isNotEmpty()) {
                        val first = queue.poll()
                        val hash = first.hash!!
                        var bestName = first.name
                        if (!first.advance()) { /* agotado */ } else queue.add(first)
                        // Mismo hash en otros tramos: nombre más relevante
                        while (queue.isNotEmpty() && compareHashes(queue.peek().hash!!, hash) == 0) {
                            val dup = queue.poll()
                            if (SignatureIndex.relevance(dup.name) >
                                SignatureIndex.relevance(bestName)
                            ) bestName = dup.name
                            if (dup.advance()) queue.add(dup)
                        }
                        if (bestName in ignored) continue
                        counts[typeOf(hash.size)]++
                        val (h1, h2) = bloomHashes(hash)
                        for (k in 0 until BLOOM_K) {
                            val bit = (((h1 + k.toLong() * h2) and Long.MAX_VALUE) % bloomBits).toInt()
                            bloom[bit ushr 3] =
                                (bloom[bit ushr 3].toInt() or (1 shl (bit and 7))).toByte()
                        }
                        out.writeByte(hash.size)
                        out.write(hash)
                        val nameBytes = bestName.toByteArray(Charsets.UTF_8)
                        out.writeShort(nameBytes.size)
                        out.write(nameBytes)
                    }
                }

                // 2) Escritura final: cabecera + secciones por tipo +
                //    nombres + Bloom. Los offsets de nombre se calculan
                //    en una pasada previa sobre el fusionado.
                val versionBytes = fingerprint.version.toByteArray(Charsets.UTF_8)
                val headerLen = HEADER_SIZE + versionBytes.size + 12 + 24 + 8 + 8 + 4
                val offsets = LongArray(3)
                var pos = headerLen.toLong()
                for (type in 0..2) {
                    offsets[type] = pos
                    pos += counts[type].toLong() * (HASH_LENS[type] + 4)
                }
                val namesOffset = pos
                // Tamaño del blob de nombres
                var namesSize = 0L
                forEachMerged(merged) { _, name ->
                    namesSize += 2 + name.toByteArray(Charsets.UTF_8).size
                }
                val bloomOffset = namesOffset + namesSize

                RandomAccessFile(tmp, "rw").use { raf ->
                    raf.setLength(0)
                    val head = ByteBuffer.allocate(headerLen).order(ByteOrder.BIG_ENDIAN)
                    head.putInt(MAGIC)
                    head.putInt(FORMAT_VERSION)
                    head.putLong(fingerprint.size)
                    head.putLong(fingerprint.mtime)
                    head.putShort(versionBytes.size.toShort())
                    head.put(versionBytes)
                    counts.forEach { head.putInt(it) }
                    offsets.forEach { head.putLong(it) }
                    head.putLong(namesOffset)
                    head.putLong(bloomOffset)
                    head.putInt(bloomBits)
                    raf.write(head.array())

                    // Dos pasadas secuenciales sobre el fusionado (va
                    // ordenado por tipo y hash): secciones y luego nombres.
                    // Sin seeks por entrada: generar el índice de main.cvd
                    // tarda segundos, no minutos.
                    var namePos = 0L
                    val sectionBuffer = java.io.ByteArrayOutputStream()
                    raf.seek(offsets[0])
                    forEachMerged(merged) { hash, name ->
                        sectionBuffer.write(hash)
                        sectionBuffer.write((namePos ushr 24).toInt() and 0xFF)
                        sectionBuffer.write((namePos ushr 16).toInt() and 0xFF)
                        sectionBuffer.write((namePos ushr 8).toInt() and 0xFF)
                        sectionBuffer.write(namePos.toInt() and 0xFF)
                        namePos += 2 + name.toByteArray(Charsets.UTF_8).size
                        if (sectionBuffer.size() > 1_000_000) {
                            raf.write(sectionBuffer.toByteArray())
                            sectionBuffer.reset()
                        }
                    }
                    if (sectionBuffer.size() > 0) raf.write(sectionBuffer.toByteArray())
                    raf.seek(namesOffset)
                    val nameBuffer = java.io.ByteArrayOutputStream()
                    forEachMerged(merged) { _, name ->
                        val nameBytes = name.toByteArray(Charsets.UTF_8)
                        nameBuffer.write((nameBytes.size ushr 8) and 0xFF)
                        nameBuffer.write(nameBytes.size and 0xFF)
                        nameBuffer.write(nameBytes)
                        if (nameBuffer.size() > 1_000_000) {
                            raf.write(nameBuffer.toByteArray())
                            nameBuffer.reset()
                        }
                    }
                    if (nameBuffer.size() > 0) raf.write(nameBuffer.toByteArray())
                    raf.seek(bloomOffset)
                    raf.write(bloom)
                    raf.fd.sync()
                }
            } finally {
                merged.delete()
            }
        }

        private fun forEachMerged(file: File, action: (ByteArray, String) -> Unit) {
            DataInputStream(BufferedInputStream(FileInputStream(file), 64 * 1024)).use { input ->
                while (true) {
                    val len = runCatching { input.readUnsignedByte() }.getOrNull() ?: break
                    val hash = ByteArray(len)
                    input.readFully(hash)
                    val nameLen = input.readUnsignedShort()
                    val nameBytes = ByteArray(nameLen)
                    input.readFully(nameBytes)
                    action(hash, String(nameBytes, Charsets.UTF_8))
                }
            }
        }

        private fun typeOf(hashLen: Int): Int = when (hashLen) {
            16 -> 0; 20 -> 1; else -> 2
        }
    }


    companion object {
        internal const val MAGIC = 0x41564849 // "AVHI"
        internal const val FORMAT_VERSION = 1
        internal val HASH_LENS = intArrayOf(16, 20, 32)
        internal const val BLOOM_K = 7
        internal const val MAX_BLOOM_BITS = 16 * 1024 * 1024 // 2 MB
        internal const val RUN_SIZE = 150_000

        fun fingerprintOf(file: File): SourceFingerprint {
            var version = ""
            runCatching {
                file.inputStream().use { input ->
                    val head = ByteArray(512)
                    val read = input.read(head)
                    if (read > 10 && String(head, 0, 10, Charsets.US_ASCII) == "ClamAV-VDB") {
                        // ClamAV-VDB:<fecha>:<versión>:<firmas>:...
                        version = String(head, 0, read, Charsets.US_ASCII)
                            .split(':').getOrNull(2)?.trim().orEmpty()
                    }
                }
            }
            return SourceFingerprint(file.length(), file.lastModified(), version)
        }

        /**
         * Abre el índice si existe, es válido y corresponde a [fingerprint];
         * null en cualquier otro caso (el llamante regenera o usa respaldo).
         */
        fun open(file: File, fingerprint: SourceFingerprint): DiskHashIndex? = runCatching {
            if (!file.isFile || file.length() < HEADER_SIZE) return null
            val channel = FileInputStream(file).channel
            val buffer = channel.map(FileChannel.MapMode.READ_ONLY, 0, file.length())
                .order(ByteOrder.BIG_ENDIAN)
            if (buffer.getInt(0) != MAGIC) return null
            if (buffer.getInt(4) != FORMAT_VERSION) return null
            val sourceSize = buffer.getLong(8)
            val sourceMtime = buffer.getLong(16)
            val versionLen = buffer.getShort(24).toInt() and 0xFFFF
            if (HEADER_SIZE + versionLen > file.length()) return null
            val versionBytes = ByteArray(versionLen)
            for (i in 0 until versionLen) versionBytes[i] = buffer.get(HEADER_SIZE + i)
            val version = String(versionBytes, Charsets.UTF_8)
            if (sourceSize != fingerprint.size || sourceMtime != fingerprint.mtime ||
                version != fingerprint.version
            ) return null
            var p = HEADER_SIZE + versionLen
            val counts = IntArray(3) { buffer.getInt(p + it * 4) }
            p += 12
            val offsets = LongArray(3) { buffer.getLong(p + it * 8) }
            p += 24
            val namesOffset = buffer.getLong(p); p += 8
            val bloomOffset = buffer.getLong(p); p += 8
            val bloomBits = buffer.getInt(p)
            // Validación estructural: secciones dentro del archivo y crecientes
            val fileLen = file.length()
            if (counts.any { it < 0 } || bloomBits < 0 || bloomBits > MAX_BLOOM_BITS) return null
            var expected = p + 4L
            for (type in 0..2) {
                if (offsets[type] != expected) return null
                expected += counts[type].toLong() * (HASH_LENS[type] + 4)
            }
            if (namesOffset != expected || bloomOffset < namesOffset || bloomOffset > fileLen) return null
            val bloomBytes = (bloomBits + 7) / 8
            if (bloomOffset + bloomBytes != fileLen) return null
            val bloom = ByteArray(bloomBytes)
            for (i in 0 until bloomBytes) bloom[i] = buffer.get((bloomOffset + i).toInt())
            DiskHashIndex(buffer, counts, offsets, namesOffset, bloom, bloomBits,
                sourceSize, sourceMtime, version)
        }.getOrNull()

        internal const val HEADER_SIZE = 26

        internal fun bloomHashes(hash: ByteArray): Pair<Long, Long> {
            var h1 = 0L
            var h2 = 0L
            for (i in 0 until 8) h1 = (h1 shl 8) or (hash[i].toLong() and 0xFF)
            for (i in 8 until 16) h2 = (h2 shl 8) or (hash[i].toLong() and 0xFF)
            // Positivos y h2 impar para el doble hashing
            return (h1 and Long.MAX_VALUE) to ((h2 and Long.MAX_VALUE) or 1L)
        }

        internal fun hexToBytes(hex: String): ByteArray? {
            if (hex.length % 2 != 0) return null
            val out = ByteArray(hex.length / 2)
            for (i in out.indices) {
                val hi = Character.digit(hex[i * 2], 16)
                val lo = Character.digit(hex[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }

        internal fun compareHashes(a: ByteArray, b: ByteArray): Int {
            // Orden total: primero por longitud (tipo), luego lexicográfico;
            // dentro de cada sección el orden es el lexicográfico del hash.
            if (a.size != b.size) return a.size - b.size
            for (i in a.indices) {
                val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (d != 0) return d
            }
            return 0
        }
    }
}
