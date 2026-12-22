package com.antiv.app.engine

import java.io.InputStream

/**
 * Búsqueda de firmas hexadecimales con pre-filtro de 3 bytes:
 * indexa los primeros 3 bytes de cada patrón en una tabla hash para
 * descartar el 99.99% de posiciones sin recorrer todo el patrón.
 * Rápido y con poca memoria (los patrones completos solo se comparan
 * cuando el pre-filtro coincide).
 */
object PatternMatcher {

    private const val WINDOW = 64 * 1024
    private const val OVERLAP = 63 // máxima longitud útil de patrón - 1

    // Caché de la tabla de prefijos: antes se reconstruía en CADA llamada
    // (cada entrada de cada APK, cada bloque de archivo) recorriendo los
    // ~15 000 patrones. La lista de patrones del índice es estable entre
    // recargas de bases, así que se reutiliza por identidad.
    @Volatile private var cachedFor: List<SignatureIndex.HexPattern>? = null
    @Volatile private var cachedTable: Map<Int, List<Int>> = emptyMap()

    private fun tableFor(patterns: List<SignatureIndex.HexPattern>): Map<Int, List<Int>> {
        if (cachedFor === patterns) return cachedTable
        synchronized(this) {
            if (cachedFor === patterns) return cachedTable
            val table = HashMap<Int, ArrayList<Int>>(patterns.size * 2)
            patterns.forEachIndexed { idx, pattern ->
                if (pattern.bytes.size >= 3) {
                    table.getOrPut(keyOf(pattern.bytes, 0)) { ArrayList() }.add(idx)
                }
            }
            cachedTable = table
            cachedFor = patterns
            return table
        }
    }

    /** Escanea [bytes] contra los patrones y entrega cada nombre que coincida. */
    fun scan(bytes: ByteArray, patterns: List<SignatureIndex.HexPattern>, onHit: (String) -> Unit) {
        if (bytes.isEmpty() || patterns.isEmpty()) return
        val table = tableFor(patterns)
        if (table.isEmpty()) return

        var offset = 0
        while (offset < bytes.size) {
            val end = minOf(bytes.size, offset + WINDOW)
            val start = if (offset == 0) 0 else offset - OVERLAP
            var pos = start
            while (pos <= end - 3) {
                val key = ((bytes[pos].toInt() and 0xFF) shl 16) or
                    ((bytes[pos + 1].toInt() and 0xFF) shl 8) or
                    (bytes[pos + 2].toInt() and 0xFF)
                val candidates = table[key]
                if (candidates != null) {
                    for (idx in candidates) {
                        val pattern = patterns[idx].bytes
                        if (pos + pattern.size <= bytes.size && matchesAt(bytes, pos, pattern)) {
                            onHit(patterns[idx].name)
                        }
                    }
                }
                pos++
            }
            if (end >= bytes.size) break
            offset = end
        }
    }

    /**
     * Escanea un stream por bloques con solape (para entradas ZIP grandes
     * que no caben en memoria): memoria acotada a ~[blockBytes] + solape.
     * El solape es el patrón más largo - 1, así ningún patrón que cruce el
     * borde entre bloques se pierde; puede reportar el mismo nombre dos
     * veces si cae en el solape (el llamador deduplica). [onBytes] recibe
     * cada bloque leído (sin solape) para hashes en la misma pasada.
     * Devuelve false si se canceló.
     */
    fun scanStream(
        input: InputStream,
        patterns: List<SignatureIndex.HexPattern>,
        blockBytes: Int = 4 * 1024 * 1024,
        isCancelled: () -> Boolean = { false },
        onBytes: (ByteArray, Int) -> Unit = { _, _ -> },
        onHit: (String) -> Unit
    ): Boolean {
        val overlap = ((patterns.maxOfOrNull { it.bytes.size } ?: 1) - 1).coerceIn(0, blockBytes / 2)
        var carry = ByteArray(0)
        val buf = ByteArray(blockBytes)
        while (true) {
            if (isCancelled()) return false
            var n = 0
            while (n < buf.size) {
                val r = input.read(buf, n, buf.size - n)
                if (r < 0) break
                n += r
            }
            if (n <= 0) break
            onBytes(buf, n)
            val data = if (carry.isEmpty()) buf.copyOf(n) else carry + buf.copyOf(n)
            scan(data, patterns, onHit)
            carry = if (n < buf.size || overlap == 0) ByteArray(0)
                else data.copyOfRange(data.size - overlap, data.size)
            if (n < buf.size) break
        }
        return true
    }

    private fun keyOf(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 16) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
            (bytes[offset + 2].toInt() and 0xFF)

    private fun matchesAt(bytes: ByteArray, pos: Int, pattern: ByteArray): Boolean {
        for (i in pattern.indices) {
            if (bytes[pos + i] != pattern[i]) return false
        }
        return true
    }
}
