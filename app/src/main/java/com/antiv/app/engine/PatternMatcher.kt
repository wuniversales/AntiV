package com.antiv.app.engine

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

    /** Escanea [bytes] contra los patrones y entrega cada nombre que coincida. */
    fun scan(bytes: ByteArray, patterns: List<SignatureIndex.HexPattern>, onHit: (String) -> Unit) {
        if (bytes.isEmpty() || patterns.isEmpty()) return
        val table = HashMap<Int, ArrayList<Int>>(patterns.size * 2)
        patterns.forEachIndexed { idx, pattern ->
            if (pattern.bytes.size >= 3) {
                val key = keyOf(pattern.bytes, 0)
                table.getOrPut(key) { ArrayList() }.add(idx)
            }
        }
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
