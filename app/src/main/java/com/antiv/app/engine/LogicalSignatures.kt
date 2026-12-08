package com.antiv.app.engine

/**
 * v1.3.14: firmas lógicas de ClamAV (.ldb/.ldu) y firmas hexadecimales con
 * comodines (.ndb) para ANDROID.
 *
 * Alcance deliberadamente limitado (solo lo que se sabe evaluar bien):
 *  - Solo se cargan firmas cuyo nombre es de Android (ver
 *    [SignatureIndex.isAndroidSig]): en las bases reales son ~300 de más de
 *    300.000 líneas, así que el coste en memoria y tiempo es pequeño.
 *  - Objetivo (Target) 0 y contenedor ZIP: se evalúan sobre cada entrada
 *    interna del APK (AndroidManifest.xml, classes.dex, recursos…).
 *  - Subfirmas: bytes hexadecimales, comodines "??" y saltos fijos "{n}".
 *  - Expresiones: "&", "|", paréntesis y recuentos ">n", "<n", "=n" sobre una
 *    subfirma. No se mezclan "&" y "|" sin paréntesis.
 *  - Cualquier firma con sintaxis no soportada (PCRE, offsets, modificadores
 *    "::", "*", "{n-m}", alternancias, Intermediates…) se DESCARTA entera:
 *    nunca se evalúa a medias, para no inventar detecciones.
 */
class LogicalSig(
    val name: String,
    val subs: List<Sub>,
    val expr: Expr,
    val minSize: Long = 0,
    val maxSize: Long = Long.MAX_VALUE
) {
    /** Subfirma: [mask] null = todos los bytes fijos; mask[i] == 0 = comodín. */
    class Sub(val bytes: ByteArray, val mask: ByteArray?, val offset: Int = -1) {
        /** Posición del primer bloque de 3 bytes fijos consecutivos (ancla), o -1. */
        val anchor: Int = findAnchor()

        private fun findAnchor(): Int {
            var i = 0
            while (i + 3 <= bytes.size) {
                if (isFixed(i) && isFixed(i + 1) && isFixed(i + 2)) return i
                i++
            }
            return -1
        }

        private fun isFixed(i: Int) = mask == null || mask[i].toInt() != 0

        fun matchesAt(data: ByteArray, pos: Int): Boolean {
            if (pos < 0 || pos + bytes.size > data.size) return false
            for (i in bytes.indices) {
                if (isFixed(i) && data[pos + i] != bytes[i]) return false
            }
            return true
        }
    }

    /** Expresión lógica sobre los recuentos de coincidencias de cada subfirma. */
    sealed interface Expr {
        fun eval(counts: IntArray): Boolean
    }

    /** op: ' ' (presente), '>', '<' o '='. */
    class Leaf(val index: Int, val op: Char, val n: Int) : Expr {
        override fun eval(counts: IntArray): Boolean {
            val c = counts.getOrElse(index) { 0 }
            return when (op) {
                '>' -> c > n
                '<' -> c < n
                '=' -> c == n
                else -> c > 0
            }
        }
    }

    class And(val parts: List<Expr>) : Expr {
        override fun eval(counts: IntArray): Boolean = parts.all { it.eval(counts) }
    }

    class Or(val parts: List<Expr>) : Expr {
        override fun eval(counts: IntArray): Boolean = parts.any { it.eval(counts) }
    }
}

/** Índice de firmas lógicas con filtro rápido por prefijo de 3 bytes. */
class LogicalIndex(val sigs: List<LogicalSig>) {

    val size: Int get() = sigs.size

    // prefijo de 3 bytes -> pares (firma, subfirma)
    private val table = HashMap<Int, ArrayList<IntArray>>()
    // filtro de 2^24 bits (2 MB) para descartar casi todas las posiciones sin
    // tocar el HashMap (evita crear objetos Int en el bucle caliente)
    private val filter = LongArray(1 shl 18)

    init {
        sigs.forEachIndexed { s, sig ->
            sig.subs.forEachIndexed { u, sub ->
                val a = sub.anchor
                if (a >= 0) {
                    val key = key(sub.bytes, a)
                    table.getOrPut(key) { ArrayList() }.add(intArrayOf(s, u))
                    filter[key ushr 6] = filter[key ushr 6] or (1L shl (key and 63))
                }
            }
        }
    }

    private fun key(b: ByteArray, p: Int): Int =
        ((b[p].toInt() and 0xFF) shl 16) or ((b[p + 1].toInt() and 0xFF) shl 8) or (b[p + 2].toInt() and 0xFF)

    /** Evalúa todas las firmas sobre los bytes de UNA entrada del APK. */
    fun scan(data: ByteArray, onHit: (String) -> Unit) {
        if (sigs.isEmpty() || data.size < 3) return
        var counts: HashMap<Int, IntArray>? = null
        var pos = 0
        val last = data.size - 3
        while (pos <= last) {
            val k = ((data[pos].toInt() and 0xFF) shl 16) or
                ((data[pos + 1].toInt() and 0xFF) shl 8) or
                (data[pos + 2].toInt() and 0xFF)
            if ((filter[k ushr 6] ushr (k and 63)) and 1L != 0L) {
                val candidates = table[k]
                if (candidates != null) {
                    for (c in candidates) {
                        val sig = sigs[c[0]]
                        val sub = sig.subs[c[1]]
                        val start = pos - sub.anchor
                        // offset absoluto desde el inicio de la entrada ("0:…")
                        if (sub.offset >= 0 && start != sub.offset) continue
                        if (sub.matchesAt(data, start)) {
                            if (counts == null) counts = HashMap()
                            val arr = counts.getOrPut(c[0]) { IntArray(sig.subs.size) }
                            if (arr[c[1]] < MAX_COUNT) arr[c[1]]++
                        }
                    }
                }
            }
            pos++
        }
        val hits = counts ?: return
        for ((sigIndex, arr) in hits) {
            val sig = sigs[sigIndex]
            if (data.size.toLong() < sig.minSize || data.size.toLong() > sig.maxSize) continue
            if (sig.expr.eval(arr)) onHit(sig.name)
        }
    }

    companion object {
        private const val MAX_COUNT = 1000
        val EMPTY = LogicalIndex(emptyList())
    }
}

/** Parser de líneas .ldb y de patrones .ndb con comodines. */
object LogicalSigParser {

    private const val MAX_SUBS = 32
    private const val MAX_SUB_BYTES = 256

    /** Línea .ldb: Nombre;Objetivo;Expresión;Sub0;Sub1;… o null si no se soporta. */
    fun parseLdb(line: String): LogicalSig? {
        val parts = line.split(';')
        if (parts.size < 4) return null
        val name = parts[0].trim()
        if (name.isEmpty()) return null
        val target = parseTarget(parts[1]) ?: return null
        val subCount = parts.size - 3
        if (subCount > MAX_SUBS) return null
        val subs = ArrayList<LogicalSig.Sub>(subCount)
        for (i in 3 until parts.size) {
            subs.add(parseSub(parts[i]) ?: return null)
        }
        val expr = parseExpr(parts[2].trim(), subs.size) ?: return null
        return LogicalSig(name, subs, expr, target.first, target.second)
    }

    /** Firma .ndb (offset "*", tipo 0) con comodines: una sola subfirma. */
    fun fromWildcardHex(name: String, hex: String): LogicalSig? {
        val sub = parseSub(hex) ?: return null
        if (sub.anchor < 0) return null
        return LogicalSig(name, listOf(sub), LogicalSig.Leaf(0, ' ', 0))
    }

    /** Bloque de objetivo: devuelve (tamañoMín, tamañoMáx) o null si no aplica. */
    private fun parseTarget(block: String): Pair<Long, Long>? {
        var targetType: String? = null
        var container: String? = null
        var min = 0L
        var max = Long.MAX_VALUE
        for (raw in block.split(',')) {
            val item = raw.trim()
            if (item.isEmpty()) continue
            val key = item.substringBefore(':').trim()
            val value = item.substringAfter(':', "").trim()
            when (key) {
                "Target" -> targetType = value
                "Container" -> container = value
                "Engine" -> Unit // versión del motor: no se filtra
                "FileSize" -> {
                    val range = value.split('-')
                    if (range.size != 2) return null
                    min = range[0].toLongOrNull() ?: return null
                    max = range[1].toLongOrNull() ?: return null
                }
                else -> return null // Intermediates, IconGroup, Handler…
            }
        }
        if (targetType != "0") return null
        if (container != null && container != "CL_TYPE_ZIP") return null
        return min to max
    }

    /**
     * Subfirma hex con "??" y "{n}"; admite offset absoluto "N:" y los
     * modificadores "::a" (ASCII) y "::w" (UTF-16). null ante cualquier otra
     * sintaxis (offsets EOF/EP, "::i", "::aw", rangos, alternancias…).
     */
    fun parseSub(raw: String): LogicalSig.Sub? {
        var s = raw.trim()
        if (s.isEmpty()) return null
        var wide = false
        if (s.contains("::")) {
            val mod = s.substringAfter("::")
            s = s.substringBefore("::")
            when (mod) {
                "a" -> Unit
                "w" -> wide = true
                else -> return null
            }
        }
        var offset = -1
        if (s.contains(':')) {
            offset = s.substringBefore(':').toIntOrNull() ?: return null
            if (offset < 0) return null
            s = s.substringAfter(':')
        }
        if (s.isEmpty()) return null
        val bytes = ArrayList<Byte>()
        val mask = ArrayList<Byte>()
        var wild = false
        var i = 0
        while (i < s.length) {
            val c = s[i]
            when {
                c == '?' -> {
                    if (i + 1 >= s.length || s[i + 1] != '?') return null // "a?"/"?a" no soportado
                    bytes.add(0); mask.add(0); wild = true
                    i += 2
                }
                c == '{' -> {
                    val end = s.indexOf('}', i)
                    if (end < 0) return null
                    val n = s.substring(i + 1, end).toIntOrNull() ?: return null // {n-m} no soportado
                    if (n <= 0 || n > 64) return null
                    repeat(n) { bytes.add(0); mask.add(0) }
                    wild = true
                    i = end + 1
                }
                Character.digit(c, 16) >= 0 -> {
                    if (i + 1 >= s.length) return null
                    val hi = Character.digit(c, 16)
                    val lo = Character.digit(s[i + 1], 16)
                    if (lo < 0) return null
                    bytes.add(((hi shl 4) or lo).toByte()); mask.add(0xFF.toByte())
                    i += 2
                }
                else -> return null
            }
            if (bytes.size > MAX_SUB_BYTES) return null
        }
        if (wide) {
            // UTF-16LE: cada byte va seguido de 0x00 fijo
            val wb = ArrayList<Byte>(bytes.size * 2)
            val wm = ArrayList<Byte>(bytes.size * 2)
            for (k in bytes.indices) {
                wb.add(bytes[k]); wm.add(mask[k])
                wb.add(0); wm.add(0xFF.toByte())
            }
            bytes.clear(); bytes.addAll(wb)
            mask.clear(); mask.addAll(wm)
            wild = true
        }
        if (bytes.size < 4 || bytes.size > MAX_SUB_BYTES) return null
        val sub = LogicalSig.Sub(bytes.toByteArray(), if (wild) mask.toByteArray() else null, offset)
        return if (sub.anchor >= 0) sub else null
    }

    // ---- Expresiones -----------------------------------------------------

    private class Cursor(val text: String, var pos: Int = 0, val subCount: Int)

    fun parseExpr(text: String, subCount: Int): LogicalSig.Expr? {
        if (text.isEmpty()) return null
        val cur = Cursor(text, 0, subCount)
        val expr = parseGroup(cur) ?: return null
        return if (cur.pos == text.length) expr else null
    }

    /** group := term ( op term )*  con un único tipo de operador por nivel. */
    private fun parseGroup(cur: Cursor): LogicalSig.Expr? {
        val terms = ArrayList<LogicalSig.Expr>()
        var op: Char? = null
        terms.add(parseTerm(cur) ?: return null)
        while (cur.pos < cur.text.length && (cur.text[cur.pos] == '&' || cur.text[cur.pos] == '|')) {
            val c = cur.text[cur.pos]
            if (op == null) op = c else if (op != c) return null
            cur.pos++
            terms.add(parseTerm(cur) ?: return null)
        }
        return when {
            terms.size == 1 -> terms[0]
            op == '&' -> LogicalSig.And(terms)
            else -> LogicalSig.Or(terms)
        }
    }

    private fun parseTerm(cur: Cursor): LogicalSig.Expr? {
        if (cur.pos >= cur.text.length) return null
        if (cur.text[cur.pos] == '(') {
            cur.pos++
            val inner = parseGroup(cur) ?: return null
            if (cur.pos >= cur.text.length || cur.text[cur.pos] != ')') return null
            cur.pos++
            // "(…)>n" (recuento sobre un grupo) no se soporta
            if (cur.pos < cur.text.length && cur.text[cur.pos] in "<>=") return null
            return inner
        }
        val start = cur.pos
        while (cur.pos < cur.text.length && cur.text[cur.pos].isDigit()) cur.pos++
        if (start == cur.pos) return null
        val index = cur.text.substring(start, cur.pos).toIntOrNull() ?: return null
        if (index >= cur.subCount) return null
        if (cur.pos < cur.text.length && cur.text[cur.pos] in "<>=") {
            val op = cur.text[cur.pos]
            cur.pos++
            val ns = cur.pos
            while (cur.pos < cur.text.length && cur.text[cur.pos].isDigit()) cur.pos++
            if (ns == cur.pos) return null
            val n = cur.text.substring(ns, cur.pos).toIntOrNull() ?: return null
            // "N>k,m" (coincidencias distintas) no se soporta
            if (cur.pos < cur.text.length && cur.text[cur.pos] == ',') return null
            return LogicalSig.Leaf(index, op, n)
        }
        return LogicalSig.Leaf(index, ' ', 0)
    }
}
