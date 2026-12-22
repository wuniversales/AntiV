package com.antiv.app.engine

/**
 * RONDA 3: validación DNS pura. Antes se reenviaba cualquier cosa y se
 * aceptaba la primera respuesta UDP que llegara, sin comprobar origen,
 * ID ni pregunta: en una LAN, otro equipo podía inyectar respuestas.
 */
object DnsValidation {

    /** Fin (exclusivo) de la sección Question, o -1 si está mal formada. */
    fun questionEnd(msg: ByteArray): Int {
        if (msg.size < 12) return -1
        val qd = u16(msg, 4)
        if (qd < 1) return -1
        var idx = 12
        repeat(qd) {
            while (true) {
                if (idx >= msg.size) return -1
                val len = msg[idx].toInt() and 0xFF
                if (len == 0) {
                    idx++
                    break
                }
                // Sin punteros de compresión en la pregunta de una consulta
                if (len > 63 || idx + 1 + len > msg.size) return -1
                idx += 1 + len
            }
            if (idx + 4 > msg.size) return -1
            idx += 4 // QTYPE + QCLASS
        }
        return idx
    }

    fun isWellFormedQuery(msg: ByteArray): Boolean =
        questionEnd(msg) > 0 && (msg[2].toInt() and 0x80) == 0

    /** La respuesta casa con la consulta: mismo ID, QR=1 y misma pregunta. */
    fun isMatchingResponse(query: ByteArray, response: ByteArray): Boolean {
        if (response.size < 12 || query.size < 12) return false
        if (response[0] != query[0] || response[1] != query[1]) return false
        if ((response[2].toInt() and 0x80) == 0) return false
        val qEnd = questionEnd(query)
        if (qEnd < 0 || response.size < qEnd) return false
        // Pregunta idéntica salvo mayúsculas del nombre (0x20 randomization)
        for (i in 12 until qEnd) {
            val a = query[i].toInt() and 0xFF
            val b = response[i].toInt() and 0xFF
            if (a == b) continue
            val la = if (a in 65..90) a + 32 else a
            val lb = if (b in 65..90) b + 32 else b
            if (la != lb) return false
        }
        return true
    }

    private fun u16(msg: ByteArray, off: Int): Int =
        ((msg[off].toInt() and 0xFF) shl 8) or (msg[off + 1].toInt() and 0xFF)
}
