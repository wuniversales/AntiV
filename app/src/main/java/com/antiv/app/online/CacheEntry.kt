package com.antiv.app.online

/**
 * Entrada de la caché por hash de [CloudCache], en formato texto puro
 * (sin Android) para poder testear la compatibilidad:
 *
 *  - v1 (hasta v1.4.2): `tipo|expira|motor|etiqueta|severidad`
 *  - v2:                `tipo|expira|motor|etiqueta|severidad|guardadoEn`
 *
 * La v1 no guardaba la fecha del veredicto, solo su caducidad. Como el
 * TTL de cada tipo es fijo, la fecha de guardado de una entrada v1 se
 * deriva exacta: `expira - TTL(tipo)`. Al reescribirla se guarda ya en
 * v2. Tipo: M = malicioso, C = limpio conocido, N = sin registro.
 */
data class CacheEntry(
    val code: String,
    val engineId: String,
    val label: String,
    val severityName: String,
    val storedAtMs: Long,
    val expiresAtMs: Long
)

object CacheEntryCodec {

    private const val HOUR = 3_600_000L
    private const val DAY = 24 * HOUR

    /** TTL por tipo de veredicto; única fuente para put() y para derivar la fecha v1. */
    fun ttlFor(code: String): Long = when (code) {
        "M" -> 7 * DAY
        "C" -> 3 * DAY
        "N" -> 6 * HOUR
        else -> 0L
    }

    fun encode(entry: CacheEntry): String =
        "${entry.code}|${entry.expiresAtMs}|${entry.engineId}|" +
            "${entry.label.replace('|', '/')}|${entry.severityName}|${entry.storedAtMs}"

    /** Entrada válida y no caducada en [nowMs], o null si no sirve. */
    fun decode(raw: String?, nowMs: Long): CacheEntry? {
        if (raw.isNullOrBlank()) return null
        val p = raw.split('|')
        if (p.size < 5) return null
        val code = p[0]
        if (ttlFor(code) == 0L) return null
        val expiresAt = p[1].toLongOrNull() ?: return null
        if (nowMs > expiresAt) return null
        // v2 trae la fecha; en v1 se deriva de la caducidad (TTL fijo)
        val storedAt = p.getOrNull(5)?.toLongOrNull()?.takeIf { it > 0 }
            ?: (expiresAt - ttlFor(code))
        return CacheEntry(
            code = code,
            engineId = p[2],
            label = p[3],
            severityName = p[4],
            storedAtMs = storedAt,
            expiresAtMs = expiresAt
        )
    }
}
