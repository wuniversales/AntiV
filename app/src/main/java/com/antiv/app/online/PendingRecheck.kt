package com.antiv.app.online

/**
 * Subida en cola de un veredicto: un motor aceptó el archivo pero el
 * análisis no terminó («en cola/analizando») o la muestra se envió para
 * análisis futuro (motores con clave). Sin este registro el veredicto se
 * perdía salvo que el usuario reescaneara; con él, un worker re-consulta
 * después y actualiza el resultado (detección + notificación si sale
 * malicioso, cierre silencioso si sale limpio).
 *
 * Lógica pura (sin Android) para testear estados, backoff y caducidad.
 * El registro vive en las mismas SharedPreferences que la caché por hash
 * (clave `p:<sha256>`), no en Room: es estado efímero de la nube, no
 * historial, y así no hace falta migración para él.
 */
data class PendingUpload(
    val sha256: String,
    /** Motor que aceptó el archivo (EngineIds.*). */
    val engineId: String,
    val queuedAtMs: Long,
    /** Re-consultas ya hechas sin veredicto. */
    val attempts: Int = 0,
    /** Próxima re-consulta debida. */
    val nextDueMs: Long,
    /**
     * Token para retomar el sondeo en el mismo servicio (id de trabajo de
     * Jotti, código de resultados de ClamAV online). Vacío en motores con
     * clave: su re-consulta es por hash en la cadena habitual.
     */
    val resumeToken: String = "",
    val label: String = "",
    val apkPath: String = "",
    val packageName: String = ""
) {
    /**
     * Re-subida del mismo hash antes de resolver: conserva antigüedad e
     * intentos (la caducidad no se reinicia reescaneando) y actualiza
     * motor/token/datos de presentación con los más recientes.
     */
    fun mergedWith(newer: PendingUpload): PendingUpload = copy(
        engineId = newer.engineId,
        resumeToken = newer.resumeToken,
        label = newer.label.ifBlank { label },
        apkPath = newer.apkPath.ifBlank { apkPath },
        packageName = newer.packageName.ifBlank { packageName }
    )

    fun encode(): String = listOf(
        "1", sha256, engineId, queuedAtMs.toString(), attempts.toString(),
        nextDueMs.toString(), resumeToken, label, apkPath, packageName
    ).joinToString("|") { escape(it) }

    companion object {
        private fun escape(s: String): String =
            s.replace("%", "%25").replace("|", "%7C").replace("\n", "%0A")

        private fun unescape(s: String): String =
            s.replace("%0A", "\n").replace("%7C", "|").replace("%25", "%")

        fun decode(raw: String?): PendingUpload? {
            if (raw.isNullOrBlank()) return null
            val p = raw.split('|').map { unescape(it) }
            if (p.size < 10 || p[0] != "1") return null
            val queuedAt = p[3].toLongOrNull() ?: return null
            val attempts = p[4].toIntOrNull() ?: return null
            val nextDue = p[5].toLongOrNull() ?: return null
            if (p[1].isBlank() || p[2].isBlank()) return null
            return PendingUpload(
                sha256 = p[1], engineId = p[2], queuedAtMs = queuedAt,
                attempts = attempts, nextDueMs = nextDue, resumeToken = p[6],
                label = p[7], apkPath = p[8], packageName = p[9]
            )
        }
    }
}

/** Resultado de una re-consulta de un pendiente. */
enum class RecheckOutcome {
    DETECTED, CLEAN,

    /** Sigue sin veredicto (en cola o ningún motor lo conoce aún). */
    STILL_PENDING,

    /** La re-consulta falló (red, token caducado, cuota…). */
    FAILED
}

/** Qué hacer con el pendiente tras una re-consulta. */
sealed class RecheckTransition {
    /** Veredicto obtenido: se retira del registro. */
    data object Resolved : RecheckTransition()

    /** Sin veredicto todavía: se guarda actualizado para el siguiente intento. */
    data class Retry(val entry: PendingUpload) : RecheckTransition()

    /** Caducado (demasiados intentos o demasiado viejo): se retira sin veredicto. */
    data object Dropped : RecheckTransition()
}

object RecheckPolicy {

    /** Primera re-consulta: a los 15 min de la subida. */
    const val FIRST_DELAY_MS = 15 * 60_000L

    /** Tope del backoff entre re-consultas. */
    const val MAX_DELAY_MS = 6 * 3_600_000L

    /** Un pendiente más viejo que esto se abandona (el servicio ya no lo tendrá). */
    const val MAX_AGE_MS = 7 * 24 * 3_600_000L

    const val MAX_ATTEMPTS = 12

    /** Espera antes de la re-consulta número [attempts] (0 = la primera). */
    fun delayForAttempt(attempts: Int): Long {
        var delay = FIRST_DELAY_MS
        repeat(attempts.coerceIn(0, 20)) {
            delay = (delay * 2).coerceAtMost(MAX_DELAY_MS)
        }
        return delay
    }

    fun initialNextDue(queuedAtMs: Long): Long = queuedAtMs + delayForAttempt(0)

    fun isExpired(entry: PendingUpload, nowMs: Long): Boolean =
        entry.attempts >= MAX_ATTEMPTS || nowMs - entry.queuedAtMs > MAX_AGE_MS

    fun isDue(entry: PendingUpload, nowMs: Long): Boolean =
        !isExpired(entry, nowMs) && nowMs >= entry.nextDueMs

    fun onOutcome(
        entry: PendingUpload,
        outcome: RecheckOutcome,
        nowMs: Long
    ): RecheckTransition = when (outcome) {
        RecheckOutcome.DETECTED, RecheckOutcome.CLEAN -> RecheckTransition.Resolved
        RecheckOutcome.STILL_PENDING, RecheckOutcome.FAILED -> {
            val attempts = entry.attempts + 1
            val updated = entry.copy(
                attempts = attempts,
                nextDueMs = nowMs + delayForAttempt(attempts),
                // Un fallo al retomar el sondeo suele ser token caducado:
                // el siguiente intento va por hash, sin token.
                resumeToken = if (outcome == RecheckOutcome.FAILED) "" else entry.resumeToken
            )
            if (isExpired(updated, nowMs)) RecheckTransition.Dropped
            else RecheckTransition.Retry(updated)
        }
    }
}
