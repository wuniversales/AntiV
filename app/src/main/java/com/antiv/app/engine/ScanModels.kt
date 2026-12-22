package com.antiv.app.engine

import com.antiv.app.data.db.EngineIds

/** Una app instalada que se va a analizar. */
data class AppTarget(
    val packageName: String,
    val label: String,
    val apkPaths: List<String>, // sourceDir + APKs de splits
    val isSystem: Boolean = false,
    val requestedPermissions: List<String> = emptyList(),
    /** v1.4.1: archivo personal (foto, vídeo, documento): solo se consulta el hash, NUNCA se sube */
    val hashOnly: Boolean = false
)

/** Estado del resultado de un análisis (v1.4.0). */
enum class ScanStatus { DETECTED, NO_MATCH, UNKNOWN_REPUTATION, NOT_SCANNED }

/** Riesgo por permisos: no es una detección de virus. */
data class PermissionRisk(val level: Level, val reasons: List<String>) {
    enum class Level { LOW, MEDIUM, HIGH }
}

/** Credenciales y activación de los motores online opcionales. */
data class OnlineConfig(
    val koodousEnabled: Boolean = false,
    val koodousToken: String = "",
    val virusTotalEnabled: Boolean = false,
    val virusTotalApiKey: String = "",
    val metaDefenderEnabled: Boolean = false,
    val metaDefenderKey: String = "",
    val kasperskyEnabled: Boolean = false,
    val kasperskyKey: String = "",
    val malwareBazaarEnabled: Boolean = false,
    val malwareBazaarKey: String = "",
    // v1.4.1: motores sin clave API. NordVPN consulta solo el hash (ON por
    // defecto); el resto SUBE el archivo completo (OFF por defecto) y puede
    // analizar cualquier tipo de archivo
    val nordVpnEnabled: Boolean = true,
    val jottiEnabled: Boolean = false,
    val drWebEnabled: Boolean = false,
    val clamAvOnlineEnabled: Boolean = false,
    val securezzEnabled: Boolean = false,
    val securezzEmail: String = "",
    val securezzPass: String = "",
    /** "both" | "offline" | "online" */
    val scanMode: String = "both",
    /** Opt-in: subir el archivo completo a motores online. Apagado por defecto. */
    val uploadFull: Boolean = false,
    val realtimeOnline: Boolean = true
) {
    val anyEngine: Boolean get() =
        nordVpnEnabled || jottiEnabled || drWebEnabled || clamAvOnlineEnabled ||
            securezzEnabled ||
            (koodousEnabled && koodousToken.isNotBlank()) ||
            (virusTotalEnabled && virusTotalApiKey.isNotBlank()) ||
            (metaDefenderEnabled && metaDefenderKey.isNotBlank()) ||
            (kasperskyEnabled && kasperskyKey.isNotBlank()) ||
            (malwareBazaarEnabled && malwareBazaarKey.isNotBlank())
}

/** Detección consolidada de un motor. */
data class Detection(
    val packageName: String?,
    val appLabel: String,
    val apkPath: String,
    val sha256: String,
    val engine: String, // EngineIds.CLAMAV | KOODOUS | VIRUSTOTAL
    val signature: String,
    val severity: Severity,
    /** Procedencia si el veredicto es online (motor/fecha/caché o fresco). */
    val provenance: VerdictProvenance? = null
)

/**
 * v1.2.5: nota de un motor en línea sobre el archivo analizado (sin registro,
 * muestra enviada para análisis, tamaño excedido). Se muestra al compartir
 * archivos; kind ∈ {missing, uploaded, too_large}.
 */
data class OnlineNote(val engine: String, val kind: String) {
    companion object {
        const val MISSING = "missing"
        const val UPLOADED = "uploaded"
        const val TOO_LARGE = "too_large"
        // v1.4.1: el servicio aceptó el archivo pero el análisis sigue en cola
        const val PENDING = "pending"
    }
}

/** Resultado del análisis de una app. */
/**
 * v1.4.2: resultado de UN motor/servicio sobre UN archivo, para el informe
 * detallado por motor (tarjeta por motor con todos los archivos).
 */
data class EngineOutcome(
    val engine: String,
    val kind: Kind,
    val detail: String = "",
    /**
     * Procedencia del veredicto online (motor, instante, caché o fresco);
     * en PENDING/UPLOADED es el instante de la subida en cola. Null en
     * resultados sin veredicto (error, cuota, tamaño) y en el motor local.
     */
    val provenance: VerdictProvenance? = null
) {
    enum class Kind {
        CLEAN, DETECTED, NOT_FOUND, RATE_LIMITED, FAILED,
        TOO_LARGE, UPLOADED, PENDING, INCONCLUSIVE, NOT_CONSULTED
    }
}

data class ScanItemResult(
    val target: AppTarget,
    val sha256: String?,
    val detections: List<Detection>,
    val error: String?,
    val onlineNotes: List<OnlineNote> = emptyList(),
    /** Ningún motor (local ni nube) conoce el archivo: sin reputación */
    val reputationUnknown: Boolean = false,
    /** No se analizó (sin motores disponibles) */
    val notScanned: Boolean = false,
    /** Riesgo por permisos (aparte de "virus") */
    val risk: PermissionRisk? = null,
    /** v1.4.2: resultado por motor (informe detallado) */
    val engineResults: List<EngineOutcome> = emptyList()
) {
    val status: ScanStatus get() = when {
        detections.isNotEmpty() -> ScanStatus.DETECTED
        error != null || notScanned -> ScanStatus.NOT_SCANNED
        reputationUnknown -> ScanStatus.UNKNOWN_REPUTATION
        else -> ScanStatus.NO_MATCH
    }
    val isDetected: Boolean get() = detections.isNotEmpty()
    val isClean: Boolean get() = status == ScanStatus.NO_MATCH
}

/** Niveles de severidad asignados por heurística. */
enum class Severity {
    HIGH, MEDIUM, LOW;

    companion object {
        private val highKeywords = listOf(
            "trojan", "ransom", "spy", "rootkit", "backdoor", "worm",
            "dropper", "stealer", "keylogger", "miner", "banker", "exploit"
        )

        fun forSignature(signature: String): Severity {
            val lower = signature.lowercase()
            return if (highKeywords.any { lower.contains(it) }) HIGH else MEDIUM
        }

        fun forVirusTotal(malicious: Int): Severity = if (malicious >= 10) HIGH else MEDIUM
    }
}

/** Resumen agregado de un escaneo completo. */
data class ScanRunSummary(
    val appsScanned: Int = 0,
    val detections: Int = 0,
    val sessionId: Long = 0,
    val cancelled: Boolean = false,
    val error: String? = null
)
