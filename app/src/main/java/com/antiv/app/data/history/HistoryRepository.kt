package com.antiv.app.data.history

import com.antiv.app.data.db.AllowlistEntity
import com.antiv.app.data.db.AllowlistDao
import com.antiv.app.data.db.DetectionDao
import com.antiv.app.data.db.DetectionEntity
import com.antiv.app.data.db.ScanSessionEntity
import com.antiv.app.data.db.ScannedAppEntity
import com.antiv.app.engine.PermissionRisk
import com.antiv.app.engine.ScanItemResult
import com.antiv.app.engine.ScanStatus
import com.antiv.app.data.db.SessionStatus
import com.antiv.app.data.db.SessionTypes
import kotlinx.coroutines.flow.Flow

/**
 * Fachada sobre Room para el historial de escaneos, las detecciones y la
 * lista de confianza.
 */
class HistoryRepository(
    private val detectionDao: DetectionDao,
    private val allowlistDao: AllowlistDao
) {

    private val historyDao = detectionDao

    // ---- Sesiones -----------------------------------------------------------

    fun sessions(): Flow<List<ScanSessionEntity>> = historyDao.sessions()

    fun latestSession(): Flow<ScanSessionEntity?> = historyDao.latestSession()

    fun pendingDetections(): Flow<List<DetectionEntity>> = historyDao.pendingDetections()

    fun pendingDetectionCount(): Flow<Int> = historyDao.pendingDetectionCount()

    fun detectionsForSession(sessionId: Long): Flow<List<DetectionEntity>> =
        historyDao.detectionsForSession(sessionId)

    fun scannedAppsForSession(sessionId: Long): Flow<List<ScannedAppEntity>> =
        historyDao.scannedAppsForSession(sessionId)

    /**
     * v1.4.1: guarda de forma compacta TODAS las apps analizadas de la sesión
     * (limpias incluidas): paquete, nombre, veredicto, riesgo por permisos y
     * método. Tope por sesión para no inflar la base de datos; la poda del
     * historial (caducidad / máximo de sesiones) las borra junto a la sesión.
     * [scanMode]: "offline" | "online" | "both" (modo efectivo de la tirada).
     */
    suspend fun saveScannedApps(sessionId: Long, items: List<ScanItemResult>, scanMode: String) {
        if (sessionId <= 0L || items.isEmpty()) return
        val rows = items.asSequence().distinctBy { it.target.packageName.ifBlank { it.target.label } }
            .take(MAX_SCANNED_APPS_PER_SESSION).map { r ->
                val verdict = when (r.status) {
                    ScanStatus.NO_MATCH -> 0
                    ScanStatus.DETECTED -> 1
                    ScanStatus.UNKNOWN_REPUTATION -> 2
                    ScanStatus.NOT_SCANNED -> 3
                }
                val risk = when (r.risk?.level) {
                    null -> -1
                    PermissionRisk.Level.LOW -> 0
                    PermissionRisk.Level.MEDIUM -> 1
                    PermissionRisk.Level.HIGH -> 2
                }
                val method = if (verdict == 3) 0 else when (scanMode) {
                    "offline" -> 1
                    "online" -> 2
                    else -> 3
                }
                ScannedAppEntity(
                    sessionId = sessionId,
                    packageName = r.target.packageName,
                    label = r.target.label.take(80),
                    verdict = verdict,
                    risk = risk,
                    method = method
                )
            }.toList()
        runCatching { historyDao.insertScannedApps(rows) }
    }

    suspend fun purgeKnownFalsePositives(): Int = historyDao.deleteKnownFalsePositives()

    suspend fun startSession(type: String): Long =
        historyDao.insertSession(ScanSessionEntity(startedAt = System.currentTimeMillis(), type = type))

    suspend fun finishSession(id: Long, appsScanned: Int, detections: Int, cancelled: Boolean) {
        historyDao.finishSession(
            id = id,
            finishedAt = System.currentTimeMillis(),
            apps = appsScanned,
            detections = detections,
            status = if (cancelled) SessionStatus.CANCELLED else SessionStatus.COMPLETED
        )
        // v1.2.3: cada sesión terminada aplica la retención configurada
        runCatching { applyRetention() }
    }

    suspend fun addDetection(
        sessionId: Long,
        packageName: String?,
        appLabel: String,
        apkPath: String,
        sha256: String,
        engine: String,
        signature: String,
        severity: String,
        // Procedencia del veredicto online (0 / "" si local o no consta)
        verdictAt: Long = 0,
        verdictSource: String = ""
    ): Long = historyDao.insertDetection(
        DetectionEntity(
            sessionId = sessionId,
            packageName = packageName,
            appLabel = appLabel,
            apkPath = apkPath,
            sha256 = sha256,
            engine = engine,
            signature = signature,
            severity = severity,
            detectedAt = System.currentTimeMillis(),
            verdictAt = verdictAt,
            verdictSource = verdictSource
        )
    )

    /** ¿Ya hay una detección pendiente de este hash+motor? (dedupe recheck) */
    suspend fun hasPendingDetection(sha256: String, engine: String): Boolean =
        historyDao.pendingCountForShaEngine(sha256, engine) > 0

    // v1.2.4: acción aplicada a TODAS las detecciones de un mismo archivo
    // (un archivo puede tener varias amenazas: ClamAV + Koodous + VirusTotal)
    suspend fun markShaTrusted(sha: String) = historyDao.markShaTrusted(sha)

    suspend fun markShaDeleted(sha: String) = historyDao.markShaDeleted(sha)

    suspend fun markPackageUninstalled(packageName: String) =
        historyDao.markPackageUninstalled(packageName)

    // ---- Gestión del historial (v1.2.3) -------------------------------------

    /** Elimina una sesión concreta y sus detecciones. */
    suspend fun deleteSession(sessionId: Long) {
        historyDao.deleteDetectionsForSession(sessionId)
        historyDao.deleteScannedForSession(sessionId)
        historyDao.deleteSessionById(sessionId)
    }

    /** Elimina todo el historial (sesiones y detecciones). */
    suspend fun clearAll() {
        historyDao.deleteAllDetections()
        historyDao.deleteAllScanned()
        historyDao.deleteAllSessions()
    }

    /**
     * v1.2.3: aplica la retención configurada en Ajustes → Configuración
     * general → Historial: caducidad en días (0 = ilimitado) y número máximo
     * de sesiones a conservar (0 = ilimitado). Se ejecuta al terminar cada
     * escaneo, al arrancar la app y al cambiar los ajustes.
     */
    suspend fun applyRetention() {
        val settings = com.antiv.app.ServiceLocator.settingsRepository.settingsBlocking()
        if (settings.historyExpiryDays > 0) {
            val cutoff = System.currentTimeMillis() - settings.historyExpiryDays * 86_400_000L
            historyDao.deleteDetectionsBefore(cutoff)
            historyDao.deleteScannedBefore(cutoff)
            historyDao.deleteSessionsBefore(cutoff)
        }
        if (settings.historyMaxEntries > 0) {
            historyDao.deleteDetectionsBeyond(settings.historyMaxEntries)
            historyDao.deleteScannedBeyond(settings.historyMaxEntries)
            historyDao.deleteSessionsBeyond(settings.historyMaxEntries)
        }
    }

    /** Resultado de una fuente de análisis de URL (v1.4.2). */
    data class UrlScanSource(
        val name: String,
        val malicious: Boolean,
        val detail: String,
        val inconclusive: Boolean,
        val local: Boolean
    )

    /**
     * v1.4.2: guarda un análisis de URL como una sesión de tipo URL con una
     * fila por servicio consultado (nombre + veredicto + detalle). Se ve en el
     * Historial y se borra como el resto (por sesión, vaciar todo y retención).
     */
    suspend fun saveUrlScan(url: String, sources: List<UrlScanSource>) {
        if (sources.isEmpty()) return
        runCatching {
            val sessionId = startSession(SessionTypes.URL)
            val rows = sources.map { src ->
                ScannedAppEntity(
                    sessionId = sessionId,
                    packageName = url.take(200),
                    label = (src.name + if (src.detail.isNotBlank()) ": " + src.detail else "").take(80),
                    verdict = if (src.malicious) 1 else if (src.inconclusive) 3 else 0,
                    risk = -1,
                    method = if (src.local) 1 else 2
                )
            }
            historyDao.insertScannedApps(rows)
            finishSession(sessionId, sources.size, sources.count { it.malicious }, cancelled = false)
        }
    }

    // ---- Lista blanca (v1.2.3) ----------------------------------------------

    /** Entradas de la lista blanca para gestionarlas desde Ajustes. */
    fun allowlistEntries(): Flow<List<AllowlistEntity>> = allowlistDao.all()

    /** Quita una entrada de la lista blanca (vuelve a detectarse al escanear). */
    suspend fun untrust(sha256: String) = allowlistDao.remove(sha256)

    // ---- Lista de confianza -------------------------------------------------

    suspend fun trust(sha256: String, packageName: String?) =
        allowlistDao.add(AllowlistEntity(sha256 = sha256, packageName = packageName, addedAt = System.currentTimeMillis()))

    suspend fun isTrusted(sha256: String): Boolean = allowlistDao.contains(sha256)

    companion object {
        /** Tope de apps guardadas por sesión (≈100 B cada una). */
        const val MAX_SCANNED_APPS_PER_SESSION = 2000
    }
}
