package com.antiv.app.data.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/** Tipos de escaneo guardados en [ScanSessionEntity.type]. */
object SessionTypes {
    const val MANUAL = "MANUAL"
    const val SHARE = "SHARE"
    const val SCHEDULED = "SCHEDULED"
    const val REALTIME = "REALTIME"
    const val URL = "URL"
}

/** Estados de una sesión de escaneo ([ScanSessionEntity.status]). */
object SessionStatus {
    const val RUNNING = "RUNNING"
    const val COMPLETED = "COMPLETED"
    const val CANCELLED = "CANCELLED"
}

/** Motores que pueden generar una detección ([DetectionEntity.engine]). */
object EngineIds {
    const val CLAMAV = "CLAMAV"
    const val CLAMAV_NATIVE = "CLAMAV_NATIVE"
    const val KOODOUS = "KOODOUS"
    const val VIRUSTOTAL = "VIRUSTOTAL"
    const val METADEFENDER = "METADEFENDER"
    const val KASPERSKY = "KASPERSKY"
    const val MALWAREBAZAAR = "MALWAREBAZAAR"
    // v1.4.1: motores sin clave API (NordVPN solo hash; el resto sube el archivo)
    const val NORDVPN = "NORDVPN"
    const val JOTTI = "JOTTI"
    const val DRWEB = "DRWEB"
    const val CLAMAVONLINE = "CLAMAVONLINE"
    const val SECUREZZ = "SECUREZZ"
}

/** Acciones posibles sobre una detección ([DetectionEntity.action]). */
object DetectionActions {
    const val PENDING = "PENDING"
    const val UNINSTALLED = "UNINSTALLED"
    const val TRUSTED = "TRUSTED"
    // v1.2.3: el archivo detectado (no instalado) fue eliminado de su ruta
    const val DELETED = "DELETED"
}

@Entity(tableName = "scan_sessions")
data class ScanSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val startedAt: Long,
    val finishedAt: Long = 0,
    val type: String,
    val appsScanned: Int = 0,
    val detectionCount: Int = 0,
    val status: String = SessionStatus.RUNNING
)

@Entity(tableName = "detections", indices = [Index("sessionId"), Index("packageName")])
data class DetectionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val sessionId: Long = 0,
    val packageName: String?,
    val appLabel: String,
    val apkPath: String,
    val sha256: String,
    val engine: String,
    val signature: String,
    val severity: String, // HIGH | MEDIUM | LOW
    val action: String = DetectionActions.PENDING,
    val detectedAt: Long = 0,
    // Procedencia del veredicto online (migración 3→4): instante del
    // veredicto y si fue consulta nueva (FRESH) o caché (CACHE). 0 / ""
    // en detecciones locales y en las anteriores a la migración. El motor
    // ya consta en `engine`. Se guarda aquí, y no solo en la caché por
    // hash, porque el historial vive más que la caché.
    @ColumnInfo(defaultValue = "0") val verdictAt: Long = 0,
    @ColumnInfo(defaultValue = "''") val verdictSource: String = ""
)

/** Lista de confianza: los hashes aquí presentes se omiten durante el escaneo. */
@Entity(tableName = "allowlist")
data class AllowlistEntity(
    @PrimaryKey val sha256: String,
    val packageName: String? = null,
    val addedAt: Long
)

/**
 * v1.4.1: app analizada en una sesión (también las limpias), en formato
 * compacto: ~100 bytes por fila. verdict: 0 limpia, 1 amenaza, 2 sin
 * reputación, 3 no analizada. risk: -1 sin dato, 0 bajo, 1 medio, 2 alto
 * (permisos, aparte de "virus"). method: bits 1 = local, 2 = nube.
 */
@Entity(tableName = "scanned_apps", indices = [Index("sessionId")])
data class ScannedAppEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val sessionId: Long,
    val packageName: String,
    val label: String,
    val verdict: Int,
    val risk: Int,
    val method: Int
)
