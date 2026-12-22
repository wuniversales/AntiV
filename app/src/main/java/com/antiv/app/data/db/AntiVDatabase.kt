package com.antiv.app.data.db

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Dao
interface DetectionDao {

    @Insert
    suspend fun insertSession(session: ScanSessionEntity): Long

    @Query(
        "UPDATE scan_sessions SET finishedAt = :finishedAt, appsScanned = :apps, " +
            "detectionCount = :detections, status = :status WHERE id = :id"
    )
    suspend fun finishSession(id: Long, finishedAt: Long, apps: Int, detections: Int, status: String)

    @Query("SELECT * FROM scan_sessions ORDER BY startedAt DESC")
    fun sessions(): Flow<List<ScanSessionEntity>>

    @Query("SELECT * FROM scan_sessions ORDER BY startedAt DESC LIMIT 1")
    fun latestSession(): Flow<ScanSessionEntity?>

    @Query("SELECT COUNT(*) FROM detections WHERE action = 'PENDING'")
    fun pendingDetectionCount(): Flow<Int>

    @Query("SELECT * FROM detections WHERE action = 'PENDING' ORDER BY detectedAt DESC, id DESC")
    fun pendingDetections(): Flow<List<DetectionEntity>>

    @Insert
    suspend fun insertDetection(detection: DetectionEntity): Long

    @Insert
    suspend fun insertAll(detections: List<DetectionEntity>)

    @Query("SELECT * FROM detections WHERE sessionId = :sessionId")
    fun detectionsForSession(sessionId: Long): Flow<List<DetectionEntity>>

    @Query("UPDATE detections SET action = :action WHERE id = :id")
    suspend fun updateDetectionAction(id: Long, action: String)

    /** Marca como desinstaladas las detecciones pendientes de un paquete eliminado. */
    @Query("UPDATE detections SET action = 'UNINSTALLED' WHERE packageName = :pkg AND action = 'PENDING'")
    suspend fun markPackageUninstalled(pkg: String)

    /** Detecciones pendientes de una app concreta (evita duplicados en tiempo real). */
    @Query("SELECT COUNT(*) FROM detections WHERE packageName = :pkg AND action = 'PENDING'")
    suspend fun pendingCountForPackage(pkg: String): Int

    /** Detección pendiente de un hash+motor (dedupe del recheck de cola). */
    @Query(
        "SELECT COUNT(*) FROM detections WHERE sha256 = :sha AND engine = :engine " +
            "AND action = 'PENDING'"
    )
    suspend fun pendingCountForShaEngine(sha: String, engine: String): Int

    // v1.2.3: gestión del historial desde la interfaz
    @Query("DELETE FROM detections WHERE sessionId = :sessionId")
    suspend fun deleteDetectionsForSession(sessionId: Long)

    @Query("DELETE FROM scan_sessions WHERE id = :sessionId")
    suspend fun deleteSessionById(sessionId: Long)

    @Query("DELETE FROM detections")
    suspend fun deleteAllDetections()

    /** v1.4.1: borra falsos positivos conocidos (firma de hash vacío / archivo vacío). */
    @Query(
        "DELETE FROM detections WHERE signature = 'Andr.Malware.Android_0294-3' " +
            "OR sha256 IN ('d41d8cd98f00b204e9800998ecf8427e','da39a3ee5e6b4b0d3255bfef95601890afd80709'," +
            "'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')"
    )
    suspend fun deleteKnownFalsePositives(): Int

    @Query("DELETE FROM scan_sessions")
    suspend fun deleteAllSessions()

    @Query(
        "DELETE FROM detections WHERE sessionId IN " +
            "(SELECT id FROM scan_sessions WHERE startedAt < :cutoffMs)"
    )
    suspend fun deleteDetectionsBefore(cutoffMs: Long)

    @Query("DELETE FROM scan_sessions WHERE startedAt < :cutoffMs")
    suspend fun deleteSessionsBefore(cutoffMs: Long)

    @Query(
        "DELETE FROM detections WHERE sessionId IN " +
            "(SELECT id FROM scan_sessions ORDER BY startedAt DESC LIMIT -1 OFFSET :keep)"
    )
    suspend fun deleteDetectionsBeyond(keep: Int)

    @Query(
        "DELETE FROM scan_sessions WHERE id IN " +
            "(SELECT id FROM scan_sessions ORDER BY startedAt DESC LIMIT -1 OFFSET :keep)"
    )
    suspend fun deleteSessionsBeyond(keep: Int)

    // v1.2.4: acción aplicada a TODAS las detecciones de un mismo archivo
    // (un archivo puede aparecer con varias amenazas/motores)
    @Query("UPDATE detections SET action = 'TRUSTED' WHERE sha256 = :sha AND action = 'PENDING'")
    suspend fun markShaTrusted(sha: String)

    @Query("UPDATE detections SET action = 'DELETED' WHERE sha256 = :sha AND action = 'PENDING'")
    suspend fun markShaDeleted(sha: String)

    // v1.4.1: apps analizadas por sesión (también las limpias)
    @Insert
    suspend fun insertScannedApps(rows: List<ScannedAppEntity>)

    @Query("SELECT * FROM scanned_apps WHERE sessionId = :sessionId ORDER BY verdict = 1 DESC, risk DESC, label COLLATE NOCASE")
    fun scannedAppsForSession(sessionId: Long): Flow<List<ScannedAppEntity>>

    @Query("DELETE FROM scanned_apps WHERE sessionId = :sessionId")
    suspend fun deleteScannedForSession(sessionId: Long)

    @Query("DELETE FROM scanned_apps")
    suspend fun deleteAllScanned()

    @Query(
        "DELETE FROM scanned_apps WHERE sessionId IN " +
            "(SELECT id FROM scan_sessions WHERE startedAt < :cutoffMs)"
    )
    suspend fun deleteScannedBefore(cutoffMs: Long)

    @Query(
        "DELETE FROM scanned_apps WHERE sessionId IN " +
            "(SELECT id FROM scan_sessions ORDER BY startedAt DESC LIMIT -1 OFFSET :keep)"
    )
    suspend fun deleteScannedBeyond(keep: Int)
}

@Dao
interface AllowlistDao {

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun add(entry: AllowlistEntity)

    @Query("DELETE FROM allowlist WHERE sha256 = :sha256")
    suspend fun remove(sha256: String)

    @Query("SELECT EXISTS(SELECT 1 FROM allowlist WHERE sha256 = :sha256)")
    suspend fun contains(sha256: String): Boolean

    @Query("SELECT * FROM allowlist")
    fun all(): Flow<List<AllowlistEntity>>
}

@Database(
    entities = [ScanSessionEntity::class, DetectionEntity::class, AllowlistEntity::class, ScannedAppEntity::class],
    version = 4,
    exportSchema = false
)
abstract class AntiVDatabase : RoomDatabase() {

    abstract fun detectionDao(): DetectionDao
    abstract fun allowlistDao(): AllowlistDao

    companion object {
        val MIGRATION_2_3 = object : androidx.room.migration.Migration(2, 3) {
            override fun migrate(db: androidx.sqlite.db.SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS `scanned_apps` (" +
                        "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, " +
                        "`sessionId` INTEGER NOT NULL, `packageName` TEXT NOT NULL, " +
                        "`label` TEXT NOT NULL, `verdict` INTEGER NOT NULL, " +
                        "`risk` INTEGER NOT NULL, `method` INTEGER NOT NULL)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_scanned_apps_sessionId` " +
                        "ON `scanned_apps` (`sessionId`)"
                )
            }
        }

        /**
         * 3→4: procedencia del veredicto online en detecciones. Solo añade
         * dos columnas con DEFAULT (deben coincidir con el @ColumnInfo de
         * la entidad para que Room valide el esquema): las detecciones
         * antiguas quedan con verdictAt = 0 / verdictSource = '' («no
         * consta») y el historial se conserva entero.
         */
        val MIGRATION_3_4 = object : androidx.room.migration.Migration(3, 4) {
            override fun migrate(db: androidx.sqlite.db.SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE `detections` ADD COLUMN `verdictAt` INTEGER NOT NULL DEFAULT 0"
                )
                db.execSQL(
                    "ALTER TABLE `detections` ADD COLUMN `verdictSource` TEXT NOT NULL DEFAULT ''"
                )
            }
        }

        fun build(context: Context): AntiVDatabase =
            Room.databaseBuilder(context, AntiVDatabase::class.java, "antiv.db")
                // v1.4.1: migración 2→3 SIN perder el historial (solo añade
                // la tabla de apps analizadas; los escaneos antiguos quedan
                // sin lista de apps). 3→4 añade la procedencia del veredicto.
                // El borrado destructivo queda solo como red de seguridad
                // para saltos no previstos.
                .addMigrations(MIGRATION_2_3, MIGRATION_3_4)
                .fallbackToDestructiveMigration()
                .build()
    }
}
