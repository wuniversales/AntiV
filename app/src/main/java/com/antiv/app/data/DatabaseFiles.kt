package com.antiv.app.data

import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * RONDA 3: operaciones de archivo y metadatos de descarga de bases, en
 * lógica pura (sin Android) para poder testearlas.
 *
 * Antes la descarga escribía directamente sobre main.cvd/daily.cvd en
 * cuanto bajaba un archivo: una descarga corrupta o a medias sustituía a
 * la base buena, y si un espejo fallaba a mitad la pareja de bases
 * quedaba mezclada. Ahora se descarga a staging (`<nombre>.new`), se
 * valida el parseo y solo se confirma (commit) cuando TODAS las bases
 * oficiales están bien, guardando la anterior como `<nombre>.bak` hasta
 * que la recarga del índice confirma que la nueva sirve (rollback).
 */
object DatabaseFiles {

    /** Metadatos de un `.part` en curso: de qué URL y versión viene. */
    data class PartMetadata(
        val url: String,
        val etag: String? = null,
        val lastModified: String? = null,
        val totalBytes: Long = -1
    ) {
        fun encode(): String = listOf(
            url,
            etag.orEmpty(),
            lastModified.orEmpty(),
            totalBytes.toString()
        ).joinToString("\n")

        companion object {
            fun decode(text: String): PartMetadata? {
                val lines = text.split("\n")
                if (lines.size < 4 || lines[0].isBlank()) return null
                return PartMetadata(
                    url = lines[0],
                    etag = lines[1].ifBlank { null },
                    lastModified = lines[2].ifBlank { null },
                    totalBytes = lines[3].toLongOrNull() ?: -1
                )
            }
        }
    }

    /**
     * ¿Se puede reanudar este `.part` desde [url]? Solo si sabemos de qué
     * URL salió y es la misma: reanudar entre espejos/versiones sin
     * comprobarlo puede coser dos bases distintas (el MD5 del CVD lo
     * detectaría al final, tras bajar cientos de MB para nada).
     */
    fun canResume(meta: PartMetadata?, url: String, partBytes: Long): Boolean =
        partBytes > 0 && meta != null && meta.url == url &&
            (meta.totalBytes <= 0 || partBytes < meta.totalBytes)

    /** Valor para If-Range: ETag si lo hay, si no Last-Modified. */
    fun ifRangeValue(meta: PartMetadata?): String? = meta?.etag ?: meta?.lastModified

    /**
     * If-Modified-Since en GMT a partir del mtime local, o null si no
     * procede: un reloj adelantado (TV sin hora fiable) dejaba el mtime
     * en el futuro y el servidor respondía 304 para siempre.
     */
    fun ifModifiedSince(lastModifiedMs: Long, nowMs: Long): String? {
        if (lastModifiedMs <= 0 || lastModifiedMs > nowMs) return null
        return SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.US)
            .apply { timeZone = TimeZone.getTimeZone("GMT") }
            .format(Date(lastModifiedMs))
    }

    /** Firmas mínimas para aceptar una base oficial recién descargada. */
    fun minimumSignatures(name: String): Int = when (name) {
        "main.cvd", "daily.cvd" -> 1_000
        else -> 1
    }

    fun stagingFile(dir: File, name: String): File = File(dir, "$name.new")
    fun backupFile(dir: File, name: String): File = File(dir, "$name.bak")

    /**
     * Confirma los archivos en staging sobre los definitivos, guardando
     * cada anterior como `.bak`. Si algo falla a mitad, revierte todo lo
     * confirmado y devuelve false: nunca queda una pareja mezclada.
     * Los `.bak` se conservan hasta [deleteBackups] (tras recargar bien)
     * o [restoreBackups] (rollback si la recarga sale mal).
     */
    fun commitStaged(dir: File, names: List<String>): Boolean {
        val committed = ArrayList<String>()
        for (name in names) {
            val staged = stagingFile(dir, name)
            if (!staged.exists()) continue
            val target = File(dir, name)
            val backup = backupFile(dir, name)
            val ok = runCatching {
                if (backup.exists()) backup.delete()
                if (target.exists() && !target.renameTo(backup)) {
                    target.copyTo(backup, overwrite = true)
                    target.delete()
                }
                if (!staged.renameTo(target)) {
                    staged.copyTo(target, overwrite = true)
                    staged.delete()
                }
                target.exists() && target.length() > 0
            }.getOrDefault(false)
            if (!ok) {
                // Revertir lo ya confirmado en esta tanda
                restoreBackups(dir, committed + name)
                return false
            }
            committed += name
        }
        return true
    }

    /** Restaura los `.bak` sobre los definitivos (rollback). */
    fun restoreBackups(dir: File, names: List<String>) {
        for (name in names) {
            val backup = backupFile(dir, name)
            if (!backup.exists()) continue
            val target = File(dir, name)
            runCatching {
                if (target.exists()) target.delete()
                if (!backup.renameTo(target)) {
                    backup.copyTo(target, overwrite = true)
                    backup.delete()
                }
            }
            stagingFile(dir, name).delete()
        }
    }

    fun deleteBackups(dir: File, names: List<String>) {
        for (name in names) backupFile(dir, name).delete()
    }

    fun hasBackups(dir: File, names: List<String>): Boolean =
        names.any { backupFile(dir, it).exists() }
}
