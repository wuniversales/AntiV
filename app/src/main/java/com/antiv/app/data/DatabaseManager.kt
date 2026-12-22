package com.antiv.app.data

import com.antiv.app.data.signatures.SignatureRepository

/**
 * Orquesta la actualización de bases: descarga y recarga el índice de firmas.
 * Las notificaciones las emite el worker que llama a este manager.
 */
class DatabaseManager(
    private val context: android.content.Context,
    private val signatureRepository: SignatureRepository
) {

    suspend fun updateDatabases(
        customUrl: String? = null,
        onProgress: suspend (ClamAvDbDownloader.Progress) -> Unit = {},
        isCancelled: (() -> Boolean)? = null
    ): Result<Int> {
        val downloader = ClamAvDbDownloader()
        val dir = signatureRepository.databaseDir()
        val names = listOf("main.cvd", "daily.cvd", "custom.cvd")
        val before = signatureRepository.meta()
        val download = downloader.downloadAll(
            targetDir = dir,
            customUrl = customUrl,
            onProgress = onProgress,
            isCancelled = isCancelled
        )
        return download.fold(
            onSuccess = {
                // v1.3.2: si ningún archivo cambió de verdad (304 o contenido
                // idéntico al ya descargado) y el motor ya tiene firmas
                // cargadas, la base no se toca: sin recarga del índice
                if (ClamAvDbDownloader.lastChangedCount == 0 && before.signatures > 0) {
                    signatureRepository.markUpdated()
                    return@fold Result.success(before.signatures)
                }
                refreshWithRollback(dir, names, before)
            },
            onFailure = { Result.failure(it) }
        )
    }

    /**
     * Aplica bases oficiales ya verificadas en staging (`<nombre>.new`)
     * recibidas por LAN: commit transaccional + recarga con rollback,
     * exactamente igual que una descarga de internet. La verificación
     * (dsig, MD5, parseo, anti-retroceso) la hace antes el receptor LAN.
     */
    suspend fun applyLanStaged(names: List<String>): Result<Int> {
        val dir = signatureRepository.databaseDir()
        val before = signatureRepository.meta()
        if (!DatabaseFiles.commitStaged(dir, names)) {
            names.forEach { DatabaseFiles.stagingFile(dir, it).delete() }
            return Result.failure(Exception("no se pudieron confirmar las bases recibidas por LAN"))
        }
        return refreshWithRollback(dir, names, before)
    }

    private suspend fun refreshWithRollback(
        dir: java.io.File,
        names: List<String>,
        before: SignatureRepository.Meta
    ): Result<Int> {
        signatureRepository.refresh()
        val refreshed = signatureRepository.meta()
        // RONDA 3: la recarga manda. Si la base nueva deja el
        // índice vacío, una oficial sin firmas o cae a menos de
        // la mitad de lo que había, se restaura el .bak y se
        // recarga la anterior: nunca quedarse sin protección por
        // una actualización mala. La fecha solo se mueve si la
        // recarga confirma que la base nueva sirve.
        val officialBroken =
            (signatureRepository.mainFile().exists() && refreshed.mainSeen == 0) ||
                (signatureRepository.dailyFile().exists() && refreshed.dailySeen == 0)
        val collapsed = before.signatures > 0 &&
            refreshed.signatures < before.signatures / 2
        if (refreshed.signatures == 0 || officialBroken || collapsed) {
            if (DatabaseFiles.hasBackups(dir, names)) {
                DatabaseFiles.restoreBackups(dir, names)
                signatureRepository.refresh()
            }
            return Result.failure(
                Exception(
                    "las bases nuevas no superaron la recarga " +
                        "(main=${refreshed.mainSigs}, daily=${refreshed.dailySigs}, " +
                        "custom=${refreshed.customSigs}); se restauró la versión anterior"
                )
            )
        }
        DatabaseFiles.deleteBackups(dir, names)
        signatureRepository.markUpdated()
        return Result.success(refreshed.signatures)
    }
}
