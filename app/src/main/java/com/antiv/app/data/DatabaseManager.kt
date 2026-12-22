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
        val download = downloader.downloadAll(
            targetDir = signatureRepository.databaseDir(),
            customUrl = customUrl,
            onProgress = onProgress,
            isCancelled = isCancelled
        )
        return download.fold(
            onSuccess = {
                // La descarga terminó bien (aunque no hubiera cambios):
                // este es el único momento en que se mueve la fecha de
                // última actualización
                signatureRepository.markUpdated()
                // v1.3.2: si ningún archivo cambió de verdad (304 o contenido
                // idéntico al ya descargado) y el motor ya tiene firmas
                // cargadas, la base no se toca: sin recarga del índice
                val meta = signatureRepository.meta()
                if (ClamAvDbDownloader.lastChangedCount == 0 && meta.signatures > 0) {
                    Result.success(meta.signatures)
                } else {
                    signatureRepository.refresh()
                    val refreshed = signatureRepository.meta()
                    if (refreshed.signatures > 0) Result.success(refreshed.signatures)
                    else Result.failure(
                        Exception(
                            "las bases descargadas no contienen firmas " +
                                "(main=${refreshed.mainSigs}, daily=${refreshed.dailySigs}, " +
                                "custom=${refreshed.customSigs}; tamaños " +
                                "${signatureRepository.mainFile().length() / 1048576.0}/" +
                                "${signatureRepository.dailyFile().length() / 1048576.0} MB)"
                        )
                    )
                }
            },
            onFailure = { Result.failure(it) }
        )
    }
}
