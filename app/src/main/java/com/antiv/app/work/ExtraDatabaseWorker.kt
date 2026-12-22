package com.antiv.app.work

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.antiv.app.ServiceLocator
import com.antiv.app.data.extra.ExtraDatabaseRepository
import com.antiv.app.data.extra.ExtraSources
import com.antiv.app.data.extra.extraDb
import kotlinx.coroutines.flow.first

/**
 * Actualiza una base extra (Echap/Amnesty/iRepair/ESET) y recarga el
 * índice. La periódica solo descarga si la copia es más vieja que el
 * intervalo elegido para esa fuente, como ClamAV.
 */
class ExtraDatabaseWorker(appContext: Context, params: WorkerParameters) :
    CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val source = ExtraSources.Source.byId(inputData.getString(KEY_SOURCE_ID) ?: "")
            ?: return Result.failure()
        val settings = ServiceLocator.settingsRepository.settings.first()
        val config = settings.extraDb(source)
        if (!config.enabled) return Result.success()
        val repository = ExtraDatabaseRepository(applicationContext)
        val manual = inputData.getString(KEY_ORIGIN) == "manual"
        if (!manual && config.intervalHours > 0) {
            val last = repository.meta(source).updatedAt
            val intervalMs = config.intervalHours.toLong() * 3600_000L
            if (last > 0 && System.currentTimeMillis() - last < intervalMs) {
                return Result.success()
            }
        }
        val result = repository.update(source)
        return result.fold(
            onSuccess = {
                ServiceLocator.signatureRepository.refresh()
                Result.success()
            },
            onFailure = { Result.failure() }
        )
    }

    companion object {
        const val KEY_SOURCE_ID = "extra_source_id"
        const val KEY_ORIGIN = "extra_origin"
        fun periodicName(source: ExtraSources.Source) = "antiv_extra_${source.id}"
        fun manualName(source: ExtraSources.Source) = "antiv_extra_${source.id}_manual"
    }
}
