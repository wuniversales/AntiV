package com.antiv.app.work

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.antiv.app.data.settings.AppSettings
import java.time.DayOfWeek
import java.time.Duration
import java.time.LocalDateTime

/**
 * Programación del escaneo automático por días de la semana y hora.
 *
 * Se usa una cadena de trabajos únicos: cada ejecución reagenda la siguiente
 * al día/hora seleccionado más próximo. El ajuste "solo con el dispositivo
 * cargando" se traduce en la restricción setRequiresCharging (si está activa,
 * el trabajo espera a haber carga incluso después de llegar la hora).
 */
object ScanScheduler {

    private const val UNIQUE_NAME = "antiv_scheduled_scan"

    fun apply(context: Context, settings: AppSettings) {
        val workManager = WorkManager.getInstance(context)
        // Interruptor maestro: con el escaneo automático apagado se cancela
        // la cadena programada y no se agenda nada nuevo
        if (!settings.autoScanEnabled) {
            workManager.cancelUniqueWork(UNIQUE_NAME)
            return
        }
        val days = settings.scheduledScanDays
        if (days.isEmpty()) {
            workManager.cancelUniqueWork(UNIQUE_NAME)
            return
        }
        val now = LocalDateTime.now()
        val next = computeNextRun(now, days, settings.scheduledScanHour, settings.scheduledScanMinute)
        // v1.4.1: el interruptor interno ya NO retrasa el escaneo hasta que haya
        // carga: dispara siempre a la hora y el trabajo decide (cargando =
        // completo, sin cargar = rápido)
        val constraints = Constraints.Builder().build()
        val request = OneTimeWorkRequestBuilder<ScheduledScanWorker>()
            .setInitialDelay(Duration.between(now, next))
            .setConstraints(constraints)
            .build()
        workManager.enqueueUniqueWork(UNIQUE_NAME, ExistingWorkPolicy.REPLACE, request)
    }

    /** Próxima fecha/hora válida: hoy a la hora elegida si aún no pasó y el día es válido; si no, avanza día a día. */
    fun computeNextRun(now: LocalDateTime, days: Set<Int>, hour: Int, minute: Int): LocalDateTime {
        val allowed = days.mapNotNull { day ->
            runCatching { DayOfWeek.of(day) }.getOrNull()
        }.toSet()
        if (allowed.isEmpty()) return now.plusDays(1)
        var candidate = now.toLocalDate().atTime(hour.coerceIn(0, 23), minute.coerceIn(0, 59))
        if (!candidate.isAfter(now)) candidate = candidate.plusDays(1)
        var guard = 0
        while (candidate.dayOfWeek !in allowed && guard < 8) {
            candidate = candidate.plusDays(1)
            guard++
        }
        return candidate
    }
}
