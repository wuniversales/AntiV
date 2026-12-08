package com.antiv.app.ui.components

import android.content.Context
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import com.antiv.app.R
import kotlinx.coroutines.delay

/**
 * Reloj compartido del reintento de actualización de bases: hace tick cada
 * segundo mientras quede tiempo para el reintento programado por
 * DatabaseUpdateWorker (RETRY_UNIQUE_NAME). v1.3.4: SOLO recuento — la
 * descarga automática al llegar a cero se eliminó (era la causa de que AntiV
 * "se pusiera a actualizar las bases" en cada apertura tras un fallo).
 */
@Composable
fun rememberUpdateRetryClock(retryAt: Long, context: Context): Long {
    var nowMs by remember(retryAt) { mutableStateOf(System.currentTimeMillis()) }
    // v1.3.4: SOLO reloj de cuenta atrás. Antes, al superar el plazo
    // (retryAt) este composable ENCOLABA él mismo una descarga de bases cada
    // vez que se abría la app — un fallo antiguo bastaba para que AntiV
    // "se pusiera a actualizar" sin motivo en cada apertura. El reintento
    // real ya lo programa DatabaseUpdateWorker (RETRY_UNIQUE_NAME, 15 min-2 h,
    // máximo 3, incluso en segundo plano); la pantalla solo muestra el
    // contador y el botón "Actualizar ahora" es la vía manual.
    LaunchedEffect(retryAt) {
        while (retryAt > 0 && System.currentTimeMillis() < retryAt) {
            nowMs = System.currentTimeMillis()
            delay(1000)
        }
        nowMs = System.currentTimeMillis()
    }
    return nowMs
}

/**
 * Detalle del último error de actualización: título, una línea por archivo
 * (main.cvd / daily.cvd / custom.cvd) y el contador del reintento automático.
 */
@Composable
fun UpdateErrorDetails(errorText: String, retryAt: Long, nowMs: Long) {
    Text(
        stringResource(R.string.updates_error_title),
        style = MaterialTheme.typography.titleMedium,
        color = MaterialTheme.colorScheme.error
    )
    errorText
        .split(Regex("; (?=(main|daily|custom)\\.cvd: )"))
        .forEach { line ->
            Text(
                line.trim(),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
    if (retryAt > 0 && nowMs < retryAt) {
        val remaining = retryAt - nowMs
        val countdown = if (remaining >= 3_600_000) {
            "${remaining / 3_600_000} h ${(remaining % 3_600_000) / 60_000} min"
        } else {
            String.format(java.util.Locale.US, "%02d:%02d", remaining / 60_000, (remaining % 60_000) / 1000)
        }
        Text(
            stringResource(R.string.updates_retry_countdown_fmt, countdown),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    } else if (retryAt > 0) {
        Text(
            stringResource(R.string.updates_retry_starting),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    } else {
        Text(
            stringResource(R.string.updates_retry_no_auto),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
