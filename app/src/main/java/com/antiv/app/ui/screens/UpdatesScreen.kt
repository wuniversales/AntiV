package com.antiv.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.work.Constraints
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.settings.AppSettings
import com.antiv.app.ui.components.UpdateErrorDetails
import com.antiv.app.ui.components.rememberUpdateRetryClock
import com.antiv.app.ui.components.SectionCard
import com.antiv.app.util.Formatters
import com.antiv.app.work.DatabaseUpdateWorker
import kotlinx.coroutines.launch

/**
 * Pantalla de actualización: estado de las bases y descarga manual con
 * progreso en vivo. La descarga corre en WorkManager (trabajo único), así
 * que sigue activa al cambiar de pestaña o al cerrar la app.
 */
@Composable
fun UpdatesScreen() {
    val context = LocalContext.current
    val signatureRepository = ServiceLocator.signatureRepository
    val meta by signatureRepository.metaFlow.collectAsStateWithLifecycle()
    // v1.3.6: estado REAL de la actualización (helper compartido). Antes por
    // TAG: el periódico está SIEMPRE en cola entre ejecuciones y la pantalla
    // mostraba progreso "en marcha" en cada apertura sin descargar nada.
    val updateActivity = com.antiv.app.ui.components.rememberUpdateActivity(context)
    val updating = updateActivity.active
    val settings by ServiceLocator.settingsRepository.settings
        .collectAsStateWithLifecycle(initialValue = AppSettings())
    val retryAt = settings.updateRetryAt
    val nowMs = rememberUpdateRetryClock(retryAt, context)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(
            stringResource(R.string.updates_title),
            style = MaterialTheme.typography.headlineMedium
        )

        // ---- Estado de las bases --------------------------------------------
        SectionCard(title = stringResource(R.string.updates_status_title)) {
            Text(
                if (meta.signatures > 0) {
                    stringResource(
                        R.string.home_databases_info_fmt,
                        Formatters.compactCount(meta.signatures.toLong()),
                        listOf(meta.mainSigs, meta.dailySigs, meta.customSigs).count { it > 0 }
                    )
                } else {
                    stringResource(R.string.home_databases_none)
                },
                style = MaterialTheme.typography.bodyMedium
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    stringResource(R.string.updates_file_signatures_fmt, "main.cvd", Formatters.compactCount(meta.mainSigs.toLong())),
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    stringResource(R.string.updates_file_signatures_fmt, "daily.cvd", Formatters.compactCount(meta.dailySigs.toLong())),
                    style = MaterialTheme.typography.bodySmall
                )
            }
            Text(
                if (meta.lastUpdateAt > 0) {
                    stringResource(R.string.home_last_update_fmt, Formatters.dateTime(meta.lastUpdateAt))
                } else {
                    stringResource(R.string.home_last_update_never)
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            // FIX v1.1.21: progreso, Detener y avisos de la descarga DENTRO del
            // recuadro de estado (antes vivían en la tarjeta "Progreso de la
            // actualización", ahora eliminada)
            if (updating) {
                if (updateActivity.progressFile != null) {
                    LinearProgressIndicator(
                        progress = {
                            if (updateActivity.progressTotal > 0) {
                                (updateActivity.progressDone.toFloat() / updateActivity.progressTotal)
                                    .coerceIn(0f, 1f)
                            } else {
                                0f
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        stringResource(
                            R.string.updates_progress_fmt,
                            updateActivity.progressFile,
                            Formatters.bytes(updateActivity.progressDone),
                            Formatters.bytes(updateActivity.progressTotal)
                        ),
                        style = MaterialTheme.typography.bodySmall
                    )
                } else {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text(
                        stringResource(R.string.updates_waiting),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                // v1.3.6: Detener aborta la descarga REAL; el trabajo
                // programado y su próxima cita siguen intactos
                OutlinedButton(
                    onClick = { com.antiv.app.work.UpdateCancellation.stopAll(context) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("⏹️ " + stringResource(R.string.scan_stop))
                }
            } else if (updateActivity.scheduled && updateActivity.nextScheduledAt > 0) {
                // v1.3.6: la programada se muestra como cita futura, no como
                // descarga en marcha
                Text(
                    stringResource(
                        R.string.home_update_scheduled_fmt,
                        Formatters.dateTime(updateActivity.nextScheduledAt)
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            when (updateActivity.manualState) {
                WorkInfo.State.SUCCEEDED -> {
                    if (updateActivity.manualSignatures > 0) {
                        Text(
                            stringResource(R.string.updates_update_ok_fmt, Formatters.compactCount(updateActivity.manualSignatures)),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
                else -> {}
            }
            // Error persistente bien presentado: una línea por archivo y
            // contador del reintento automático (compartido con Inicio)
            // FIX v1.1.15: visible TAMBIÉN mientras espera/reintenta — si la
            // descarga no arranca (red bloqueada, CDN caído) se ve el porqué
            if (settings.lastUpdateError.isNotBlank()) {
                UpdateErrorDetails(settings.lastUpdateError, retryAt, nowMs)
            }

            // "Actualizar ahora" (v1.1.20): dentro del recuadro de estado,
            // al final del mismo, como acción principal
            Button(
                enabled = !updating,
                onClick = {
                    val request = OneTimeWorkRequestBuilder<DatabaseUpdateWorker>()
                        .addTag(DatabaseUpdateWorker.TAG)
                        .setConstraints(
                            Constraints.Builder()
                                .setRequiredNetworkType(NetworkType.CONNECTED)
                                .build()
                        )
                        // v1.3.4: origen manual
                        .setInputData(workDataOf(DatabaseUpdateWorker.KEY_SOURCE to "manual"))
                        .build()
                    WorkManager.getInstance(context).enqueueUniqueWork(
                        DatabaseUpdateWorker.MANUAL_UNIQUE_NAME,
                        ExistingWorkPolicy.REPLACE,
                        request
                    )
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("🔄 " + stringResource(R.string.updates_update_now))
            }
        }

        // ---- Listas de bloqueo de URL (FIX v1.1.18) -------------------------
        val urlFilterRepo = ServiceLocator.urlFilterRepository
        val urlLastError by urlFilterRepo.lastError.collectAsStateWithLifecycle()
        val scope = rememberCoroutineScope()
        var listsUpdating by remember { mutableStateOf(false) }
        SectionCard(title = stringResource(R.string.updates_lists_title)) {
            Text(
                stringResource(
                    R.string.url_filter_domains_count_fmt,
                    Formatters.compactCount(settings.urlFilterDomainsCount)
                ),
                style = MaterialTheme.typography.bodyMedium
            )
            Text(
                stringResource(
                    R.string.settings_url_base_last_update_fmt,
                    if (settings.urlFilterBaseUpdate > 0) {
                        Formatters.dateTime(settings.urlFilterBaseUpdate)
                    } else {
                        stringResource(R.string.home_last_update_never)
                    }
                ).replace("small.oisd.nl", com.antiv.app.data.urlfilter.UrlFilterRepository.adsHost(settings.urlFilterAdsLevel)),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (settings.urlFilterPorn) {
                Text(
                    stringResource(
                        R.string.settings_url_nsfw_last_update_fmt,
                        if (settings.urlFilterPornUpdate > 0) {
                            Formatters.dateTime(settings.urlFilterPornUpdate)
                        } else {
                            stringResource(R.string.home_last_update_never)
                        }
                    ).replace("nsfw-small.oisd.nl", com.antiv.app.data.urlfilter.UrlFilterRepository.pornHost(settings.urlFilterPornLevel)),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (settings.urlFilterCustomUrls.isNotEmpty()) {
                Text(
                    stringResource(
                        R.string.updates_lists_custom_fmt,
                        settings.urlFilterCustomUrls.size,
                        if (settings.urlFilterLastUpdate > 0) {
                            Formatters.dateTime(settings.urlFilterLastUpdate)
                        } else {
                            stringResource(R.string.home_last_update_never)
                        }
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            urlLastError?.let { err ->
                Text(
                    err,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            if (listsUpdating) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            Button(
                enabled = !listsUpdating,
                onClick = {
                    scope.launch {
                        listsUpdating = true
                        runCatching { urlFilterRepo.refreshLists() }
                        listsUpdating = false
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    "📋 " + stringResource(R.string.updates_lists_update).replace(
                        "small + nsfw",
                        com.antiv.app.data.urlfilter.UrlFilterRepository.adsHost(settings.urlFilterAdsLevel).substringBefore(".oisd.nl") +
                            " + " +
                            com.antiv.app.data.urlfilter.UrlFilterRepository.pornHost(settings.urlFilterPornLevel).substringBefore(".oisd.nl")
                    )
                )
            }
            if (settings.urlFilterCustomUrls.isNotEmpty()) {
                Button(
                    enabled = !listsUpdating,
                    onClick = {
                        scope.launch {
                            listsUpdating = true
                            runCatching { urlFilterRepo.refreshLists(onlyCustom = true) }
                            listsUpdating = false
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("📋 " + stringResource(R.string.updates_lists_update_custom))
                }
            }
        }

        // FIX v1.1.19: "Actualizar todo" es una opción INDEPENDIENTE, fuera
        // de la tarjeta de listas: bases ClamAV (WorkManager) + todas las
        // listas de bloqueo (corutina), en paralelo
        Button(
            enabled = !updating && !listsUpdating,
            onClick = {
                val request = OneTimeWorkRequestBuilder<DatabaseUpdateWorker>()
                    .addTag(DatabaseUpdateWorker.TAG)
                    .setConstraints(
                        Constraints.Builder()
                            .setRequiredNetworkType(NetworkType.CONNECTED)
                            .build()
                    )
                    // v1.3.4: origen manual — la frescura no corta "Actualizar ahora"
                    .setInputData(workDataOf(DatabaseUpdateWorker.KEY_SOURCE to "manual"))
                    .build()
                WorkManager.getInstance(context).enqueueUniqueWork(
                    DatabaseUpdateWorker.MANUAL_UNIQUE_NAME,
                    ExistingWorkPolicy.REPLACE,
                    request
                )
                scope.launch {
                    listsUpdating = true
                    runCatching { urlFilterRepo.refreshLists() }
                    listsUpdating = false
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("⚡ " + stringResource(R.string.updates_update_all))
        }

    }
}