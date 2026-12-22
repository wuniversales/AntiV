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
import com.antiv.app.data.extra.extraDb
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
    // v1.4.2: estado de la descarga de bases (pausa/reanudar) para los botones
    val updSession by com.antiv.app.engine.UpdateSession.ui.collectAsStateWithLifecycle()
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
                        R.string.home_databases_loaded_fmt,
                        Formatters.compactCount(meta.signatures.toLong()),
                        Formatters.compactCount(maxOf(meta.signaturesSeen, meta.signatures).toLong()),
                        listOf(meta.mainSigs, meta.dailySigs, meta.customSigs).count { it > 0 }
                    )
                } else {
                    stringResource(R.string.home_databases_none)
                },
                style = MaterialTheme.typography.bodyMedium
            )
            // v1.4.4: una base por fila completa (main.cvd arriba, daily.cvd
            // debajo, con linea fina entre ellas), cada una con sus firmas
            // cargadas y las de la base. Antes iban las dos en la misma linea,
            // una a cada lado.
            val dbInfos = com.antiv.app.ui.components.rememberDatabaseFileInfos(
                includeCustom = settings.customDbUrl.isNotBlank(),
                refreshKey = meta.lastUpdateAt to meta.signatures
            )
            com.antiv.app.ui.components.DatabaseRows(
                dbInfos,
                loaded = mapOf(
                    "main.cvd" to stringResource(
                        R.string.updates_file_loaded_nofile_fmt,
                        Formatters.compactCount(meta.mainSigs.toLong()),
                        Formatters.compactCount(maxOf(meta.mainSeen, meta.mainSigs).toLong())
                    ),
                    "daily.cvd" to stringResource(
                        R.string.updates_file_loaded_nofile_fmt,
                        Formatters.compactCount(meta.dailySigs.toLong()),
                        Formatters.compactCount(maxOf(meta.dailySeen, meta.dailySigs).toLong())
                    )
                ),
                settings.dbUpdateIntervalHours,
                nowMs
            )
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
            }
            // v1.4.2: Pausar/Seguir y Detener, como en la notificacion fija.
            // Detener aborta la descarga REAL; el trabajo programado y su
            // proxima cita siguen intactos.
            if (updSession.running || updSession.paused || updating) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    OutlinedButton(
                        onClick = {
                            if (updSession.paused) {
                                com.antiv.app.engine.UpdateSession.clearPause()
                                com.antiv.app.engine.UpdateSession.resumeUi()
                                val req = androidx.work.OneTimeWorkRequestBuilder<com.antiv.app.work.DatabaseUpdateWorker>()
                                    .setConstraints(
                                        Constraints.Builder()
                                            .setRequiredNetworkType(NetworkType.CONNECTED)
                                            .build()
                                    )
                                    .setInputData(
                                        androidx.work.workDataOf(
                                            com.antiv.app.work.DatabaseUpdateWorker.KEY_SOURCE to "manual"
                                        )
                                    )
                                    .build()
                                WorkManager.getInstance(context).enqueueUniqueWork(
                                    com.antiv.app.work.DatabaseUpdateWorker.MANUAL_UNIQUE_NAME,
                                    ExistingWorkPolicy.KEEP,
                                    req
                                )
                            } else {
                                com.antiv.app.engine.UpdateSession.requestPause()
                                runCatching { com.antiv.app.data.ClamAvDbDownloader.cancelActiveDownload() }
                                com.antiv.app.engine.UpdateSession.markPaused()
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            (if (updSession.paused) "▶️ " else "⏸️ ") +
                                stringResource(
                                    if (updSession.paused) R.string.scan_resume else R.string.scan_pause
                                )
                        )
                    }
                    OutlinedButton(
                        onClick = { com.antiv.app.work.UpdateCancellation.stopAll(context) },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("⏹️ " + stringResource(R.string.scan_stop))
                    }
                }
            }
            if (!updSession.running && !updSession.paused && updateActivity.scheduled && updateActivity.nextScheduledAt > 0) {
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

        // ---- Bases extra sin clave (Echap/Amnesty/iRepair/ESET) ----------
        SectionCard(title = stringResource(R.string.extra_dbs_title)) {
            Text(
                stringResource(R.string.extra_dbs_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            for (source in com.antiv.app.data.extra.ExtraSources.Source.entries) {
                ExtraDatabaseUpdateCard(source, settings)
            }
        }

        // ---- Listas de bloqueo de URL (FIX v1.1.18) -------------------------
        val urlFilterRepo = ServiceLocator.urlFilterRepository
        val urlLastError by urlFilterRepo.lastError.collectAsStateWithLifecycle()
        val scope = rememberCoroutineScope()
        val urlUpd by com.antiv.app.data.urlfilter.UrlUpdateSession.ui.collectAsStateWithLifecycle()
        val listsUpdating = urlUpd.running || urlUpd.paused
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
                if (urlUpd.total > 0) {
                    LinearProgressIndicator(
                        progress = { (urlUpd.done.toFloat() / urlUpd.total).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        stringResource(
                            if (urlUpd.paused) R.string.status_update_db_paused else R.string.updates_lists_title
                        ) + "  " + urlUpd.done + "/" + urlUpd.total,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    OutlinedButton(
                        onClick = {
                            if (urlUpd.paused) {
                                com.antiv.app.data.urlfilter.UrlUpdateSession.resume()
                                scope.launch { runCatching { urlFilterRepo.refreshLists() } }
                            } else {
                                com.antiv.app.data.urlfilter.UrlUpdateSession.pause()
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            (if (urlUpd.paused) "▶️ " else "⏸️ ") +
                                stringResource(
                                    if (urlUpd.paused) R.string.scan_resume else R.string.scan_pause
                                )
                        )
                    }
                    OutlinedButton(
                        onClick = { com.antiv.app.data.urlfilter.UrlUpdateSession.stop() },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("⏹️ " + stringResource(R.string.scan_stop))
                    }
                }
            }
            Button(
                enabled = !listsUpdating,
                onClick = {
                    scope.launch {
                        runCatching { urlFilterRepo.refreshLists() }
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
                            runCatching { urlFilterRepo.refreshLists(onlyCustom = true) }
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
                    runCatching { urlFilterRepo.refreshLists() }
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("⚡ " + stringResource(R.string.updates_update_all))
        }

    }
}

/** Una base extra en Actualizaciones: versión/fecha/estado y manual. */
@Composable
private fun ExtraDatabaseUpdateCard(
    source: com.antiv.app.data.extra.ExtraSources.Source,
    settings: AppSettings
) {
    val context = LocalContext.current
    val config = settings.extraDb(source)
    var refreshKey by remember(source) { mutableStateOf(0) }
    val meta = remember(source, refreshKey, config.enabled) {
        com.antiv.app.data.extra.ExtraDatabaseRepository(context).meta(source)
    }
    Text(source.displayName, style = MaterialTheme.typography.titleMedium)
    Text(
        if (meta.indicators > 0) {
            stringResource(
                R.string.extra_indicators,
                meta.indicators, meta.hashes, meta.packages, meta.domains
            ) + if (meta.version.isNotBlank()) " · v" + meta.version else ""
        } else {
            stringResource(R.string.extra_not_downloaded)
        },
        style = MaterialTheme.typography.bodySmall
    )
    Text(
        if (meta.updatedAt > 0) {
            stringResource(
                R.string.home_last_update_fmt, Formatters.dateTime(meta.updatedAt)
            )
        } else {
            stringResource(R.string.home_last_update_never)
        },
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    if (meta.lastError.isNotBlank()) {
        Text(
            stringResource(R.string.extra_last_error, meta.lastError),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error
        )
    }
    Text(
        stringResource(R.string.extra_attribution, source.attribution),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Button(
        enabled = config.enabled,
        onClick = {
            val request = OneTimeWorkRequestBuilder<
                com.antiv.app.work.ExtraDatabaseWorker>()
                .setConstraints(
                    Constraints.Builder()
                        .setRequiredNetworkType(NetworkType.CONNECTED)
                        .build()
                )
                .setInputData(
                    workDataOf(
                        com.antiv.app.work.ExtraDatabaseWorker.KEY_SOURCE_ID to source.id,
                        com.antiv.app.work.ExtraDatabaseWorker.KEY_ORIGIN to "manual"
                    )
                )
                .build()
            WorkManager.getInstance(context).enqueueUniqueWork(
                com.antiv.app.work.ExtraDatabaseWorker.manualName(source),
                ExistingWorkPolicy.REPLACE,
                request
            )
            refreshKey++
        },
        modifier = Modifier.fillMaxWidth()
    ) {
        Text("🔄 " + stringResource(R.string.extra_update_now))
    }
}
