package com.antiv.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import com.antiv.app.ui.icons.Shield
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.work.Constraints
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.compose.material3.OutlinedButton
import androidx.work.WorkManager
import com.antiv.app.R
import com.antiv.app.ui.components.tvRevealUnit
import com.antiv.app.ui.nav.tvTrackFocus
import com.antiv.app.ServiceLocator
import com.antiv.app.data.settings.AppSettings
import com.antiv.app.engine.ScanSession
import com.antiv.app.ui.components.UpdateErrorDetails
import com.antiv.app.ui.components.rememberUpdateRetryClock
import com.antiv.app.ui.nav.NavigationBus
import com.antiv.app.util.Formatters

/** Panel principal: estado de protección, última actividad y bases de firmas. */
@Composable
fun HomeScreen(
    onOpenScan: () -> Unit,
    onOpenUpdates: () -> Unit,
    onOpenHistory: () -> Unit = {},
    onOpenPending: () -> Unit = {},
    // Salud accionable: navegar a la ruta exacta del problema (pestaña o
    // sub-pantalla de ajustes; la sección la pide NavigationBus)
    onOpenRoute: (String) -> Unit = {}
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val signatureRepository = ServiceLocator.signatureRepository
    val meta by signatureRepository.metaFlow.collectAsStateWithLifecycle()
    val latestSession by ServiceLocator.historyRepository.latestSession()
        .collectAsStateWithLifecycle(initialValue = null)
    val pendingCount by ServiceLocator.historyRepository.pendingDetectionCount()
        .collectAsStateWithLifecycle(initialValue = 0)
    val settings by ServiceLocator.settingsRepository.settings
        .collectAsStateWithLifecycle(initialValue = AppSettings())
    val scanState by ServiceLocator.scanController.uiState.collectAsStateWithLifecycle()
    // FIX v1.1.21: estado del escaneo MANUAL (ScanSession, el mismo flujo que
    // la pestaña Escanear) para mostrar el progreso en vivo desde Inicio
    val scanSessionUi by com.antiv.app.engine.ScanSession.ui.collectAsStateWithLifecycle()

    // v1.3.6: estado REAL de la actualización (helper compartido con
    // Actualizaciones y Ajustes). Antes se observaba por TAG y el trabajo
    // PERIÓDICO — que está SIEMPRE en cola entre ejecuciones — pintaba
    // "Actualizando bases…" en cada apertura aunque no se descargara nada;
    // además "Detener" cancelaba el propio trabajo programado y la siguiente
    // apertura lo volvía a mostrar: el bucle de "se pone a actualizar"
    val updateActivity = com.antiv.app.ui.components.rememberUpdateActivity(context)
    val dbUpdating = updateActivity.active
    val nowMs = rememberUpdateRetryClock(settings.updateRetryAt, context)

    // Fecha/versión REAL de cada base (cabecera ClamAV-VDB) y salud
    // accionable: solo estado que la app conoce (archivos, ajustes,
    // servicios en memoria), cada problema con enlace a su ajuste exacto.
    val dbInfos = com.antiv.app.ui.components.rememberDatabaseFileInfos(
        includeCustom = settings.customDbUrl.isNotBlank(),
        refreshKey = meta.lastUpdateAt to meta.signatures
    )
    val fwState by ServiceLocator.firewallRepository.state.collectAsStateWithLifecycle()
    val urlDiag by ServiceLocator.urlFilterRepository.diag.collectAsStateWithLifecycle()
    val healthIssues = if (dbInfos.isEmpty()) emptyList() else {
        fun info(name: String) = dbInfos.firstOrNull { it.name == name }
            ?: com.antiv.app.data.DatabaseFileInfo(name, false, null, 0L)
        com.antiv.app.data.HealthCheck.evaluate(
            com.antiv.app.data.HealthInput(
                main = info("main.cvd"),
                daily = info("daily.cvd"),
                custom = info("custom.cvd"),
                customDbConfigured = settings.customDbUrl.isNotBlank(),
                updateIntervalHours = settings.dbUpdateIntervalHours,
                clamavEnabled = settings.clamavEnabled,
                scanMode = settings.scanMode,
                onlineEngines = listOf(
                    com.antiv.app.data.OnlineEngineState("Koodous", settings.koodousEnabled, true, settings.koodousToken.isNotBlank()),
                    com.antiv.app.data.OnlineEngineState("VirusTotal", settings.virusTotalEnabled, true, settings.virusTotalApiKey.isNotBlank()),
                    com.antiv.app.data.OnlineEngineState("MetaDefender", settings.metaDefenderEnabled, true, settings.metaDefenderKey.isNotBlank()),
                    com.antiv.app.data.OnlineEngineState("Kaspersky", settings.kasperskyEnabled, true, settings.kasperskyKey.isNotBlank()),
                    com.antiv.app.data.OnlineEngineState("MalwareBazaar", settings.malwareBazaarEnabled, true, settings.malwareBazaarKey.isNotBlank()),
                    com.antiv.app.data.OnlineEngineState("Safe Browsing", settings.safeBrowsingEnabled, true, settings.safeBrowsingKey.isNotBlank()),
                    com.antiv.app.data.OnlineEngineState("SecureZZ", settings.securezzEnabled, true, settings.securezzEmail.isNotBlank() && settings.securezzPass.isNotBlank()),
                    com.antiv.app.data.OnlineEngineState("NordVPN", settings.nordVpnEnabled, false, true),
                    com.antiv.app.data.OnlineEngineState("Jotti", settings.jottiEnabled, false, true),
                    com.antiv.app.data.OnlineEngineState("Dr.Web", settings.drWebEnabled, false, true),
                    com.antiv.app.data.OnlineEngineState("ClamAV online", settings.clamAvOnlineEnabled, false, true)
                ),
                firewallEnabled = settings.firewallEnabled,
                firewallRunning = fwState.running,
                urlFilterEnabled = settings.urlFilterEnabled,
                urlFilterActiveMode = urlDiag.activeMode,
                urlFilterDomainsCount = settings.urlFilterDomainsCount,
                urlFilterLastUpdateMs = settings.urlFilterLastUpdate,
                nowMs = nowMs
            )
        )
    }

    val attention = pendingCount > 0
    // v1.4.2: "Protegido" solo si alguna protección está activa; sin amenazas pero con
    // todo apagado = "Sin protección" (ámbar, no verde)
    val unprotected = !attention && !settings.realtimeEnabled &&
        !settings.urlFilterEnabled && !settings.firewallEnabled
    // v1.4.2: alguna proteccion apagada pero no todas = "Proteccion parcial"
    val partial = !attention && !unprotected &&
        (!settings.realtimeEnabled || !settings.urlFilterEnabled || !settings.firewallEnabled)
    val statusAmber = androidx.compose.ui.graphics.Color(0xFFFFB300)
    val statusRed = androidx.compose.ui.graphics.Color(0xFFFF6B6B)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // v1.4.2: el escudo lleva el color y la insignia del estado
                    // (ambar con "!" si es parcial, rojo con "X" si esta todo apagado)
                    StatusShieldIcon(
                        color = if (attention) MaterialTheme.colorScheme.error
                        else if (unprotected) statusRed
                        else if (partial) statusAmber else MaterialTheme.colorScheme.primary,
                        badge = if (unprotected) "X" else if (partial) "!" else null,
                        badgeColor = if (unprotected) statusRed else statusAmber
                    )
                    Column {
                        Text(
                            stringResource(
                                if (attention) R.string.home_status_attention
                                else if (unprotected) R.string.home_status_unprotected
                                else if (partial) R.string.home_status_partial
                                else R.string.home_status_protected
                            ),
                            style = MaterialTheme.typography.headlineSmall,
                            color = if (attention) MaterialTheme.colorScheme.error
                            else if (unprotected) statusRed
                            else if (partial) statusAmber else MaterialTheme.colorScheme.primary
                        )
                        Text(
                            stringResource(
                                if (attention) R.string.home_status_subtitle_attention
                                else if (unprotected) R.string.home_status_subtitle_unprotected
                                else if (partial) R.string.home_status_subtitle_partial
                                else R.string.home_status_subtitle_protected,
                                pendingCount
                            ),
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ProtectionRow(
                        on = settings.realtimeEnabled,
                        allOff = unprotected,
                        onText = stringResource(R.string.home_realtime_on),
                        offText = stringResource(R.string.home_realtime_off)
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ProtectionRow(
                        on = settings.urlFilterEnabled,
                        allOff = unprotected,
                        onText = stringResource(R.string.home_url_filter_on),
                        offText = stringResource(R.string.home_url_filter_off)
                    )
                }
                // v1.2.1: el estado del cortafuegos se une a las protecciones
                // que ya se muestran en Inicio (tiempo real y URL)
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    ProtectionRow(
                        on = settings.firewallEnabled,
                        allOff = unprotected,
                        onText = stringResource(R.string.home_firewall_on),
                        offText = stringResource(R.string.home_firewall_off)
                    )
                }
                // FIX v1.1.18: fecha de actualización de cada lista de
                // bloqueo (base, pornografia y personalizadas del usuario)
                if (settings.urlFilterEnabled) {
                    Text(
                        stringResource(
                            R.string.home_url_lists_base_fmt,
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
                                R.string.home_url_lists_porn_fmt,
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
                                R.string.home_url_lists_custom_fmt,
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
                }
                Text(
                    if (latestSession != null) {
                        stringResource(R.string.home_last_scan_fmt, Formatters.dateTime(latestSession!!.startedAt))
                    } else {
                        stringResource(R.string.home_last_scan_never)
                    },
                    style = MaterialTheme.typography.bodySmall
                )
                latestSession?.let { session ->
                    Text(
                        if (session.detectionCount > 0) {
                            stringResource(R.string.home_last_result_threats, session.detectionCount)
                        } else {
                            stringResource(R.string.home_last_result_clean)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = if (session.detectionCount > 0) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        }
                    )
                }
                // FIX v1.1.21: progreso del escaneo EN VIVO en Inicio, arriba
                // del botón (mismo estado que la pestaña Escanear: ScanSession)
                if (scanSessionUi.running) {
                    LinearProgressIndicator(
                        progress = {
                            if (scanSessionUi.total > 0) {
                                scanSessionUi.done.toFloat() / scanSessionUi.total
                            } else {
                                0f
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(scanSessionUi.phase, style = MaterialTheme.typography.titleSmall)
                    Text(
                        stringResource(
                            // v1.4.2: "elementos" si el contador mezcla apps y archivos
                            if (scanSessionUi.countsMixed) R.string.scan_progress_items else R.string.scan_progress,
                            scanSessionUi.done,
                            scanSessionUi.total,
                            scanSessionUi.current
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    // FIX v1.1.22: Detener y Pausar/Continuar también desde
                    // Inicio (las mismas acciones que la pestaña Escanear;
                    // viven en ScanSession, así que el estado es compartido)
                    Row(
                        modifier = Modifier.fillMaxWidth().height(androidx.compose.foundation.layout.IntrinsicSize.Max),
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Button(
                            onClick = { ScanSession.cancel() },
                            modifier = Modifier.tvTrackFocus("btn:stop_scan").weight(1f).fillMaxHeight()
                        ) {
                            Text("⏹️ " + stringResource(R.string.scan_stop))
                        }
                        Button(
                            onClick = {
                                if (scanSessionUi.paused) {
                                    ScanSession.resume()
                                } else {
                                    ScanSession.pause()
                                }
                            },
                            modifier = Modifier.weight(1f).fillMaxHeight()
                        ) {
                            Text(
                                (if (scanSessionUi.paused) "▶️ " else "⏸️ ") +
                                stringResource(
                                    if (scanSessionUi.paused) {
                                        R.string.scan_resume
                                    } else {
                                        R.string.scan_pause
                                    }
                                )
                            )
                        }
                    }
                }

                // v1.2.9: al terminar un escaneo (estado compartido de
                // ScanSession) se ofrece el informe completo también en Inicio.
                // v1.3.0: abre la pantalla propia del informe
                if (!scanSessionUi.running) {
                    scanSessionUi.summary?.let {
                        OutlinedButton(
                            onClick = { NavigationBus.requestedTab.value = "scan_report" },
                            modifier = Modifier.tvTrackFocus("btn:report").fillMaxWidth()
                        ) {
                            Text("📄 " + stringResource(R.string.scan_view_report))
                        }
                    }
                }

                Button(
                    onClick = onOpenScan,
                    enabled = !scanState.running,
                    modifier = Modifier.tvTrackFocus("first").fillMaxWidth()
                ) {
                    // FIX v1.1.22: mientras hay un escaneo en curso el botón
                    // muestra "Analizando..." en vez de "Iniciar escaneo"
                    // (manual de ScanSession o programado/en tiempo real de
                    // ScanController); seguirá pulsable para saltar a
                    // Escanear, donde están el Detener y el Pausar
                    Text(
                        (if (scanSessionUi.running || scanState.running) "⏳ " else "🔍 ") +
                        stringResource(
                            if (scanSessionUi.running || scanState.running) {
                                R.string.home_scanning
                            } else {
                                R.string.scan_start
                            }
                        )
                    )
                }

                // v1.2.6: el Historial va DEBAJO de "Iniciar escaneo", dentro
                // de la misma tarjeta (v1.2.5 lo puso como botón suelto y se
                // podía leer como parte de otra sección)
                if (pendingCount > 0) {
                    Button(
                        onClick = onOpenPending,
                        modifier = Modifier.tvTrackFocus("btn:pending").fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.home_open_pending))
                    }
                }
                Button(
                    onClick = onOpenHistory,
                    modifier = Modifier.tvTrackFocus("btn:history").fillMaxWidth()
                ) {
                    Text(stringResource(R.string.home_open_history))
                }
            }
        }

        // Salud accionable: problemas reales con enlace al ajuste exacto.
        // Hasta leer las cabeceras (dbInfos vacío) no se pinta: un "sin
        // problemas" provisional sería mentira si luego aparece uno.
        if (dbInfos.isNotEmpty()) {
            com.antiv.app.ui.components.HealthCard(healthIssues, onOpenRoute)
        }

        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    stringResource(R.string.home_databases_title),
                    style = MaterialTheme.typography.titleMedium
                )
                // Bases oficiales ClamAV (main.cvd + daily.cvd)
                if (meta.signatures > 0) {
                    Text(
                        stringResource(
                            R.string.home_databases_loaded_fmt,
                            Formatters.compactCount(meta.signatures.toLong()),
                            Formatters.compactCount(maxOf(meta.signaturesSeen, meta.signatures).toLong()),
                            listOf(meta.mainSigs, meta.dailySigs, meta.customSigs).count { it > 0 }
                        ),
                        style = MaterialTheme.typography.bodyMedium
                    )
                } else {
                    Text(
                        stringResource(R.string.home_databases_none),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                // Versión y fecha de build REALES de cada base (cabecera
                // ClamAV-VDB), con aviso si daily.cvd está caducada
                com.antiv.app.ui.components.DatabaseInfoLines(
                    dbInfos, settings.dbUpdateIntervalHours, nowMs
                )
                Text(
                    if (meta.lastUpdateAt > 0) {
                        stringResource(R.string.home_last_update_fmt, Formatters.dateTime(meta.lastUpdateAt))
                    } else {
                        stringResource(R.string.home_last_update_never)
                    },
                    style = MaterialTheme.typography.bodySmall
                )
                // v1.2.2: fecha de la última actualización de las listas de la
                // Protección de URLs (base, pornografía y personalizadas)
                val urlListsLastUpdate = maxOf(
                    settings.urlFilterBaseUpdate,
                    settings.urlFilterPornUpdate,
                    settings.urlFilterLastUpdate
                )
                Text(
                    stringResource(
                        R.string.home_url_lists_last_fmt,
                        if (urlListsLastUpdate > 0) {
                            Formatters.dateTime(urlListsLastUpdate)
                        } else {
                            stringResource(R.string.home_last_update_never)
                        }
                    ),
                    style = MaterialTheme.typography.bodySmall
                )
                if (dbUpdating) {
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
                        if (updateActivity.progressFile != null) {
                            stringResource(
                                R.string.updates_progress_fmt,
                                updateActivity.progressFile,
                                Formatters.bytes(updateActivity.progressDone),
                                Formatters.bytes(updateActivity.progressTotal)
                            )
                        } else {
                            stringResource(R.string.updates_waiting)
                        },
                        style = MaterialTheme.typography.bodySmall
                    )
                    // Detener aborta la descarga REAL (manual/reintento/periódico
                    // en curso). El trabajo programado NO se toca: su próxima cita
                    // sigue valiendo según la configuración (v1.3.6)
                    OutlinedButton(
                        onClick = { com.antiv.app.work.UpdateCancellation.stopAll(context) },
                        modifier = Modifier.tvTrackFocus("btn:stop_update").fillMaxWidth()
                    ) {
                        Text("⏹️ " + stringResource(R.string.scan_stop))
                    }
                }
                // v1.3.6: la programada pendiente se muestra como lo que es —
                // una cita futura según la configuración, no una descarga
                if (!dbUpdating && updateActivity.scheduled && updateActivity.nextScheduledAt > 0) {
                    Text(
                        stringResource(
                            R.string.home_update_scheduled_fmt,
                            Formatters.dateTime(updateActivity.nextScheduledAt)
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                // Error persistente con contador del reintento automático
                if (!dbUpdating && settings.lastUpdateError.isNotBlank()) {
                    UpdateErrorDetails(settings.lastUpdateError, settings.updateRetryAt, nowMs)
                }
                // FIX v1.1.18: el botón lleva a la pestaña Actualizaciones
                // (allí está el progreso, el Detener y las listas de URL)
                Button(
                    onClick = { onOpenUpdates() },
                    modifier = Modifier.tvTrackFocus("btn:updates").fillMaxWidth()
                ) {
                    Text((if (dbUpdating) "⏳ " else "🔄 ") + stringResource(if (dbUpdating) R.string.home_updating else R.string.home_update_now))
                }
            }
        }
    }
}

/**
 * v1.4.2: escudo grande del estado con insignia opcional ("!" parcial,
 * "X" todo apagado), en la misma posicion que en la notificacion.
 */
@Composable
private fun StatusShieldIcon(color: Color, badge: String?, badgeColor: Color) {
    Box(modifier = Modifier.size(48.dp)) {
        Icon(
            Icons.Filled.Shield,
            contentDescription = null,
            tint = color,
            modifier = Modifier
                .size(44.dp)
                .align(Alignment.TopStart)
        )
        if (badge != null) {
            Box(
                modifier = Modifier
                    .size(20.dp)
                    .align(Alignment.BottomEnd)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surface)
                    .border(1.8.dp, badgeColor, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    badge,
                    color = badgeColor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}

/**
 * v1.4.2: linea de una proteccion. Encendida, el check de siempre; apagada,
 * triangulo ambar si el estado es parcial y X roja si estan todas apagadas.
 */
@Composable
private fun ProtectionRow(on: Boolean, allOff: Boolean, onText: String, offText: String) {
    val amber = Color(0xFFFFB300)
    val red = Color(0xFFFF6B6B)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        when {
            on -> Icon(
                Icons.Filled.CheckCircle,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.secondary,
                modifier = Modifier.size(18.dp)
            )
            allOff -> Box(
                modifier = Modifier
                    .size(18.dp)
                    .border(1.6.dp, red, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.Filled.Close,
                    contentDescription = null,
                    tint = red,
                    modifier = Modifier.size(11.dp)
                )
            }
            else -> Icon(
                Icons.Filled.Warning,
                contentDescription = null,
                tint = amber,
                modifier = Modifier.size(18.dp)
            )
        }
        Text(
            if (on) onText else offText,
            style = MaterialTheme.typography.bodySmall,
            color = if (on) MaterialTheme.colorScheme.onSurface else if (allOff) red else amber
        )
    }
}
