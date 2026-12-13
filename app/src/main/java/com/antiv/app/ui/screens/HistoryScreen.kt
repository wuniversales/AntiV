package com.antiv.app.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import com.antiv.app.ui.icons.History
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.R
import com.antiv.app.ui.nav.tvTrackFocus
import com.antiv.app.ServiceLocator
import com.antiv.app.data.db.ScanSessionEntity
import com.antiv.app.data.db.ScannedAppEntity
import com.antiv.app.data.db.SessionStatus
import com.antiv.app.data.db.SessionTypes
import com.antiv.app.ui.components.DetectionFileCards
import com.antiv.app.util.Formatters
import kotlinx.coroutines.launch
import com.antiv.app.ui.components.tvTextFieldEscape

/** Historial de escaneos con detalle de detecciones y acciones.
 * v1.2.5: es una sub-pantalla abierta desde Inicio (onBack != null → botón
 * "← Inicio"); sin onBack se comporta como pantalla normal.
 * v1.3.1: las tarjetas de detección viven en ui.components.DetectionCards,
 * compartidas con la pantalla del informe del escaneo. */
@Composable
fun HistoryScreen(onBack: (() -> Unit)? = null) {
    val scope = rememberCoroutineScope()
    val sessions by ServiceLocator.historyRepository.sessions()
        .collectAsStateWithLifecycle(initialValue = emptyList())
    var expandedId by remember { mutableStateOf<Long?>(null) }
    // v1.2.3: borrado de una sesión concreta y de todo el historial
    var confirmDeleteAll by remember { mutableStateOf(false) }
    var confirmDeleteSession by remember { mutableStateOf<ScanSessionEntity?>(null) }
    // v1.4.1: apps analizadas de la sesión abierta (lista perezosa + filtro)
    val scannedApps by remember(expandedId) {
        expandedId?.let { ServiceLocator.historyRepository.scannedAppsForSession(it) }
            ?: kotlinx.coroutines.flow.flowOf(emptyList())
    }.collectAsStateWithLifecycle(initialValue = emptyList())
    var appQuery by remember(expandedId) { mutableStateOf("") }
    var appFilter by remember(expandedId) { mutableStateOf(0) } // 0 todas, 1 amenazas, 2 riesgo, 3 limpias
    val visibleApps = remember(scannedApps, appQuery, appFilter) {
        scannedApps.filter { a ->
            val byFilter = when (appFilter) {
                1 -> a.verdict == 1
                2 -> a.risk >= 1
                3 -> a.verdict == 0
                else -> true
            }
            byFilter && (appQuery.isBlank() ||
                a.label.contains(appQuery, true) || a.packageName.contains(appQuery, true))
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // v1.2.5: cabecera de vuelta (la pestaña del historial ya no existe)
        if (onBack != null) {
            TextButton(
                onClick = onBack,
                modifier = Modifier.padding(start = 8.dp)
            ) {
                Text("← " + stringResource(R.string.nav_home))
            }
        }
        Box(modifier = Modifier.weight(1f)) {
            if (sessions.isEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(
                        Icons.Filled.History,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(64.dp)
                    )
                    Text(stringResource(R.string.history_empty), style = MaterialTheme.typography.titleMedium)
                    Text(
                        stringResource(R.string.history_empty_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    // v1.2.3: eliminar todo el historial (con confirmación)
                    item(key = "delete_all") {
                        FilledTonalButton(
                            onClick = { confirmDeleteAll = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("🗑️ " + stringResource(R.string.history_delete_all))
                        }
                    }
                    sessions.forEach { session ->
                        item(key = "session_${session.id}") {
                            SessionCard(
                                session = session,
                                expanded = expandedId == session.id,
                                onToggle = {
                                    expandedId = if (expandedId == session.id) null else session.id
                                },
                                onDelete = { confirmDeleteSession = session }
                            )
                        }
                        if (expandedId == session.id) {
                            item(key = "apps_head_${session.id}") {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (scannedApps.isEmpty()) {
                                        Text(
                                            stringResource(R.string.hist_apps_none),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    } else {
                                        Text(
                                            stringResource(
                                                if (session.type == SessionTypes.URL) R.string.history_services_fmt
                                                else R.string.hist_apps_title_fmt,
                                                scannedApps.size
                                            ),
                                            style = MaterialTheme.typography.titleSmall
                                        )
                                        OutlinedTextField(
                                            value = appQuery,
                                            onValueChange = { appQuery = it },
                                            singleLine = true,
                                            label = { Text(stringResource(R.string.hist_apps_search)) },
                                            modifier = Modifier.fillMaxWidth().tvTextFieldEscape()
                                        )
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            listOf(
                                                R.string.hist_filter_all,
                                                R.string.hist_filter_threat,
                                                R.string.hist_filter_risk,
                                                R.string.hist_filter_clean
                                            ).forEachIndexed { idx, res ->
                                                FilterChip(
                                                    selected = appFilter == idx,
                                                    onClick = { appFilter = idx },
                                                    label = { Text(stringResource(res)) }
                                                )
                                            }
                                        }
                                        if (visibleApps.isEmpty()) {
                                            Text(
                                                stringResource(R.string.hist_apps_no_match),
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                            items(visibleApps, key = { "app_${it.id}" }) { app ->
                                ScannedAppRow(app)
                            }
                        }
                    }
                }
            }
        }
    }

    // Confirmación de vaciado total
    if (confirmDeleteAll) {
        AlertDialog(
            onDismissRequest = { confirmDeleteAll = false },
            title = { Text(stringResource(R.string.history_confirm_delete_all_title)) },
            text = { Text(stringResource(R.string.history_confirm_delete_text)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDeleteAll = false
                    expandedId = null
                    scope.launch { ServiceLocator.historyRepository.clearAll() }
                }) {
                    Text("🗑️ " + stringResource(R.string.history_delete_all))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteAll = false }) {
                    Text("❌ " + stringResource(R.string.common_cancel))
                }
            }
        )
    }
    // Confirmación de borrado de una sesión concreta
    confirmDeleteSession?.let { session ->
        AlertDialog(
            onDismissRequest = { confirmDeleteSession = null },
            title = { Text(stringResource(R.string.history_confirm_delete_title)) },
            text = { Text(stringResource(R.string.history_confirm_delete_text)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDeleteSession = null
                    if (expandedId == session.id) expandedId = null
                    scope.launch { ServiceLocator.historyRepository.deleteSession(session.id) }
                }) {
                    Text("🗑️ " + stringResource(R.string.history_delete_entry))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteSession = null }) {
                    Text("❌ " + stringResource(R.string.common_cancel))
                }
            }
        )
    }
}

@Composable
private fun SessionCard(
    session: ScanSessionEntity,
    expanded: Boolean,
    onToggle: () -> Unit,
    onDelete: () -> Unit
) {
    // v1.4.3 (TV): borde primario al tener el foco del D-pad
    val cardInteraction = remember { MutableInteractionSource() }
    val cardFocused by cardInteraction.collectIsFocusedAsState()
    Card(
        onClick = onToggle,
        modifier = Modifier.tvTrackFocus("session:" + session.id).fillMaxWidth(),
        interactionSource = cardInteraction,
        border = if (cardFocused) BorderStroke(2.dp, MaterialTheme.colorScheme.primary) else null
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            // v1.2.5: ARCHIVOS infectados (hashes distintos), no detecciones —
            // un archivo con varias amenazas cuenta UNA vez
            val sessionDetections by ServiceLocator.historyRepository
                .detectionsForSession(session.id)
                .collectAsStateWithLifecycle(initialValue = emptyList())
            val infectedFiles = if (sessionDetections.isEmpty() && session.detectionCount > 0) {
                // mientras el flujo carga, usa el total de la sesión (límite
                // superior; coincide cuando cada archivo tiene 1 amenaza)
                session.detectionCount
            } else {
                sessionDetections.map { it.sha256.ifBlank { it.apkPath } }.distinct().size
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(sessionTypeLabel(session.type), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                if (infectedFiles > 0) {
                    Text(
                        stringResource(R.string.history_detections_fmt, infectedFiles),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.error,
                        fontWeight = FontWeight.SemiBold
                    )
                } else {
                    Text(
                        stringResource(R.string.history_no_detections),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                // v1.2.3: eliminar esta sesión del historial
                IconButton(onClick = onDelete) {
                    Icon(
                        Icons.Filled.Delete,
                        contentDescription = stringResource(R.string.history_delete_entry),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Text(
                Formatters.dateTime(session.startedAt),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                stringResource(
                    if (session.type == SessionTypes.URL) R.string.history_services_fmt
                    else R.string.history_apps_fmt,
                    session.appsScanned
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (session.status == SessionStatus.CANCELLED) {
                Text(
                    stringResource(R.string.scan_cancelled),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            AnimatedVisibility(visible = expanded) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    HorizontalDivider()
                    // v1.3.1: tarjetas de detección compartidas con el informe
                    DetectionFileCards(sessionDetections)
                }
            }
        }
    }
}

@Composable
private fun sessionTypeLabel(type: String): String = stringResource(
    when (type) {
        SessionTypes.MANUAL -> R.string.history_type_manual
        SessionTypes.SCHEDULED -> R.string.history_type_scheduled
        SessionTypes.REALTIME -> R.string.history_type_realtime
        SessionTypes.SHARE -> R.string.history_type_share
        SessionTypes.URL -> R.string.history_type_url
        else -> R.string.history_type_manual
    }
)

@Composable
private fun ScannedAppRow(app: ScannedAppEntity) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(app.label.ifBlank { app.packageName }, style = MaterialTheme.typography.bodyMedium, maxLines = 1,
                overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
            if (app.packageName.isNotBlank() && app.packageName != app.label) {
                Text(
                    app.packageName,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis
                )
            }
            val method = when (app.method) {
                1 -> R.string.hist_m_local
                2 -> R.string.hist_m_cloud
                3 -> R.string.hist_m_both
                else -> null
            }
            if (method != null) {
                Text(
                    stringResource(method),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        Column(horizontalAlignment = Alignment.End) {
            Text(
                stringResource(
                    when (app.verdict) {
                        0 -> R.string.hist_v_clean
                        1 -> R.string.hist_v_threat
                        2 -> R.string.hist_v_unknown
                        else -> R.string.hist_v_notscanned
                    }
                ),
                style = MaterialTheme.typography.labelMedium,
                color = if (app.verdict == 1) MaterialTheme.colorScheme.error
                else MaterialTheme.colorScheme.onSurface
            )
            if (app.risk >= 1) {
                Text(
                    stringResource(
                        R.string.hist_risk_fmt,
                        stringResource(if (app.risk >= 2) R.string.risk_level_high else R.string.risk_level_medium)
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
