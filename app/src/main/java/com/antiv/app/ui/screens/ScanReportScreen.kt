package com.antiv.app.ui.screens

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
import com.antiv.app.ui.icons.Error
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.R
import com.antiv.app.engine.ScanItemResult
import com.antiv.app.engine.ScanSession
import com.antiv.app.engine.ScanSummary
import com.antiv.app.ui.components.DetectionFileCards
import com.antiv.app.ui.components.tvRevealUnit

/**
 * v1.3.0: pantalla del INFORME COMPLETO de la última tirada de escaneo —
 * la abre el botón "Ver informe completo" (Escanear/Inicio) y el toque en
 * la notificación de resultado. Sigue el estilo del Historial: resumen,
 * amenazas agrupadas por archivo (nombre + firmas) y el listado de las apps
 * analizadas con su estado (infectada / error / limpia). Los datos viven en
 * ScanSession (nivel de proceso), así que la pantalla sobrevive al cambio
 * de pestaña.
 */
@Composable
fun ScanReportScreen(onBack: () -> Unit) {
    val ui by ScanSession.ui.collectAsStateWithLifecycle()
    androidx.compose.runtime.LaunchedEffect(Unit) { ScanSession.loadLatestFromHistory() }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        TextButton(onClick = onBack) {
            Text("← " + stringResource(R.string.nav_scan))
        }
        Text(
            stringResource(R.string.scan_report_title),
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold
        )
        val summary = ui.summary
        if (summary == null) {
            Text(
                stringResource(R.string.scan_report_empty),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            return@Column
        }

        // v1.4.1: cuando la tirada es de archivos (descargas/tiempo real) los
        // elementos llevan packageName en blanco: el informe habla de «archivos»
        val itemsAreFiles = ui.lastItems.isNotEmpty() &&
            ui.lastItems.all { it.target.packageName.isBlank() }

        // ---- resumen (los mismos conteos que la notificación) ----
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    stringResource(
                        if (itemsAreFiles) R.string.scan_report_files_fmt
                        else R.string.scan_report_apps_fmt,
                        summary.apps
                    )
                )
                Text(stringResource(R.string.scan_report_infected_fmt, summary.infected))
                Text(stringResource(R.string.scan_report_errors_fmt, summary.errors))
                val mins = summary.durationMs / 60000
                val secs = (summary.durationMs % 60000) / 1000
                Text(stringResource(R.string.scan_report_duration_fmt, "$mins:" + secs.toString().padStart(2, '0')))
                if (ui.cancelled) {
                    Text(
                        stringResource(R.string.scan_stopped),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // ---- amenazas detectadas, agrupadas por archivo (como Historial) ----
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    stringResource(R.string.scan_report_detections_header),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                if (ui.lastDetections.isEmpty()) {
                    Text(
                        stringResource(R.string.notif_scan_clean),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                } else {
                    // v1.3.1: las MISMAS tarjetas del Historial (agrupadas por
                    // archivo, con los botones desinstalar / eliminar / lista
                    // blanca) — el informe es visualmente idéntico al historial
                    // y las acciones quedan reflejadas también en él
                    DetectionFileCards(ui.lastDetections)
                }
                // v1.4.2: "Ver informe detallado" bajo el resultado — una
                // tarjeta por motor con TODAS las apps analizadas y su
                // resultado en ese motor (mismo diseño que compartir/URL).
                // Solo con datos de la tirada en curso: el historial no
                // guarda el resultado por motor
                val engineCards = remember(ui.lastItems) {
                    val engines = ui.lastItems
                        .flatMap { it.engineResults }
                        .map { it.engine }
                        .distinct()
                    engines.map { eng ->
                        com.antiv.app.ui.components.EngineReportCard(
                            eng,
                            ui.lastItems.map { item ->
                                com.antiv.app.ui.components.EngineReportRow(
                                    item.target.label.ifBlank { item.target.packageName },
                                    item.engineResults.firstOrNull { it.engine == eng }
                                )
                            }
                        )
                    }
                }
                var showDetail by remember { mutableStateOf(false) }
                if (engineCards.isNotEmpty()) {
                    if (!showDetail) {
                        OutlinedButton(
                            onClick = { showDetail = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("📋 " + stringResource(R.string.share_report_button))
                        }
                    } else {
                        TextButton(onClick = { showDetail = false }) {
                            Text("← " + stringResource(R.string.scan_report_title))
                        }
                        com.antiv.app.ui.components.EngineReportCards(engineCards)
                    }
                }
            }
        }

        // ---- apps analizadas (todas, con su estado) ----
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    stringResource(
                        if (itemsAreFiles) R.string.scan_report_section_files
                        else R.string.scan_report_section_apps
                    ),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                val sorted = remember(ui.lastItems) {
                    // infectadas primero, después con error, luego limpias
                    ui.lastItems.sortedWith(
                        compareByDescending<ScanItemResult> { it.isDetected }
                            .thenByDescending { it.risk?.level?.ordinal ?: -1 }
                    )
                }
                if (sorted.isEmpty()) {
                    Text(
                        stringResource(R.string.scan_report_empty_apps),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    sorted.forEach { item -> AppReportRow(item) }
                    if (summary.apps > sorted.size) {
                        Text(
                            stringResource(R.string.scan_report_more_fmt, summary.apps - sorted.size),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // ---- archivos de las fases sistema/almacenamiento ----
        if (summary.files > 0) {
            Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        stringResource(R.string.scan_report_section_files),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(stringResource(R.string.scan_report_files_fmt, summary.files))
                    Text(
                        stringResource(R.string.scan_report_files_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

/** Fila de una app analizada: estado (icono) + nombre + firma/error. */
@Composable
private fun AppReportRow(item: ScanItemResult) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        val (icon, tint) = when {
            item.isDetected -> Icons.Filled.Warning to MaterialTheme.colorScheme.error
            item.status == com.antiv.app.engine.ScanStatus.NOT_SCANNED ->
                Icons.Filled.Error to MaterialTheme.colorScheme.onSurfaceVariant
            item.status == com.antiv.app.engine.ScanStatus.UNKNOWN_REPUTATION ->
                Icons.Filled.Warning to MaterialTheme.colorScheme.tertiary
            else -> Icons.Filled.CheckCircle to MaterialTheme.colorScheme.primary
        }
        Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(16.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                item.target.label.ifBlank { item.target.packageName },
                style = MaterialTheme.typography.bodyMedium
            )
            when {
                item.isDetected -> Text(
                    item.detections.joinToString(", ") { it.signature },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
                item.error != null -> Text(
                    stringResource(R.string.scan_report_error_fmt, item.error),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                item.status == com.antiv.app.engine.ScanStatus.NOT_SCANNED -> Text(
                    stringResource(R.string.scan_status_not_scanned),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                item.status == com.antiv.app.engine.ScanStatus.UNKNOWN_REPUTATION -> {
                    val noteTexts = item.onlineNotes.map { note ->
                        when (note.kind) {
                            com.antiv.app.engine.OnlineNote.UPLOADED ->
                                stringResource(R.string.online_note_uploaded, note.engine)
                            com.antiv.app.engine.OnlineNote.TOO_LARGE ->
                                stringResource(R.string.online_note_too_large, note.engine)
                            com.antiv.app.engine.OnlineNote.PENDING ->
                                stringResource(R.string.online_note_pending, note.engine)
                            else -> stringResource(R.string.online_note_missing, note.engine)
                        }
                    }
                    Text(
                        stringResource(R.string.scan_status_unknown) +
                            noteTexts.joinToString("") { " · $it" },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                else -> Text(
                    stringResource(R.string.notif_scan_clean),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            item.risk?.let { RiskLine(it) }
        }
    }
}


/** v1.4.0: "Riesgo por permisos" — aparte de la detección de virus. */
@Composable
private fun RiskLine(risk: com.antiv.app.engine.PermissionRisk) {
    val context = androidx.compose.ui.platform.LocalContext.current
    var open by remember { mutableStateOf(false) }
    val level = when (risk.level) {
        com.antiv.app.engine.PermissionRisk.Level.HIGH -> R.string.risk_level_high
        com.antiv.app.engine.PermissionRisk.Level.MEDIUM -> R.string.risk_level_medium
        else -> R.string.risk_level_low
    }
    // v1.4.3 (TV): cabecera enfocable de ancho completo (antes un Text con
    // clickable estrecho que el D-pad no alcanzaba entre otros controles)
    com.antiv.app.ui.components.ExpandableHeader(
        text = (if (open) "▾ " else "▸ ") + "⚠️ " + stringResource(R.string.risk_title) + ": " + stringResource(level),
        onToggle = { open = !open },
        color = MaterialTheme.colorScheme.tertiary,
        style = MaterialTheme.typography.labelSmall
    )
    if (open) {
        com.antiv.app.ui.components.Submenu {
        risk.reasons.forEach { key ->
            val id = context.resources.getIdentifier(key, "string", context.packageName)
            if (id != 0) {
                Text(
                    "• " + stringResource(id),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        Text(
            stringResource(R.string.risk_not_virus),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        }
    }
}
