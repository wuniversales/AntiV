package com.antiv.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.CvdHeaderParser
import com.antiv.app.data.DatabaseFileInfo
import com.antiv.app.data.DatabaseStaleness
import com.antiv.app.data.HealthIssue
import com.antiv.app.data.HealthTarget
import com.antiv.app.ui.nav.NavigationBus
import com.antiv.app.ui.nav.tvTrackFocus
import com.antiv.app.util.Formatters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Lee en IO los metadatos reales de cada base (cabecera ClamAV-VDB de los
 * primeros 512 bytes). [refreshKey] cambia cuando se descargan bases nuevas
 * (lastUpdateAt / firmas cargadas) para releer sin reiniciar la pantalla.
 */
@Composable
fun rememberDatabaseFileInfos(
    includeCustom: Boolean,
    refreshKey: Any
): List<DatabaseFileInfo> {
    val repo = ServiceLocator.signatureRepository
    val infos by produceState(initialValue = emptyList(), includeCustom, refreshKey) {
        value = withContext(Dispatchers.IO) {
            val files = mutableListOf(repo.mainFile(), repo.dailyFile())
            if (includeCustom || repo.customFile().exists()) files += repo.customFile()
            files.map { file ->
                DatabaseFileInfo(
                    name = file.name,
                    present = file.isFile,
                    header = CvdHeaderParser.readHeader(file),
                    fileTimeMs = if (file.isFile) file.lastModified() else 0L
                )
            }
        }
    }
    return infos
}

/**
 * Una línea por base con su versión y fecha REALES (cabecera), no la de
 * descarga, más el aviso de caducidad de daily.cvd si supera el umbral de
 * [DatabaseStaleness]. Compartido por Inicio y Actualizaciones.
 */
@Composable
fun DatabaseInfoLines(
    infos: List<DatabaseFileInfo>,
    updateIntervalHours: Int,
    nowMs: Long
) {
    infos.forEach { info ->
        val header = info.header
        when {
            !info.present -> Text(
                stringResource(R.string.health_db_missing_fmt, info.name),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
            header != null -> Text(
                stringResource(
                    R.string.db_info_fmt,
                    info.name,
                    header.version?.toString() ?: "?",
                    header.buildTimeMs?.let { Formatters.dateTime(it) }
                        ?: stringResource(R.string.db_info_date_unknown),
                    header.signatures?.let { Formatters.compactCount(it) } ?: "?"
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            else -> Text(
                stringResource(
                    R.string.db_info_no_header_fmt,
                    info.name,
                    if (info.fileTimeMs > 0) Formatters.dateTime(info.fileTimeMs)
                    else stringResource(R.string.db_info_date_unknown)
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
    val daily = infos.firstOrNull { it.name == "daily.cvd" }
    if (daily != null && DatabaseStaleness.isDailyStale(daily, updateIntervalHours, nowMs)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                Icons.Filled.Warning,
                contentDescription = null,
                tint = Color(0xFFFFB300),
                modifier = Modifier.size(18.dp)
            )
            Text(
                stringResource(
                    R.string.health_daily_stale_fmt,
                    DatabaseStaleness.ageDays(daily.effectiveTimeMs, nowMs)
                ),
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFFFB300)
            )
        }
    }
}

/**
 * v1.4.4: filas de bases para Actualizaciones. Una base por bloque, de arriba
 * abajo (nombre, firmas cargadas y version/fecha/firmas de la base), con una
 * linea fina entre ellas. En Inicio se sigue usando [DatabaseInfoLines].
 * [loaded] lleva el texto "X de Y cargadas" ya formateado de cada archivo.
 */
@Composable
fun DatabaseRows(
    infos: List<DatabaseFileInfo>,
    loaded: Map<String, String>,
    updateIntervalHours: Int,
    nowMs: Long
) {
    infos.forEachIndexed { index, info ->
        if (index > 0) {
            HorizontalDivider(
                modifier = Modifier.padding(vertical = 8.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )
        }
        val header = info.header
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(info.name, style = MaterialTheme.typography.bodyMedium)
            when {
                !info.present -> Text(
                    stringResource(R.string.health_db_missing_nofile_fmt),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
                else -> {
                    loaded[info.name]?.let { text ->
                        Text(
                            text,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (header != null) {
                        Text(
                            stringResource(
                                R.string.db_info_nofile_fmt,
                                header.version?.toString() ?: "?",
                                header.buildTimeMs?.let { Formatters.dateTime(it) }
                                    ?: stringResource(R.string.db_info_date_unknown),
                                header.signatures?.let { Formatters.compactCount(it) } ?: "?"
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        Text(
                            stringResource(
                                R.string.db_info_nofile_no_header_fmt,
                                if (info.fileTimeMs > 0) Formatters.dateTime(info.fileTimeMs)
                                else stringResource(R.string.db_info_date_unknown)
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
    val daily = infos.firstOrNull { it.name == "daily.cvd" }
    if (daily != null && DatabaseStaleness.isDailyStale(daily, updateIntervalHours, nowMs)) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                Icons.Filled.Warning,
                contentDescription = null,
                tint = Color(0xFFFFB300),
                modifier = Modifier.size(18.dp)
            )
            Text(
                stringResource(
                    R.string.health_daily_stale_fmt,
                    DatabaseStaleness.ageDays(daily.effectiveTimeMs, nowMs)
                ),
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFFFB300)
            )
        }
    }
}

/**
 * Tarjeta de salud de Inicio: problemas detectables de verdad, cada uno con
 * su acción que navega a la pantalla/sección exacta donde se arregla
 * ([onOpenRoute] recibe la ruta; la sección se pide por
 * [NavigationBus.requestedSection] y SectionCard hace scroll hasta ella).
 * Sin problemas: una línea de "todo bien", para que se vea que se comprobó.
 */
@Composable
fun HealthCard(
    issues: List<HealthIssue>,
    onOpenRoute: (String) -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                stringResource(R.string.health_title),
                style = MaterialTheme.typography.titleMedium
            )
            if (issues.isEmpty()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        Icons.Filled.CheckCircle,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        stringResource(R.string.health_ok),
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
            issues.forEach { issue ->
                HealthIssueRow(issue, onOpenRoute)
            }
        }
    }
}

@Composable
private fun HealthIssueRow(issue: HealthIssue, onOpenRoute: (String) -> Unit) {
    val text = when (issue) {
        is HealthIssue.DatabaseMissing ->
            stringResource(R.string.health_db_missing_fmt, issue.fileName)
        is HealthIssue.DailyStale ->
            stringResource(R.string.health_daily_stale_fmt, issue.ageDays)
        is HealthIssue.CustomDatabaseMissing ->
            stringResource(R.string.health_custom_missing)
        is HealthIssue.ClamAvEngineOff ->
            stringResource(R.string.health_clamav_off)
        is HealthIssue.OnlineEnginesWithoutKey ->
            stringResource(R.string.health_online_no_key_fmt, issue.engineNames.joinToString(", "))
        is HealthIssue.OnlineModeWithoutEngines ->
            stringResource(R.string.health_online_mode_none)
        is HealthIssue.FirewallNotRunning ->
            stringResource(R.string.health_firewall_not_running)
        is HealthIssue.UrlFilterNotRunning ->
            stringResource(R.string.health_urlfilter_not_running)
        is HealthIssue.UrlListsStale ->
            stringResource(R.string.health_url_lists_stale)
    }
    // Ruta + título EXACTO de la sección destino (con su emoji, tal como lo
    // compone SettingsScreen) para que SectionCard haga scroll hasta ella.
    val (route, sectionTitle) = when (issue.target) {
        HealthTarget.UPDATES -> "updates" to null
        HealthTarget.FIREWALL -> "firewall" to null
        HealthTarget.SETTINGS_DATABASES ->
            "settings_antivirus" to ("🗄️ " + stringResource(R.string.settings_section_databases))
        HealthTarget.SETTINGS_ONLINE ->
            "settings_antivirus" to ("🌐 " + stringResource(R.string.settings_section_online))
        HealthTarget.SETTINGS_SCAN_MODE ->
            "settings_antivirus" to ("🎚️ " + stringResource(R.string.set_sec_mode))
        HealthTarget.SETTINGS_URL_FILTER ->
            "settings_web" to ("🔗 " + stringResource(R.string.settings_section_urlfilter))
    }
    val actionLabel = when (issue.target) {
        HealthTarget.UPDATES -> stringResource(R.string.health_action_updates)
        HealthTarget.FIREWALL -> stringResource(R.string.health_action_firewall)
        else -> stringResource(R.string.health_action_settings)
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Icon(
            Icons.Filled.Warning,
            contentDescription = null,
            tint = Color(0xFFFFB300),
            modifier = Modifier.size(18.dp)
        )
        Text(
            text,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.weight(1f)
        )
        OutlinedButton(
            onClick = {
                NavigationBus.requestedSection.value = sectionTitle
                onOpenRoute(route)
            },
            modifier = Modifier.tvTrackFocus(
                "btn:health:" + if (issue is HealthIssue.DatabaseMissing) issue.fileName
                else issue.javaClass.simpleName
            )
        ) {
            Text(actionLabel)
        }
    }
}
