package com.antiv.app.ui.components

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Surface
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.db.DetectionActions
import com.antiv.app.data.db.DetectionEntity
import com.antiv.app.data.db.EngineIds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * v1.3.1: tarjetas de detección COMPARTIDAS por el Historial y por la
 * pantalla del informe del escaneo (extraídas de HistoryScreen). Así el
 * informe muestra las amenazas EXACTAMENTE igual que el historial: mismo
 * estilo de tarjeta, motor, firmas, hash, ruta y los mismos botones de
 * acción (desinstalar la app, eliminar el archivo o añadir a la lista
 * blanca), que quedan también reflejados en el historial.
 */

/** Agrupa detecciones por archivo (mismo SHA-256) y una tarjeta por grupo. */
@Composable
fun DetectionFileCards(detections: List<DetectionEntity>) {
    if (detections.isEmpty()) {
        Text(
            stringResource(R.string.history_no_detections),
            style = MaterialTheme.typography.bodySmall
        )
    } else {
        // FIX v1.2.4: agrupa las detecciones por archivo (mismo SHA-256; si el
        // hash viniera vacío, por ruta). Un archivo con varias amenazas se
        // muestra UNA sola vez con todas sus amenazas dentro.
        val groups = remember(detections) {
            detections
                .groupBy { it.sha256.ifBlank { it.apkPath } }
                .values
                .map { group -> group.sortedBy { it.id } }
        }
        groups.forEach { DetectionCard(it) }
    }
}

@Composable
fun DetectionCard(items: List<DetectionEntity>) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var deleteFailed by remember(items.first().id) { mutableStateOf(false) }
    val first = items.first()

    // FIX v1.2.3: "Desinstalar" solo tiene sentido para apps INSTALADAS. En los
    // análisis vía "Compartir con AntiV" (packageName = "share") el archivo no
    // está instalado: se ofrece eliminar el archivo de su ruta.
    val isInstalled = remember(first.packageName) {
        val pkg = first.packageName
        !pkg.isNullOrBlank() && pkg != "share" && runCatching {
            context.packageManager.getPackageInfo(pkg, 0)
        }.isSuccess
    }

    // Acción consolidada del grupo: solo se considera resuelta si TODAS las
    // detecciones del archivo tienen el mismo resultado.
    val actions = items.map { it.action }
    val groupAction = when {
        actions.all { it == DetectionActions.TRUSTED } -> DetectionActions.TRUSTED
        actions.all { it == DetectionActions.UNINSTALLED } -> DetectionActions.UNINSTALLED
        actions.all { it == DetectionActions.DELETED } -> DetectionActions.DELETED
        else -> DetectionActions.PENDING
    }
    val pending = groupAction == DetectionActions.PENDING

    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        first.appLabel,
                        style = MaterialTheme.typography.titleSmall
                    )
                    // v1.2.5: cuántas amenazas tiene ESTE archivo
                    Text(
                        stringResource(R.string.history_threat_count_fmt, items.size),
                        style = MaterialTheme.typography.bodySmall,
                        color = if (pending) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        }
                    )
                }
                // Motores que marcaron este archivo (sin repetir)
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    items.map { it.engine }.distinct().forEach { EngineChip(it) }
                }
            }
            // Una línea por amenaza del archivo
            items.forEach { detection ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "• ",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        detection.signature,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (pending) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
                // Procedencia del veredicto online (motor en el chip de
                // arriba; aquí fecha y caché/consulta nueva). Las
                // detecciones locales o anteriores a la migración no la
                // tienen (verdictAt = 0) y no muestran línea.
                if (detection.verdictAt > 0) {
                    Text(
                        verdictProvenanceText(
                            detection.verdictAt,
                            com.antiv.app.engine.VerdictSource.parse(detection.verdictSource),
                            pending = false
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(start = 12.dp)
                    )
                }
            }
            Text(
                stringResource(R.string.history_hash_label) + ": " + first.sha256.take(24) + "…",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            // v1.2.3: ruta del archivo analizado (útil antes de eliminarlo)
            Text(
                first.apkPath,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            when (groupAction) {
                DetectionActions.PENDING -> Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (isInstalled) {
                        TextButton(onClick = {
                            val intent = Intent(
                                Intent.ACTION_DELETE,
                                Uri.parse("package:${first.packageName}")
                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            try {
                                context.startActivity(intent)
                            } catch (_: Exception) {
                                // Sin gestor de desinstalación disponible
                            }
                        }) {
                            Text("🗑️ " + stringResource(R.string.history_action_uninstall))
                        }
                    } else {
                        TextButton(onClick = {
                            scope.launch {
                                val deleted = withContext(Dispatchers.IO) {
                                    runCatching { File(first.apkPath).delete() }.getOrDefault(false)
                                }
                                if (deleted) {
                                    // marca todas las detecciones del archivo
                                    ServiceLocator.historyRepository.markShaDeleted(first.sha256)
                                } else {
                                    deleteFailed = true
                                }
                            }
                        }) {
                            Text("🗑️ " + stringResource(R.string.history_delete_file))
                        }
                    }
                    TextButton(onClick = {
                        scope.launch {
                            // v1.2.3: para archivos compartidos el identificador
                            // visible es el nombre del archivo, no "share"
                            val identifier = if (first.packageName == "share") {
                                first.appLabel
                            } else {
                                first.packageName
                            }
                            ServiceLocator.historyRepository.trust(first.sha256, identifier)
                            ServiceLocator.historyRepository.markShaTrusted(first.sha256)
                        }
                    }) {
                        Text("➕ " + stringResource(R.string.history_action_trust))
                    }
                }
                DetectionActions.UNINSTALLED -> Text(
                    stringResource(R.string.history_uninstalled),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                DetectionActions.TRUSTED -> Text(
                    stringResource(R.string.history_trusted),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
                // v1.2.3: el archivo fue eliminado de su ruta
                DetectionActions.DELETED -> Text(
                    stringResource(R.string.history_deleted),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                else -> {}
            }
            if (deleteFailed) {
                Text(
                    stringResource(R.string.history_delete_failed),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

@Composable
fun EngineChip(engine: String) {
    val labelRes = when (engine) {
        EngineIds.CLAMAV -> R.string.history_engine_clamav
        EngineIds.CLAMAV_NATIVE -> R.string.history_engine_clamav_native
        EngineIds.KOODOUS -> R.string.history_engine_koodous
        EngineIds.VIRUSTOTAL -> R.string.history_engine_virustotal
        EngineIds.METADEFENDER -> R.string.history_engine_metadefender
        EngineIds.KASPERSKY -> R.string.history_engine_kaspersky
        EngineIds.MALWAREBAZAAR -> R.string.history_engine_malwarebazaar
        EngineIds.NORDVPN -> R.string.history_engine_nordvpn
        EngineIds.JOTTI -> R.string.history_engine_jotti
        EngineIds.DRWEB -> R.string.history_engine_drweb
        EngineIds.CLAMAVONLINE -> R.string.history_engine_clamavonline
        EngineIds.SECUREZZ -> R.string.history_engine_securezz
        else -> R.string.history_engine_clamav
    }
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = MaterialTheme.colorScheme.secondaryContainer
    ) {
        Text(
            stringResource(labelRes),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSecondaryContainer,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
        )
    }
}
