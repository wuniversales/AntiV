package com.antiv.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.engine.AppTarget
import com.antiv.app.engine.ShareCopy
import com.antiv.app.ui.theme.AntiVTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * FIX v1.1.16: "Compartir con AntiV". Recibe ACTION_SEND (un archivo) y
 * ACTION_SEND_MULTIPLE (varios), copia los streams a caché y los analiza con
 * el mismo motor (ScanController) que los escaneos manuales, con resultados
 * por archivo y persistencia en el Historial (sesión tipo SHARE).
 * v1.2.3: si se detecta una amenaza, cada resultado ofrece "Eliminar archivo"
 * (copia en caché y, si el proveedor lo permite, el original) y "Añadir a la
 * lista blanca" (el hash deja de detectarse en los próximos escaneos).
 */
class ShareScanActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // RONDA 3: la copia va en IO con topes (antes en el hilo
        // principal, sin límite: ANR y caché llena con envíos enormes)
        setContent {
            AntiVTheme(
                themeMode = ServiceLocator.settingsRepository.settingsBlocking().themeMode
            ) {
                var shared by remember { mutableStateOf<List<Pair<Uri, File>>?>(null) }
                LaunchedEffect(Unit) {
                    shared = withContext(Dispatchers.IO) { copySharedFiles() }
                }
                val files = shared
                if (files == null) {
                    Surface(modifier = Modifier.fillMaxSize()) {
                        Column(
                            modifier = Modifier.fillMaxSize().padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Text(
                                stringResource(R.string.share_title),
                                style = MaterialTheme.typography.headlineMedium
                            )
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                } else {
                    ShareScanScreen(files)
                }
            }
        }
    }

    /** Copia los streams compartidos a caché (los motores necesitan un File).
     * v1.2.3: devuelve pares (URI original, copia local) para poder borrar
     * también el original cuando el usuario lo pida tras una detección. */
    private fun copySharedFiles(): List<Pair<Uri, File>> {
        val uris = ArrayList<Uri>()
        when (intent?.action) {
            Intent.ACTION_SEND_MULTIPLE -> {
                @Suppress("DEPRECATION")
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.let(uris::addAll)
            }
            Intent.ACTION_SEND -> {
                @Suppress("DEPRECATION")
                (intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))?.let(uris::add)
            }
        }
        if (uris.isEmpty()) return emptyList()
        val dir = File(cacheDir, "share_scan").apply {
            deleteRecursively()
            mkdirs()
        }
        val out = ArrayList<Pair<Uri, File>>()
        var n = 0
        var totalBytes = 0L
        for (uri in uris.take(ShareCopy.MAX_FILES)) {
            if (totalBytes >= ShareCopy.MAX_TOTAL_BYTES) break
            runCatching {
                val original = contentResolver.query(
                    uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null
                )?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0) else null
                } ?: "archivo_${n + 1}"
                val safe = original.replace(Regex("[^A-Za-z0-9._()\\- ]"), "_").take(80)
                val dest = File(dir, "${System.currentTimeMillis()}_${n}_$safe")
                val copied = contentResolver.openInputStream(uri)?.use { input ->
                    ShareCopy.copyLimited(
                        input, dest,
                        minOf(ShareCopy.MAX_FILE_BYTES, ShareCopy.MAX_TOTAL_BYTES - totalBytes)
                    )
                } ?: -1
                if (copied > 0) {
                    totalBytes += copied
                    out += (uri to dest)
                }
                n++
            }
        }
        return out
    }
}

@Composable
private fun ShareScanScreen(files: List<Pair<Uri, File>>) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val ui by ServiceLocator.scanController.uiState.collectAsStateWithLifecycle()
    var noDatabases by remember(files) { mutableStateOf(false) }
    // v1.4.2: informe detallado por motor (pantalla aparte dentro de la misma)
    var showDetail by remember { mutableStateOf(false) }

    // FIX v1.2.2: el efecto depende de `files` y solo espera mientras haya un
    // escaneo EN CURSO. Antes se salía también si `finished` era true, y el
    // resultado del archivo compartido ANTERIOR (que persiste en el
    // ScanController) bloqueaba para siempre el análisis de los nuevos
    // archivos compartidos.
    LaunchedEffect(files) {
        if (files.isEmpty()) return@LaunchedEffect
        val controller = ServiceLocator.scanController
        while (controller.uiState.value.running) {
            kotlinx.coroutines.delay(250)
        }
        if (ServiceLocator.signatureRepository.hasDatabases()) {
            controller.startShareScan(
                files.map { (_, file) ->
                    AppTarget(
                        packageName = "share",
                        label = file.name,
                        apkPaths = listOf(file.absolutePath)
                    )
                }
            )
        } else {
            noDatabases = true
        }
    }

    Surface(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                stringResource(R.string.share_title),
                style = MaterialTheme.typography.headlineMedium
            )
            when {
                files.isEmpty() -> {
                    Text(stringResource(R.string.share_no_files))
                }
                noDatabases -> {
                    Text(
                        stringResource(R.string.share_no_databases),
                        color = MaterialTheme.colorScheme.error
                    )
                }
                ui.running -> {
                    LinearProgressIndicator(
                        progress = {
                            if (ui.total > 0) ui.scanned.toFloat() / ui.total else 0f
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        stringResource(R.string.share_scanning_fmt, ui.scanned, ui.total),
                        style = MaterialTheme.typography.bodyMedium
                    )
                    if (ui.currentLabel.isNotBlank()) {
                        Text(
                            ui.currentLabel,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    OutlinedButton(
                        onClick = { ServiceLocator.scanController.cancelShareScan() },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("⏹️ " + stringResource(R.string.scan_stop))
                    }
                }
                ui.finished -> {
                    // v1.2.5: ARCHIVOS infectados (no detecciones) + total de
                    // amenazas en el resumen
                    val infectedCount = ui.items.count { it.isDetected }
                    Text(
                        stringResource(
                            if (ui.detections > 0) R.string.share_summary_fmt
                            else R.string.share_summary_clean_fmt,
                            ui.scanned,
                            if (ui.detections > 0) infectedCount else ui.detections,
                            ui.detections
                        ),
                        style = MaterialTheme.typography.titleMedium
                    )
                    // v1.2.4: acciones MASIVAS cuando se detecta más de una
                    // amenaza: eliminar todos los archivos detectados o añadir
                    // todos sus hashes a la lista blanca
                    val detectedCount = ui.items.count { it.isDetected }
                    var bulkMessage by remember(ui.items) { mutableStateOf("") }
                    var bulkApplied by remember(ui.items) { mutableStateOf(false) }
                    val deleteAllLabel = stringResource(R.string.share_delete_all_threats)
                    val trustAllLabel = stringResource(R.string.share_trust_all)
                    val allDeletedText = stringResource(R.string.share_all_deleted)
                    val allTrustedText = stringResource(R.string.share_all_trusted)
                    val failedText = stringResource(R.string.history_delete_failed)
                    if (detectedCount >= 2 && !bulkApplied) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TextButton(onClick = {
                                scope.launch {
                                    var anyDeleted = false
                                    ui.items.forEachIndexed { index, item ->
                                        if (!item.isDetected) return@forEachIndexed
                                        // RONDA 3: mapear por ruta, no por índice
                                        // (el escaneo emite en orden de fin)
                                        val entry = files.firstOrNull {
                                            it.second.absolutePath ==
                                                item.target.apkPaths.firstOrNull()
                                        } ?: return@forEachIndexed
                                        val sha = item.detections.firstOrNull()?.sha256
                                            ?: item.sha256
                                        val ok = withContext(Dispatchers.IO) {
                                            val cached = runCatching {
                                                entry.second.delete()
                                            }.getOrDefault(false)
                                            val original = runCatching {
                                                context.contentResolver.delete(
                                                    entry.first, null, null
                                                ) > 0
                                            }.getOrDefault(false)
                                            cached || original
                                        }
                                        if (ok) {
                                            anyDeleted = true
                                            if (!sha.isNullOrBlank()) {
                                                ServiceLocator.historyRepository.markShaDeleted(sha)
                                            }
                                        }
                                    }
                                    bulkApplied = true
                                    bulkMessage = if (anyDeleted) allDeletedText else failedText
                                }
                            }) {
                                Text("🗑️ " + deleteAllLabel)
                            }
                            TextButton(onClick = {
                                scope.launch {
                                    ui.items.forEach { item ->
                                        if (!item.isDetected) return@forEach
                                        val sha = item.detections.firstOrNull()?.sha256
                                            ?: item.sha256
                                        if (!sha.isNullOrBlank()) {
                                            ServiceLocator.historyRepository.trust(
                                                sha, item.target.label
                                            )
                                            ServiceLocator.historyRepository.markShaTrusted(sha)
                                        }
                                    }
                                    bulkApplied = true
                                    bulkMessage = allTrustedText
                                }
                            }) {
                                Text("➕ " + trustAllLabel)
                            }
                        }
                    }
                    if (bulkMessage.isNotBlank()) {
                        Text(
                            bulkMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    // v1.4.2: una tarjeta por motor con TODOS los archivos y su
                    // resultado en ese motor (informe detallado, pantalla aparte)
                    val engineCards = run {
                        val order = LinkedHashMap<String, MutableMap<Int, com.antiv.app.engine.EngineOutcome>>()
                        ui.items.forEachIndexed { idx, item ->
                            item.engineResults.forEach { eo ->
                                order.getOrPut(eo.engine) { LinkedHashMap() }[idx] = eo
                            }
                        }
                        order.map { (engine, perFile) ->
                            com.antiv.app.ui.components.EngineReportCard(
                                engine,
                                ui.items.mapIndexed { idx, item ->
                                    com.antiv.app.ui.components.EngineReportRow(item.target.label, perFile[idx])
                                }
                            )
                        }
                    }
                    if (showDetail) {
                        // ---- informe detallado por motor ----
                        TextButton(onClick = { showDetail = false }) {
                            Text("← " + stringResource(R.string.share_title))
                        }
                        Text(
                            "📋 " + stringResource(R.string.share_engines_title),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        com.antiv.app.ui.components.EngineReportCards(engineCards)
                    } else {
                    // v1.4.2: mismo diseño que el "Informe del escaneo"
                    // ---- resumen ----
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(stringResource(R.string.scan_report_files_fmt, ui.scanned))
                            Text(stringResource(R.string.scan_report_infected_fmt, infectedCount))
                            Text(
                                stringResource(
                                    R.string.scan_report_errors_fmt,
                                    ui.items.count { it.error != null || it.notScanned }
                                )
                            )
                            if (ui.cancelled) {
                                Text(
                                    stringResource(R.string.scan_stopped),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                    // ---- amenazas detectadas ----
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                stringResource(R.string.scan_report_detections_header),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            if (infectedCount == 0) {
                                Text(
                                    stringResource(R.string.notif_scan_clean),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            } else {
                                ui.items.forEachIndexed { index, item ->
                                    if (item.isDetected) {
                                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                            Text(
                                                stringResource(R.string.share_infected_fmt, item.target.label),
                                                style = MaterialTheme.typography.bodyMedium,
                                                color = MaterialTheme.colorScheme.error
                                            )
                                            Text(
                                                stringResource(R.string.history_threat_count_fmt, item.detections.size) +
                                                    ": " + item.detections.joinToString(" · ") { it.signature },
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                            // v1.2.3: acciones sobre la amenaza (se
                                            // ocultan tras una acción masiva, v1.2.4)
                                            val entry = files.firstOrNull { it.second.absolutePath == item.target.apkPaths.firstOrNull() }
                                            if (entry != null && !bulkApplied) {
                                                ThreatActions(item, entry, context)
                                            }
                                        }
                                    }
                                }
                            }
                            // v1.4.2: botón al informe detallado por motor
                            if (engineCards.isNotEmpty()) {
                                OutlinedButton(
                                    onClick = { showDetail = true },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("📋 " + stringResource(R.string.share_report_button))
                                }
                            }
                        }
                    }
                    // ---- archivos analizados (todos, con su estado) ----
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                stringResource(R.string.share_files_title),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            ui.items.forEach { item ->
                                val (emoji, textRes) = when {
                                    item.isDetected -> "❌" to R.string.share_infected_fmt
                                    item.isClean -> "✅" to R.string.share_clean_fmt
                                    item.status == com.antiv.app.engine.ScanStatus.UNKNOWN_REPUTATION ->
                                        "❔" to R.string.share_unknown_fmt
                                    else -> "⚠️" to R.string.share_error_fmt
                                }
                                Column {
                                    Text(
                                        emoji + " " + stringResource(textRes, item.target.label),
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = if (item.isDetected) {
                                            MaterialTheme.colorScheme.error
                                        } else {
                                            MaterialTheme.colorScheme.onSurface
                                        }
                                    )
                                    if (item.isDetected) {
                                        Text(
                                            stringResource(R.string.history_threat_count_fmt, item.detections.size) +
                                                ": " + item.detections.joinToString(" · ") { it.signature },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    } else if (item.error != null) {
                                        Text(
                                            item.error,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                        }
                    }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

/** Texto localizado de una nota de motor en línea (v1.2.5). */
@Composable
private fun onlineNoteLabel(note: com.antiv.app.engine.OnlineNote): String = when (note.kind) {
    com.antiv.app.engine.OnlineNote.UPLOADED ->
        stringResource(R.string.online_note_uploaded, note.engine)
    com.antiv.app.engine.OnlineNote.TOO_LARGE ->
        stringResource(R.string.online_note_too_large, note.engine)
    com.antiv.app.engine.OnlineNote.PENDING ->
        stringResource(R.string.online_note_pending, note.engine)
    else -> stringResource(R.string.online_note_missing, note.engine)
}

/** Acciones sobre una amenaza detectada al compartir un archivo (v1.2.3):
 * eliminar el archivo (copia y original, si el proveedor lo permite) o
 * añadir su hash a la lista blanca. v1.2.4: ambas acciones actualizan también
 * el estado de las detecciones en el historial. */
@Composable
private fun ThreatActions(
    item: com.antiv.app.engine.ScanItemResult,
    entry: Pair<Uri, File>,
    context: android.content.Context
) {
    val scope = rememberCoroutineScope()
    // textos resueltos FUERA de la corrutina (stringResource es composable)
    val deleteLabel = stringResource(R.string.history_delete_file)
    val trustLabel = stringResource(R.string.history_action_trust)
    val deletedText = stringResource(R.string.history_deleted)
    val failedText = stringResource(R.string.history_delete_failed)
    var handled by remember(entry) { mutableStateOf("") }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        TextButton(onClick = {
            scope.launch {
                val deleted = withContext(Dispatchers.IO) {
                    val cached = runCatching { entry.second.delete() }.getOrDefault(false)
                    // ContentResolver.delete devuelve Int (nº de filas borradas)
                    val original = runCatching {
                        context.contentResolver.delete(entry.first, null, null) > 0
                    }.getOrDefault(false)
                    cached || original
                }
                if (deleted) {
                    val sha = item.detections.firstOrNull()?.sha256 ?: item.sha256
                    if (!sha.isNullOrBlank()) {
                        ServiceLocator.historyRepository.markShaDeleted(sha)
                    }
                }
                handled = if (deleted) deletedText else failedText
            }
        }) {
            Text("🗑️ " + deleteLabel)
        }
        TextButton(onClick = {
            scope.launch {
                val sha = item.detections.firstOrNull()?.sha256 ?: item.sha256
                if (!sha.isNullOrBlank()) {
                    // identificador visible: el nombre del archivo compartido
                    ServiceLocator.historyRepository.trust(sha, entry.second.name)
                    ServiceLocator.historyRepository.markShaTrusted(sha)
                    handled = trustLabel
                }
            }
        }) {
            Text("➕ " + trustLabel)
        }
    }
    if (handled.isNotBlank()) {
        Text(
            handled,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
