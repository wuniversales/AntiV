package com.antiv.app.ui.screens

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.BackHandler
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Build
import com.antiv.app.ui.icons.FlashOn
import com.antiv.app.ui.icons.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.R
import com.antiv.app.ui.components.tvRevealUnit
import com.antiv.app.ui.nav.tvTrackFocus
import com.antiv.app.engine.AdvancedScanner
import com.antiv.app.engine.DhizukuRunner
import com.antiv.app.engine.PrivMode
import com.antiv.app.engine.PrivilegedAvailability
import androidx.compose.material3.OutlinedTextField
import com.antiv.app.ServiceLocator
import com.antiv.app.engine.ScanSession
import com.antiv.app.engine.ShizukuRunner
import com.antiv.app.ui.nav.NavigationBus
import rikka.shizuku.Shizuku

/**
 * Pantalla de escaneo con tres modos. La lógica vive en [ScanSession] (a
 * nivel de proceso): el progreso sigue vivo al cambiar de pestaña y el
 * escaneo continúa aunque se cierre la app (servicio en primer plano).
 */
@Composable
fun ScanScreen() {
    val context = LocalContext.current
    val appContext = context.applicationContext
    val ui by ScanSession.ui.collectAsStateWithLifecycle()
    var privMode by remember { mutableStateOf(PrivMode.ROOT) }
    var waitingShizuku by remember { mutableStateOf(false) }
    var waitingDhizuku by remember { mutableStateOf(false) }

    fun startAdvanced() {
        when (privMode) {
            PrivMode.ROOT -> ScanSession.startRootScan(appContext)
            PrivMode.SHIZUKU -> {
                if (!PrivilegedAvailability.shizukuBinderPresent()) {
                    ScanSession.showMessage(context.getString(R.string.priv_unavailable_shizuku))
                    return
                }
                if (PrivilegedAvailability.shizukuGranted()) {
                    ScanSession.startPrivilegedScan(appContext, ShizukuRunner())
                } else {
                    waitingShizuku = true
                    PrivilegedAvailability.requestShizukuPermission(99)
                }
            }
            PrivMode.DHIZUKU -> {
                if (!PrivilegedAvailability.dhizukuPresent(appContext)) {
                    ScanSession.showMessage(context.getString(R.string.priv_unavailable_dhizuku))
                    return
                }
                if (PrivilegedAvailability.dhizukuGranted(appContext)) {
                    ScanSession.startPrivilegedScan(appContext, DhizukuRunner())
                } else {
                    waitingDhizuku = true
                    PrivilegedAvailability.requestDhizukuPermission { granted ->
                        waitingDhizuku = false
                        if (granted) ScanSession.startPrivilegedScan(appContext, DhizukuRunner())
                    }
                }
            }
        }
    }

    // Resultado del permiso de Shizuku
    DisposableEffect(Unit) {
        val listener = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
            if (requestCode == 99) {
                waitingShizuku = false
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    ScanSession.startPrivilegedScan(appContext, ShizukuRunner())
                }
            }
        }
        Shizuku.addRequestPermissionResultListener(listener)
        onDispose { Shizuku.removeRequestPermissionResultListener(listener) }
    }

    // v1.4.2: al volver de Ajustes (permiso «todos los archivos») se vuelve
    // a evaluar el estado del permiso: sin esto el aviso rojo no se quitaba
    var resumeTick by remember { mutableStateOf(0) }
    val lifecycleOwner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val obs = androidx.lifecycle.LifecycleEventObserver { _, event ->
            if (event == androidx.lifecycle.Lifecycle.Event.ON_RESUME) resumeTick++
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }

    // v1.4.2: el aviso rojo «Primero descarga las bases» se quedaba aunque ya
    // estuvieran descargadas: se reevalua al entrar, al volver y al cambiar
    LaunchedEffect(resumeTick, ui.message) {
        ScanSession.clearNoDatabasesMessageIfReady(appContext)
    }

    // "Acceso a todos los archivos" (Android 11+)
    val allFilesLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { }
    fun openAllFilesSettings() {
        val specific = Intent(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
            Uri.parse("package:${context.packageName}")
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val generic = Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { context.startActivity(specific) }
            .onFailure { runCatching { context.startActivity(generic) } }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            stringResource(R.string.scan_title),
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold
        )

        // v1.3.3: mientras hay un análisis en marcha SOLO se muestra la barra
        // de progreso (las opciones de análisis desaparecen); al terminar, la
        // vista de resultado con el botón del informe completo queda hasta que
        // el usuario pulse Volver, retroceda (botón atrás del sistema) o toque
        // de nuevo "Escanear" en el menú inferior.
        var resultView by remember { mutableStateOf(false) }
        val scanReselects by NavigationBus.scanTabReselects.collectAsStateWithLifecycle()
        LaunchedEffect(scanReselects) {
            if (scanReselects > 0 && !ui.running) resultView = false
        }
        LaunchedEffect(ui.running) {
            if (ui.running) resultView = true
        }
        BackHandler(enabled = !ui.running && resultView && ui.summary != null) {
            resultView = false
        }

        if (ui.running || resultView) {
            if (ui.running) {
                Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        LinearProgressIndicator(
                            progress = { if (ui.total > 0) ui.done.toFloat() / ui.total else 0f },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text(ui.phase, style = MaterialTheme.typography.titleSmall)
                        // v1.4.2: "elementos" cuando el contador mezcla apps y
                        // archivos (completo/privilegiado); "apps" si solo apps
                        Text(
                            stringResource(
                                if (ui.countsMixed) R.string.scan_progress_items else R.string.scan_progress,
                                ui.done, ui.total, ui.current
                            )
                        )
                        if (ui.phase == context.getString(R.string.scan_phase_system) ||
                            ui.phase == context.getString(R.string.scan_phase_storage) ||
                            ui.phase == context.getString(R.string.scan_phase_privileged)
                        ) {
                            Text(
                                stringResource(R.string.scan_progress_file, ui.current),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        // FIX v1.1.16: en la MISMA fila — Detener a la izquierda
                        // y Pausar/Continuar a su derecha (antes quedaban apilados)
                        Row(
                            modifier = Modifier.fillMaxWidth().height(androidx.compose.foundation.layout.IntrinsicSize.Max),
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Button(
                                onClick = { ScanSession.cancel() },
                                modifier = Modifier.weight(1f).fillMaxHeight()
                            ) {
                                Text("⏹️ " + stringResource(R.string.scan_stop))
                            }
                            Button(
                                onClick = {
                                    if (ui.paused) ScanSession.resume() else ScanSession.pause()
                                },
                                modifier = Modifier.weight(1f).fillMaxHeight()
                            ) {
                                Text(
                                    (if (ui.paused) "▶️ " else "⏸️ ") +
                                    stringResource(
                                        if (ui.paused) R.string.scan_resume else R.string.scan_pause
                                    )
                                )
                            }
                        }
                    }
                }
            }
            ui.summary?.let { sum ->
                Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(stringResource(R.string.scan_summary_files, sum.files))
                        Text(
                            stringResource(R.string.scan_done_summary, sum.apps, sum.infected, sum.errors)
                        )
                        if (ui.cancelled) {
                            Text(
                                stringResource(R.string.scan_stopped),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        // v1.2.9: al terminar cualquier escaneo se ofrece el
                        // informe completo. v1.3.0: abre la PANTALLA del informe
                        // (también la abre el toque en la notificación de resultado)
                        OutlinedButton(onClick = {
                            NavigationBus.requestedTab.value = "scan_report"
                        }) {
                            Text("📄 " + stringResource(R.string.scan_view_report))
                        }
                        // v1.3.3: salir de la vista de resultado y volver a
                        // mostrar todas las opciones de análisis
                        OutlinedButton(onClick = { resultView = false }) {
                            Text("↩ " + stringResource(R.string.scan_back_to_options))
                        }
                    }
                }
            }
        } else {
        Text(
            stringResource(R.string.scan_mode_header),
            style = MaterialTheme.typography.titleMedium
        )

        // Análisis rápido
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.FlashOn, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        stringResource(R.string.scan_mode_quick),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                Text(
                    stringResource(R.string.scan_mode_quick_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Button(onClick = { ScanSession.startQuick(appContext) }, enabled = !ui.running, modifier = Modifier.tvTrackFocus("first").fillMaxWidth()) {
                    Text("🔍 " + stringResource(R.string.scan_mode_quick))
                }
            }
        }

        // Escaneo completo
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Storage, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        stringResource(R.string.scan_mode_full),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                Text(
                    stringResource(R.string.scan_mode_full_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (Build.VERSION.SDK_INT >= 30 && resumeTick >= 0 && !AdvancedScanner.hasAllFilesAccess(Build.VERSION.SDK_INT)) {
                    Text(
                        stringResource(R.string.scan_all_files_required),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                    TextButton(onClick = { openAllFilesSettings() }) {
                        Text("⚙️ " + stringResource(R.string.scan_all_files_open_settings))
                    }
                }
                Button(onClick = { ScanSession.startFull(appContext) }, enabled = !ui.running, modifier = Modifier.tvTrackFocus("full").fillMaxWidth()) {
                    Text("🔍 " + stringResource(R.string.scan_mode_full))
                }
            }
        }

        // Escaneo avanzado (privilegiado)
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Build, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        stringResource(R.string.scan_mode_advanced),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                Text(
                    stringResource(R.string.scan_mode_advanced_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                DropdownField(
                    label = stringResource(R.string.scan_privileged_mode),
                    options = listOf(
                        PrivMode.ROOT to stringResource(R.string.priv_root),
                        PrivMode.SHIZUKU to stringResource(R.string.priv_shizuku),
                        PrivMode.DHIZUKU to stringResource(R.string.priv_dhizuku)
                    ),
                    selected = privMode,
                    onSelect = { privMode = it }
                )
                Text(
                    when (privMode) {
                        PrivMode.ROOT -> stringResource(R.string.priv_root_desc)
                        PrivMode.SHIZUKU -> stringResource(R.string.priv_shizuku_desc)
                        PrivMode.DHIZUKU -> stringResource(R.string.priv_dhizuku_desc)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Button(onClick = { startAdvanced() }, enabled = !ui.running, modifier = Modifier.tvTrackFocus("advanced").fillMaxWidth()) {
                    Text("🔍 " + stringResource(R.string.scan_mode_advanced))
                }
            }
        }



        // FIX v1.1.17: análisis de una URL introducida por el usuario —
        // URLhaus (abuse.ch) + descarga y ClamAV + VirusTotal si está activo
        val urlState by ServiceLocator.urlScanner.state.collectAsStateWithLifecycle()
        var urlInput by remember { mutableStateOf("") }
        Card(modifier = Modifier.fillMaxWidth().tvRevealUnit()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "🌍 " + stringResource(R.string.url_scan_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                // v1.4.5 (TV): mismo campo que el buscador del cortafuegos,
                // para no quedarse atrapado con el mando en la tele
                com.antiv.app.ui.components.TvSearchField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = stringResource(R.string.url_scan_hint)
                )
                Row(
                    modifier = Modifier.fillMaxWidth().height(androidx.compose.foundation.layout.IntrinsicSize.Max),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Button(
                        onClick = { ServiceLocator.urlScanner.scan(urlInput) },
                        enabled = !urlState.running && urlInput.isNotBlank(),
                        modifier = Modifier.weight(1f).fillMaxHeight()
                    ) {
                        Text("🌍 " + stringResource(R.string.url_scan_button))
                    }
                    if (urlState.running) {
                        OutlinedButton(
                            onClick = { ServiceLocator.urlScanner.cancel() },
                            modifier = Modifier.weight(1f).fillMaxHeight()
                        ) {
                            Text("⏹️ " + stringResource(R.string.scan_stop))
                        }
                    }
                }
                if (urlState.running) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    if (urlState.progress.isNotBlank()) {
                        Text(
                            urlState.progress,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                if (urlState.error.isNotBlank()) {
                    Text(
                        urlState.error,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                if (urlState.finished) {
                    Text(
                        stringResource(
                            if (urlState.detected) R.string.url_scan_malicious
                            else R.string.url_scan_clean,
                            urlState.url
                        ),
                        style = MaterialTheme.typography.titleSmall,
                        color = if (urlState.detected) {
                            MaterialTheme.colorScheme.error
                        } else {
                            MaterialTheme.colorScheme.primary
                        }
                    )
                    // v1.4.2: "Ver informe detallado" → una tarjeta por
                    // servicio con la URL analizada y su resultado
                    var showUrlDetail by remember { mutableStateOf(false) }
                    if (!showUrlDetail) {
                        OutlinedButton(
                            onClick = { showUrlDetail = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("📋 " + stringResource(R.string.share_report_button))
                        }
                    } else {
                        TextButton(onClick = { showUrlDetail = false }) {
                            Text("← " + stringResource(R.string.url_scan_title))
                        }
                        com.antiv.app.ui.components.EngineReportCards(
                            urlState.sources.map { src ->
                                com.antiv.app.ui.components.EngineReportCard(
                                    src.engine,
                                    listOf(
                                        com.antiv.app.ui.components.EngineReportRow(
                                            urlState.url,
                                            com.antiv.app.engine.EngineOutcome(
                                                src.engine,
                                                when {
                                                    src.malicious -> com.antiv.app.engine.EngineOutcome.Kind.DETECTED
                                                    src.inconclusive -> com.antiv.app.engine.EngineOutcome.Kind.INCONCLUSIVE
                                                    else -> com.antiv.app.engine.EngineOutcome.Kind.CLEAN
                                                },
                                                src.detail
                                            )
                                        )
                                    )
                                )
                            }
                        )
                    }
                }
            }
        }

        if (waitingShizuku) {
            Text(stringResource(R.string.priv_permission_request), style = MaterialTheme.typography.bodySmall)
        }
        if (waitingDhizuku) {
            Text(stringResource(R.string.priv_permission_dhizuku), style = MaterialTheme.typography.bodySmall)
        }

        // v1.3.3: cierre de la rama "opciones" — el progreso y el resultado
        // viven en la rama del if de arriba; el mensaje de estado se comparte
        }
        ui.message?.let { messageText ->
            Text(messageText, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** Selector desplegable genérico (valor → etiqueta). */
@Composable
private fun <T> DropdownField(
    label: String,
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    Column {
        Text(label, style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(4.dp))
        Box {
            // v1.4.3 (TV): ancho completo para que el D-pad lo alcance en
            // orden (un botón estrecho quedaba saltado entre otros controles)
            OutlinedButton(onClick = { expanded = true }, modifier = Modifier.fillMaxWidth()) {
                Text(options.firstOrNull { it.first == selected }?.second ?: "")
                Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
            }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                options.forEach { (value, optionLabel) ->
                    DropdownMenuItem(
                        text = { Text(optionLabel) },
                        onClick = {
                            expanded = false
                            onSelect(value)
                        }
                    )
                }
            }
        }
    }
}
