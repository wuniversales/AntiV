package com.antiv.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.settings.BackupCrypto
import com.antiv.app.ui.components.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.antiv.app.ui.components.tvTextFieldEscape

/**
 * v1.4.1: copia de seguridad de ajustes (incluye claves API) cifrada con una
 * contraseña elegida por el usuario. Guardar/abrir con el selector del sistema.
 */
@Composable
fun BackupSection() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val repo = ServiceLocator.settingsRepository

    // 0 = nada, 1 = pedir contraseña para exportar, 2 = pedir contraseña para importar
    var dialog by remember { mutableStateOf(0) }
    var pass1 by remember { mutableStateOf("") }
    var pass2 by remember { mutableStateOf("") }
    var pendingBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pendingExport by remember { mutableStateOf<ByteArray?>(null) }
    var message by remember { mutableStateOf<Int?>(null) }
    var messageArg by remember { mutableStateOf(0) }
    var busy by remember { mutableStateOf(false) }

    // 0 = nada, 1 = preguntar si activar el cortafuegos, 2 = preguntar por el filtro de URL
    var ask by remember { mutableStateOf(0) }
    var askUrlAfter by remember { mutableStateOf(false) }
    var lockSkipped by remember { mutableStateOf(false) }
    var askLockAfter by remember { mutableStateOf(false) }
    val (_, enableFirewall) = com.antiv.app.ui.components.rememberFirewallEnable()
    val urlVpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        if (android.net.VpnService.prepare(context) == null) {
            context.startForegroundService(
                android.content.Intent(context, com.antiv.app.service.UrlFilterVpnService::class.java)
            )
        } else {
            scope.launch { repo.setUrlFilterEnabled(false) }
        }
    }

    fun onImported(r: com.antiv.app.data.settings.BackupImportResult) {
        messageArg = r.count
        message = R.string.backup_import_ok
        askUrlAfter = r.urlFilterWasOn
        lockSkipped = r.lockSkipped
        askLockAfter = r.lockWasOn
        ask = if (r.firewallWasOn) 1 else if (r.urlFilterWasOn) 2 else if (r.lockWasOn) 3 else 0
    }

    fun nextAsk() {
        ask = when {
            ask == 1 && askUrlAfter -> 2
            ask <= 2 && askLockAfter -> 3
            else -> 0
        }
    }

    val createLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val data = pendingExport
        pendingExport = null
        if (uri != null && data != null) {
            scope.launch {
                val ok = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(data) }
                    }.isSuccess
                }
                message = if (ok) R.string.backup_export_ok else R.string.backup_error_write
            }
        }
    }
    val openLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                busy = true
                message = null
                val bytes = withContext(Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)!!.use {
                            com.antiv.app.engine.ShareCopy.readLimited(it, 2_000_000)
                        }
                    }.getOrNull()
                }
                if (bytes == null || bytes.size > 2_000_000) {
                    busy = false
                    message = R.string.backup_error_file
                } else if (BackupCrypto.isEncrypted(bytes)) {
                    busy = false
                    pendingBytes = bytes
                    pass1 = ""
                    pass2 = ""
                    dialog = 2
                } else {
                    // sin cifrar: se importa directamente
                    val result = withContext(Dispatchers.IO) {
                        runCatching { repo.importBackupJson(String(bytes, Charsets.UTF_8)) }
                    }
                    busy = false
                    result.fold(
                        onSuccess = { r -> onImported(r) },
                        onFailure = { e ->
                            message = if (e is IllegalArgumentException && e.message == "newer-schema")
                                R.string.backup_error_newer else R.string.backup_error_file
                        }
                    )
                }
            }
        }
    }

    SectionCard(title = "💾 " + stringResource(R.string.backup_title)) {
        Text(
            stringResource(R.string.backup_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Row(
            modifier = Modifier.fillMaxWidth().height(androidx.compose.foundation.layout.IntrinsicSize.Max),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = { pass1 = ""; pass2 = ""; dialog = 1 },
                enabled = !busy,
                modifier = Modifier.weight(1f).fillMaxHeight()
            ) { Text("🔐 " + stringResource(R.string.backup_btn_export) + "\n" + stringResource(R.string.backup_btn_encrypted), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
            OutlinedButton(
                onClick = { dialog = 3 },
                enabled = !busy,
                modifier = Modifier.weight(1f).fillMaxHeight()
            ) { Text("📤 " + stringResource(R.string.backup_btn_export) + "\n" + stringResource(R.string.backup_btn_plain), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
        }
        OutlinedButton(
            onClick = { openLauncher.launch(arrayOf("*/*")) },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth()
        ) { Text("📥 " + stringResource(R.string.backup_import), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
        if (lockSkipped && message == R.string.backup_import_ok) {
            Text(
                stringResource(R.string.backup_import_lock_skipped),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        message?.let {
            Text(
                if (it == R.string.backup_import_ok) stringResource(it, messageArg) else stringResource(it),
                style = MaterialTheme.typography.bodySmall,
                color = if (it == R.string.backup_export_ok || it == R.string.backup_import_ok)
                    MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
            )
        }
    }

    BackupAskDialogs(
        ask = ask,
        onLock = { yes ->
            if (yes) scope.launch { repo.setAppLockEnabled(true) }
            nextAsk()
        },
        onFirewall = { yes ->
            if (yes) {
                scope.launch {
                    repo.setFirewallEnabled(true)
                    val mode = repo.settings.first().firewallMode
                    enableFirewall(mode)
                }
            }
            nextAsk()
        },
        onUrl = { yes ->
            if (yes) {
                scope.launch {
                    val st = repo.settings.first()
                    val mode = st.urlFilterMode
                    val intent = android.content.Intent(
                        context, com.antiv.app.service.UrlFilterVpnService::class.java
                    )
                    val canStart = when (mode) {
                        "root" -> true
                        // v1.4.3: "auto" arranca directo (el servicio resuelve
                        // root y solo cae a VPN si no hay privilegio); antes
                        // caía en la rama VPN y pedía consentimiento por
                        // adelantado, fallando en Android TV
                        "auto" -> true
                        "shizuku" -> com.antiv.app.engine.PrivilegedAvailability.shizukuGranted()
                        "dhizuku" -> com.antiv.app.engine.PrivilegedAvailability.dhizukuGranted(context)
                        else -> false
                    }
                    if (canStart) {
                        repo.setUrlFilterEnabled(true)
                        context.startForegroundService(intent)
                    } else if (mode == "shizuku" || mode == "dhizuku") {
                        // sin permiso: no se activa; el usuario lo hace desde Protección de URLs
                        message = R.string.backup_url_needs_perm
                    } else {
                        repo.setUrlFilterEnabled(true)
                        val prepare = android.net.VpnService.prepare(context)
                        if (prepare != null) urlVpnLauncher.launch(prepare)
                        else context.startForegroundService(intent)
                    }
                }
            }
            nextAsk()
        }
    )

    if (dialog == 3) {
        AlertDialog(
            onDismissRequest = { dialog = 0 },
            title = { Text(stringResource(R.string.backup_export_plain)) },
            text = {
                Text(
                    "⚠️ " + stringResource(R.string.backup_plain_warning),
                    color = MaterialTheme.colorScheme.error
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    dialog = 0
                    busy = true
                    message = null
                    scope.launch {
                        val data = withContext(Dispatchers.Default) {
                            runCatching { repo.exportBackupJson().toByteArray(Charsets.UTF_8) }.getOrNull()
                        }
                        busy = false
                        if (data == null) {
                            message = R.string.backup_error_write
                        } else {
                            pendingExport = data
                            createLauncher.launch("antiv-backup-plain.json")
                        }
                    }
                }) { Text("📤 " + stringResource(R.string.backup_export_plain_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { dialog = 0 }) { Text("❌ " + stringResource(R.string.backup_cancel)) }
            }
        )
    }

    if (dialog == 1 || dialog == 2) {
        val exporting = dialog == 1
        val mismatch = exporting && pass2.isNotEmpty() && pass1 != pass2
        // Exportar cifrado exige: 8+ caracteres, una mayúscula, un número y un símbolo
        val missLen = pass1.length < 8
        val missUpper = pass1.none { it.isUpperCase() }
        val missDigit = pass1.none { it.isDigit() }
        val missSymbol = pass1.none { !it.isLetterOrDigit() && !it.isWhitespace() }
        val strong = !missLen && !missUpper && !missDigit && !missSymbol
        val valid = if (exporting) strong && pass1 == pass2 else pass1.length >= 8
        AlertDialog(
            onDismissRequest = { dialog = 0; pass1 = ""; pass2 = "" },
            title = {
                Text(stringResource(if (exporting) R.string.backup_export_encrypted else R.string.backup_import))
            },
            text = {
                androidx.compose.foundation.layout.Column(
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        stringResource(
                            if (exporting) R.string.backup_pass_export_hint
                            else R.string.backup_pass_import_hint
                        ),
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = pass1,
                        onValueChange = { pass1 = it },
                        label = { Text(stringResource(R.string.backup_password)) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        modifier = Modifier.fillMaxWidth().tvTextFieldEscape()
                    )
                    if (exporting && pass1.isNotEmpty() && !strong) {
                        val parts = listOfNotNull(
                            if (missLen) stringResource(R.string.backup_pw_need_len) else null,
                            if (missUpper) stringResource(R.string.backup_pw_need_upper) else null,
                            if (missDigit) stringResource(R.string.backup_pw_need_digit) else null,
                            if (missSymbol) stringResource(R.string.backup_pw_need_symbol) else null
                        )
                        Text(
                            stringResource(R.string.backup_pw_missing, parts.joinToString(", ")),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                    if (exporting) {
                        OutlinedTextField(
                            value = pass2,
                            onValueChange = { pass2 = it },
                            label = { Text(stringResource(R.string.backup_password_repeat)) },
                            singleLine = true,
                            isError = mismatch,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            modifier = Modifier.fillMaxWidth().tvTextFieldEscape()
                        )
                        if (mismatch) {
                            Text(
                                stringResource(R.string.backup_pass_mismatch),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = valid && !busy,
                    onClick = {
                        val pw = pass1.toCharArray()
                        val wasExport = exporting
                        val fileBytes = pendingBytes
                        dialog = 0
                        pass1 = ""
                        pass2 = ""
                        busy = true
                        message = null
                        scope.launch {
                            if (wasExport) {
                                val data = withContext(Dispatchers.Default) {
                                    runCatching {
                                        BackupCrypto.encrypt(repo.exportBackupJson(), pw)
                                    }.getOrNull()
                                }
                                busy = false
                                if (data == null) {
                                    message = R.string.backup_error_write
                                } else {
                                    pendingExport = data
                                    createLauncher.launch("antiv-backup.antivbak")
                                }
                            } else {
                                val result = withContext(Dispatchers.IO) {
                                    runCatching {
                                        val json = BackupCrypto.decrypt(fileBytes!!, pw)
                                        repo.importBackupJson(json)
                                    }
                                }
                                busy = false
                                pendingBytes = null
                                result.fold(
                                    onSuccess = { r -> onImported(r) },
                                    onFailure = { e ->
                                        message = when (e) {
                                            is BackupCrypto.BadPassword -> R.string.backup_error_password
                                            is BackupCrypto.NewerFormat -> R.string.backup_error_newer
                                            else -> R.string.backup_error_file
                                        }
                                    }
                                )
                            }
                            pw.fill('0')
                        }
                    }
                ) { Text("➡️ " + stringResource(R.string.backup_continue)) }
            },
            dismissButton = {
                TextButton(onClick = { dialog = 0; pass1 = ""; pass2 = "" }) {
                    Text("❌ " + stringResource(R.string.backup_cancel))
                }
            }
        )
    }
}

@Composable
private fun BackupAskDialogs(
    ask: Int,
    onFirewall: (Boolean) -> Unit,
    onUrl: (Boolean) -> Unit,
    onLock: (Boolean) -> Unit
) {
    if (ask == 0) return
    val answer: (Boolean) -> Unit = when (ask) {
        1 -> onFirewall
        2 -> onUrl
        else -> onLock
    }
    val title = when (ask) {
        1 -> R.string.backup_ask_fw_title
        2 -> R.string.backup_ask_url_title
        else -> R.string.backup_ask_lock_title
    }
    val text = when (ask) {
        1 -> R.string.backup_ask_fw_text
        2 -> R.string.backup_ask_url_text
        else -> R.string.backup_ask_lock_text
    }
    AlertDialog(
        onDismissRequest = { answer(false) },
        title = { Text(stringResource(title)) },
        text = { Text(stringResource(text)) },
        confirmButton = {
            TextButton(onClick = { answer(true) }) { Text("✅ " + stringResource(R.string.backup_yes)) }
        },
        dismissButton = {
            TextButton(onClick = { answer(false) }) { Text("❌ " + stringResource(R.string.backup_no)) }
        }
    )
}
