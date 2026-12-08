package com.antiv.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.ui.theme.AntiVTheme

/**
 * v1.4.0: "Escanear con AntiV" para enlaces. Recibe un texto compartido
 * (ACTION_SEND text/plain) o seleccionado (ACTION_PROCESS_TEXT), extrae la
 * primera URL y la analiza con el escáner de URL existente (URLhaus, descarga
 * + firmas locales, VirusTotal y Safe Browsing si hay clave).
 */
class UrlShareActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val raw = when (intent?.action) {
            Intent.ACTION_PROCESS_TEXT -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
            else -> intent?.getStringExtra(Intent.EXTRA_TEXT)
        }.orEmpty()
        val url = URL_REGEX.find(raw)?.value ?: raw.trim().takeIf { it.contains('.') && !it.contains(' ') }
        setContent {
            AntiVTheme(themeMode = ServiceLocator.settingsRepository.settingsBlocking().themeMode) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    UrlShareScreen(url) { finish() }
                }
            }
        }
    }

    companion object {
        private val URL_REGEX = Regex("""https?://[^\s<>"']+""", RegexOption.IGNORE_CASE)
    }
}

@Composable
private fun UrlShareScreen(url: String?, onClose: () -> Unit) {
    val state by ServiceLocator.urlScanner.state.collectAsStateWithLifecycle()
    LaunchedEffect(url) {
        if (url != null) ServiceLocator.urlScanner.scan(url)
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(stringResource(R.string.url_share_title), style = MaterialTheme.typography.titleLarge)
        if (url == null) {
            Text(stringResource(R.string.url_share_none))
        } else {
            Text(url, style = MaterialTheme.typography.bodySmall)
            if (state.error.isNotBlank()) Text(state.error, color = MaterialTheme.colorScheme.error)
            if (state.running) Text(state.progress.ifBlank { "…" })
            if (state.finished) {
                Text(
                    stringResource(
                        if (state.detected) R.string.url_scan_malicious else R.string.url_scan_clean,
                        android.net.Uri.parse(url).host ?: url
                    ),
                    style = MaterialTheme.typography.titleMedium,
                    color = if (state.detected) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                )
                state.sources.forEach { src ->
                    Text(
                        src.engine + (if (src.detail.isNotBlank()) ": " + src.detail else ""),
                        style = MaterialTheme.typography.bodySmall,
                        color = if (src.malicious) MaterialTheme.colorScheme.error
                        else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
        TextButton(onClick = onClose) { Text("✅ OK") }
    }
}
