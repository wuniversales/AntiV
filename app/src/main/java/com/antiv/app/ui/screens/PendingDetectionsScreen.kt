package com.antiv.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.ui.components.DetectionFileCards

/**
 * v1.4.1: SOLO las detecciones pendientes, con las mismas tarjetas y acciones
 * del Historial (desinstalar, eliminar archivo, lista blanca). Al gestionar una
 * deja de estar pendiente (cambia su acción) y desaparece de la lista y del
 * contador de Inicio.
 */
@Composable
fun PendingDetectionsScreen(onBack: () -> Unit) {
    val pending by ServiceLocator.historyRepository.pendingDetections()
        .collectAsStateWithLifecycle(initialValue = emptyList())
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        TextButton(onClick = onBack) {
            Text("← " + stringResource(R.string.nav_home))
        }
        Text(
            stringResource(R.string.pending_title),
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold
        )
        if (pending.isEmpty()) {
            Text(
                stringResource(R.string.pending_empty),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            DetectionFileCards(pending)
        }
    }
}
