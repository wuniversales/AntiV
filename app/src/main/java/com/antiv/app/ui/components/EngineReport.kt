package com.antiv.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.antiv.app.R
import com.antiv.app.engine.EngineOutcome
import com.antiv.app.engine.VerdictProvenance
import com.antiv.app.engine.VerdictSource
import com.antiv.app.ui.icons.Cloud
import com.antiv.app.ui.icons.CloudOff
import com.antiv.app.ui.icons.Shield

/**
 * v1.4.2: informe detallado por motor — una tarjeta por motor/servicio con
 * la lista de TODOS los elementos analizados y su resultado en ese motor.
 * Lo usan el análisis de archivos compartidos y el análisis de URLs.
 */
data class EngineReportRow(val name: String, val outcome: EngineOutcome?)
data class EngineReportCard(val engine: String, val rows: List<EngineReportRow>)

@Composable
fun EngineReportCards(cards: List<EngineReportCard>) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        cards.forEach { card ->
            OutlinedCard(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            card.engine,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(modifier = Modifier.weight(1f))
                        Icon(
                            imageVector = if (isOfflineEngine(card.engine)) Icons.Filled.CloudOff else Icons.Filled.Cloud,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    card.rows.forEach { row ->
                        Column {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    row.name,
                                    modifier = Modifier.weight(1f),
                                    style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    engineOutcomeText(row.outcome),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (row.outcome?.kind == EngineOutcome.Kind.DETECTED) {
                                        MaterialTheme.colorScheme.error
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                            }
                            // Procedencia del veredicto online: cuándo lo dio
                            // el motor y si vino de la caché o de consulta
                            // nueva (en cola: desde cuándo y que se re-consultará)
                            val outcome = row.outcome
                            outcome?.provenance?.let { prov ->
                                Text(
                                    verdictProvenanceText(
                                        prov,
                                        pending = outcome.kind == EngineOutcome.Kind.PENDING ||
                                            outcome.kind == EngineOutcome.Kind.UPLOADED
                                    ),
                                    style = MaterialTheme.typography.labelSmall,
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

/** ClamAV es el único motor local (offline); el resto consulta en la nube. */
private fun isOfflineEngine(name: String): Boolean = name == "ClamAV"

/**
 * Línea de procedencia de un veredicto online («Veredicto en caché · 22 dic
 * 2026, 16:05»). El motor ya consta en la tarjeta/chip que la acompaña.
 * [pending]: la subida sigue en cola y se re-consultará en segundo plano.
 */
@Composable
fun verdictProvenanceText(prov: VerdictProvenance, pending: Boolean): String =
    verdictProvenanceText(prov.atMs, prov.source, pending)

@Composable
fun verdictProvenanceText(atMs: Long, source: VerdictSource?, pending: Boolean): String {
    val whenText = com.antiv.app.util.Formatters.dateTime(atMs)
    return when {
        pending -> "🕓 " + stringResource(R.string.prov_pending_fmt, whenText)
        source == VerdictSource.CACHE -> "🗄️ " + stringResource(R.string.prov_cached_fmt, whenText)
        else -> "🌐 " + stringResource(R.string.prov_fresh_fmt, whenText)
    }
}

/** Texto (con un emoji) del resultado de un motor sobre un elemento. */
@Composable
fun engineOutcomeText(o: EngineOutcome?): String = when (o?.kind) {
    null, EngineOutcome.Kind.NOT_CONSULTED ->
        "➖ " + stringResource(R.string.share_eng_notconsulted)
    EngineOutcome.Kind.CLEAN ->
        "✅ " + stringResource(R.string.share_eng_clean)
    EngineOutcome.Kind.DETECTED ->
        "❌ " + stringResource(R.string.url_scan_src_mal_fmt, o.detail)
    EngineOutcome.Kind.NOT_FOUND ->
        "❔ " + stringResource(R.string.share_eng_noreg)
    EngineOutcome.Kind.RATE_LIMITED ->
        "⏳ " + stringResource(R.string.share_eng_quota)
    EngineOutcome.Kind.FAILED ->
        "⚠️ " + if (o.detail.isBlank()) stringResource(R.string.share_eng_error)
        else stringResource(R.string.share_eng_error_fmt, o.detail)
    EngineOutcome.Kind.TOO_LARGE ->
        "⚠️ " + stringResource(R.string.share_eng_toolarge)
    EngineOutcome.Kind.UPLOADED ->
        "📤 " + stringResource(R.string.share_eng_uploaded)
    EngineOutcome.Kind.PENDING ->
        "🕓 " + stringResource(R.string.share_eng_pending)
    EngineOutcome.Kind.INCONCLUSIVE ->
        "❔ " + stringResource(R.string.share_eng_inconclusive)
}
