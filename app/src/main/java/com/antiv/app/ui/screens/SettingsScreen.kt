package com.antiv.app.ui.screens

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.ui.focus.focusRequester
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TimePicker
import androidx.compose.material3.rememberTimePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.R
import com.antiv.app.ui.nav.tvTrackFocus
import com.antiv.app.ServiceLocator
import com.antiv.app.data.settings.AppSettings
import com.antiv.app.data.settings.SettingsRepository
import com.antiv.app.data.settings.LanguageOption
import com.antiv.app.data.settings.ThemeMode
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.engine.UpdateSession
import com.antiv.app.security.DeviceCredential
import com.antiv.app.service.FirewallVpnService
import com.antiv.app.service.UrlFilterVpnService
import rikka.shizuku.Shizuku
import com.antiv.app.ui.components.EditableField
import com.antiv.app.ui.components.SectionCard
import com.antiv.app.ui.components.Submenu
import com.antiv.app.ui.components.SwitchRow
import com.antiv.app.ui.components.rememberFirewallEnable
import com.antiv.app.ui.components.tvRevealUnit
import com.antiv.app.util.Formatters
import androidx.work.Constraints
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.antiv.app.work.DatabaseUpdateWorker
import com.antiv.app.work.ScanScheduler
import com.antiv.app.work.UpdateScheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import com.antiv.app.ui.icons.Bluetooth
import com.antiv.app.ui.icons.Dns
import com.antiv.app.ui.icons.Home
import com.antiv.app.ui.icons.Wifi
import com.antiv.app.ui.icons.LocationOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.antiv.app.ui.components.tvTextFieldEscape
import com.antiv.app.data.extra.extraDb

private val dayLabelResources = listOf(
    R.string.day_monday,
    R.string.day_tuesday,
    R.string.day_wednesday,
    R.string.day_thursday,
    R.string.day_friday,
    R.string.day_saturday,
    R.string.day_sunday
)

/** (horas entre actualizaciones, etiqueta). 0 = solo manual. 3 h por defecto. */
private val frequencyOptions = listOf(
    3 to R.string.freq_3h,
    6 to R.string.freq_6h,
    12 to R.string.freq_12h,
    24 to R.string.freq_24h,
    72 to R.string.freq_3d,
    168 to R.string.freq_7d,
    0 to R.string.freq_manual
)

private fun themeLabel(mode: ThemeMode): Int = when (mode) {
    ThemeMode.SYSTEM -> R.string.theme_system
    ThemeMode.LIGHT -> R.string.theme_light
    ThemeMode.DARK -> R.string.theme_dark
}

private fun languageLabel(option: LanguageOption): Int = when (option) {
    LanguageOption.SYSTEM -> R.string.lang_system
    LanguageOption.ENGLISH -> R.string.lang_en
    LanguageOption.SPANISH -> R.string.lang_es
    LanguageOption.FRENCH -> R.string.lang_fr
    LanguageOption.GERMAN -> R.string.lang_de
    LanguageOption.PORTUGUESE -> R.string.lang_pt
}

/**
 * v1.2.2: Ajustes pasa a ser un punto de entrada con tres grupos. Cada grupo
 * abre su propia sub-pantalla (con botón de vuelta) desde el menú principal:
 *  - "Antivirus": escaneos, bases de datos de firmas, motores en línea y
 *    protección de URLs (en ese orden),
 *  - "Cortafuegos": los ajustes del cortafuegos (movidos desde la pestaña),
 *  - "Configuración general": seguridad, apariencia, diagnóstico y acerca de.
 */
@Composable
fun SettingsScreen(
    onOpenAntivirus: () -> Unit,
    onOpenWebProtection: () -> Unit,
    onOpenFirewall: () -> Unit,
    onOpenGeneral: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(stringResource(R.string.settings_title), style = MaterialTheme.typography.headlineMedium)

        HubCard(
            title = stringResource(R.string.settings_hub_antivirus),
            desc = stringResource(R.string.settings_hub_antivirus_desc),
            onClick = onOpenAntivirus
        )
        HubCard(
            title = stringResource(R.string.settings_hub_web),
            desc = stringResource(R.string.settings_hub_web_desc),
            onClick = onOpenWebProtection
        )
        HubCard(
            title = stringResource(R.string.settings_hub_firewall),
            desc = stringResource(R.string.settings_hub_firewall_desc),
            onClick = onOpenFirewall
        )
        HubCard(
            title = stringResource(R.string.settings_hub_general),
            desc = stringResource(R.string.settings_hub_general_desc),
            onClick = onOpenGeneral
        )
    }
}

/** Tarjeta pulsable de los grupos de ajustes. */
@Composable
private fun HubCard(title: String, desc: String, onClick: () -> Unit) {
    // v1.4.3 (TV): Card pulsable oficial (focusable con D-pad) y borde
    // primario al tener el foco para ver dónde está el mando
    val interactionSource = remember { MutableInteractionSource() }
    val focused by interactionSource.collectIsFocusedAsState()
    Card(
        onClick = onClick,
        modifier = Modifier
            .tvTrackFocus("hub:" + title)
            .fillMaxWidth(),
        interactionSource = interactionSource,
        border = if (focused) BorderStroke(2.dp, MaterialTheme.colorScheme.primary) else null
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(title, style = MaterialTheme.typography.titleLarge)
            Text(
                desc,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

/** Cabecera común de las sub-pantallas: botón de vuelta + título. */
@Composable
private fun SettingsSubHeader(title: String, onBack: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        TextButton(onClick = onBack) {
            Text("← " + stringResource(R.string.settings_title))
        }
        Text(title, style = MaterialTheme.typography.headlineMedium)
    }
}

/**
 * Sub-pantalla "Antivirus": Escaneos, Bases de datos de firmas, Motores en
 * línea y Protección de URLs, en ese orden (v1.2.2).
 */
@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun SettingsAntivirusScreen(onBack: () -> Unit) {
    val repo = ServiceLocator.settingsRepository
    val settings by repo.settings.collectAsStateWithLifecycle(initialValue = AppSettings())
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SettingsSubHeader(stringResource(R.string.settings_hub_antivirus), onBack)

        // ---- Modo de escaneo (v1.4.0) --------------------------------------
        ScanModeSection(settings, repo, scope)

        // ---- Escaneos -------------------------------------------------------
        ScansSection(settings, repo, scope)

        // ---- Bases de datos de firmas --------------------------------------
        DatabasesSection(settings, repo, scope)

        // ---- Motores en línea ----------------------------------------------
        OnlineSection(settings, repo, scope)

        // ---- Lista blanca (v1.2.3) -----------------------------------------
        WhitelistSection()
    }
}

/** v1.4.1: «Protección web» (antes dentro de Antivirus): la tarjeta de Protección de URLs. */
@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun SettingsWebProtectionScreen(onBack: () -> Unit) {
    val repo = ServiceLocator.settingsRepository
    val settings by repo.settings.collectAsStateWithLifecycle(initialValue = AppSettings())
    val scope = rememberCoroutineScope()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SettingsSubHeader(stringResource(R.string.settings_hub_web), onBack)
        UrlFilterSection(settings, repo, scope)
        FilteringSection(settings, repo, scope)
        DomainListsSection(settings, repo, scope)
        RecentBlockedSection()
    }
}

/** v1.4.1: cuadro «Dominios bloqueados recientemente», último de Protección web. */
@Composable
private fun RecentBlockedSection() {
    val filterStats by ServiceLocator.urlFilterRepository.stats.collectAsStateWithLifecycle()
    SectionCard(title = "🚫 " + stringResource(R.string.settings_url_filter_recent)) {
        val recent = filterStats.recent.distinctBy { it.substringBeforeLast('@') }.take(5)
        if (recent.isEmpty()) {
            Text(
                stringResource(R.string.settings_url_filter_recent_empty),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            // v1.4.1: dominio + fecha y hora del bloqueo (formato del idioma del móvil)
            val fmt = remember { java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.MEDIUM) }
            recent.forEach { entry ->
                val ts = entry.substringAfterLast('@', "").toLongOrNull()
                Text(
                    entry.substringBeforeLast('@'),
                    style = MaterialTheme.typography.bodySmall
                )
                if (ts != null) {
                    Text(
                        "🕒 " + fmt.format(java.util.Date(ts)),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
        if (filterStats.recent.isNotEmpty()) {
            // v1.4.1: borrar pide la credencial del sistema si la hay; sin
            // bloqueo de pantalla (o TV) borra directamente
            val gate = com.antiv.app.ui.components.rememberCredentialGate(
                R.string.clear_blocked_title, R.string.clear_blocked_desc
            )
            OutlinedButton(
                onClick = { gate { ServiceLocator.urlFilterRepository.clearRecent() } },
                modifier = Modifier.fillMaxWidth()
            ) { Text("🗑️ " + stringResource(R.string.settings_url_recent_clear)) }
        }
    }
}

/** v1.4.1: tarjeta «Filtrado» de Protección web: anuncios, pornografía y filtros personalizados. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FilteringSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    val context = LocalContext.current
    SectionCard(title = "🚧 " + stringResource(R.string.settings_url_filtering)) {
        // v1.2.7: "Bloquear pornografía" va DEBAJO de "Bloquear anuncios"
        // FIX v1.2.0: "Bloquear anuncios" es un filtro INDEPENDIENTE (la
        // lista base small.oisd.nl); el interruptor maestro es el de arriba
        SwitchRow(
            title = stringResource(R.string.settings_url_filter),
            description = stringResource(R.string.settings_url_filter_desc).replace("small.oisd.nl", com.antiv.app.data.urlfilter.UrlFilterRepository.adsHost(settings.urlFilterAdsLevel)),
            checked = settings.urlFilterAds,
            onChange = { enabled ->
                scope.launch {
                    repo.setUrlFilterAds(enabled)
                    ServiceLocator.urlFilterRepository.refreshLists()
                }
            }
        )
        if (settings.urlFilterAds) {
            var showLvlMenu by remember { mutableStateOf(false) }
            val lvl = settings.urlFilterAdsLevel
            Box {
                OutlinedButton(onClick = { showLvlMenu = true }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.settings_level_label) + ": " +
                        stringResource(if (lvl == "strict") R.string.settings_level_strict else R.string.settings_level_light))
                    Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                }
                DropdownMenu(expanded = showLvlMenu, onDismissRequest = { showLvlMenu = false }) {
                    listOf("light", "strict").forEach { l ->
                        DropdownMenuItem(
                            text = { Text(stringResource(if (l == "strict") R.string.settings_level_strict else R.string.settings_level_light)) },
                            onClick = {
                                showLvlMenu = false
                                if (l != lvl) scope.launch {
                                    repo.setUrlFilterAdsLevel(l)
                                    ServiceLocator.urlFilterRepository.refreshLists()
                                }
                            }
                        )
                    }
                }
            }
        }
        // FIX v1.1.14: fecha de la última actualización de small.oisd.nl
        // justo bajo el interruptor de protección activa
        Text(
            stringResource(
                R.string.settings_url_base_last_update_fmt,
                if (settings.urlFilterBaseUpdate > 0) {
                    Formatters.dateTime(settings.urlFilterBaseUpdate)
                } else {
                    stringResource(R.string.home_last_update_never)
                }
            ).replace("small.oisd.nl", com.antiv.app.data.urlfilter.UrlFilterRepository.adsHost(settings.urlFilterAdsLevel)),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        SwitchRow(
            title = stringResource(R.string.settings_url_filter_porn),
            description = stringResource(R.string.settings_url_filter_porn_desc).replace("nsfw-small.oisd.nl", com.antiv.app.data.urlfilter.UrlFilterRepository.pornHost(settings.urlFilterPornLevel)),
            checked = settings.urlFilterPorn,
            onChange = { enabled ->
                scope.launch {
                    repo.setUrlFilterPorn(enabled)
                    ServiceLocator.urlFilterRepository.refreshLists()
                }
            }
        )
        if (settings.urlFilterPorn) {
            var showLvlMenu by remember { mutableStateOf(false) }
            val lvl = settings.urlFilterPornLevel
            Box {
                OutlinedButton(onClick = { showLvlMenu = true }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.settings_level_label) + ": " +
                        stringResource(if (lvl == "strict") R.string.settings_level_strict else R.string.settings_level_light))
                    Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                }
                DropdownMenu(expanded = showLvlMenu, onDismissRequest = { showLvlMenu = false }) {
                    listOf("light", "strict").forEach { l ->
                        DropdownMenuItem(
                            text = { Text(stringResource(if (l == "strict") R.string.settings_level_strict else R.string.settings_level_light)) },
                            onClick = {
                                showLvlMenu = false
                                if (l != lvl) scope.launch {
                                    repo.setUrlFilterPornLevel(l)
                                    ServiceLocator.urlFilterRepository.refreshLists()
                                }
                            }
                        )
                    }
                }
            }
        }
        // FIX v1.1.14: fecha de la última actualización de nsfw-small.oisd.nl
        Text(
            stringResource(
                R.string.settings_url_nsfw_last_update_fmt,
                if (settings.urlFilterPornUpdate > 0) {
                    Formatters.dateTime(settings.urlFilterPornUpdate)
                } else {
                    stringResource(R.string.home_last_update_never)
                }
            ).replace("nsfw-small.oisd.nl", com.antiv.app.data.urlfilter.UrlFilterRepository.pornHost(settings.urlFilterPornLevel)),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        // v1.2.8: se eliminan "Dominios en las listas…" y "N bloqueados
        // desde instalación" de esta sección (el recuento de dominios sigue
        // visible en la pestaña Actualizaciones)
        val lastError by ServiceLocator.urlFilterRepository.lastError.collectAsStateWithLifecycle()
        lastError?.let { message ->
            Text(
                message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }

        // Filtros personalizados: listas adicionales que el usuario añade o quita
        Text(
            stringResource(R.string.settings_url_filter_custom),
            style = MaterialTheme.typography.titleMedium
        )
        settings.urlFilterCustomUrls.forEach { url ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    url,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = {
                    scope.launch {
                        repo.setUrlFilterCustomUrls(settings.urlFilterCustomUrls - url)
                        ServiceLocator.urlFilterRepository.refreshLists()
                    }
                }) {
                    Text("🗑️ " + stringResource(R.string.settings_url_filter_remove))
                }
            }
        }
        var newFilter by remember { mutableStateOf("") }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = newFilter,
                onValueChange = { newFilter = it },
                label = { Text(stringResource(R.string.settings_url_filter_custom_hint)) },
                singleLine = true,
                modifier = Modifier.weight(1f).tvTextFieldEscape()
            )
            TextButton(
                onClick = {
                    val url = newFilter.trim()
                    if (com.antiv.app.data.urlfilter.UrlFilterRepository.isBuiltInOisd(url)) {
                        android.widget.Toast.makeText(context, context.getString(R.string.settings_oisd_included), android.widget.Toast.LENGTH_LONG).show()
                    } else if (url.startsWith("http://") || url.startsWith("https://")) {
                        scope.launch {
                            repo.setUrlFilterCustomUrls(settings.urlFilterCustomUrls + url)
                            ServiceLocator.urlFilterRepository.refreshLists()
                        }
                        newFilter = ""
                    }
                }
            ) {
                Text("➕ " + stringResource(R.string.settings_url_filter_add))
            }
        }
        if (newFilter.trim().isNotEmpty() && !newFilter.trim().startsWith("http")) {
            Text(
                stringResource(R.string.settings_url_filter_invalid_url),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        FilledTonalButton(
            onClick = { scope.launch { ServiceLocator.urlFilterRepository.refreshLists() } },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("📋 " + stringResource(R.string.settings_url_filter_refresh), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        }
    }
}

/** v1.4.1: cuadro «Listas de dominio» (lista negra y lista blanca) de Protección web. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DomainListsSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    SectionCard(title = "📃 " + stringResource(R.string.settings_url_domain_lists)) {
        // FIX v1.1.14: lista negra — dominios que SIEMPRE se bloquean, aunque
        // figuren en las listas o en la lista blanca
        Text(
            stringResource(R.string.settings_url_filter_blacklist),
            style = MaterialTheme.typography.titleMedium
        )
        Text(
            stringResource(R.string.settings_url_filter_blacklist_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        settings.urlFilterBlacklist.forEach { domain ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    domain,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = {
                    scope.launch {
                        val updated = settings.urlFilterBlacklist - domain
                        repo.setUrlFilterBlacklist(updated)
                        ServiceLocator.urlFilterRepository.updateBlacklist(updated)
                    }
                }) {
                    Text("🗑️ " + stringResource(R.string.settings_url_filter_remove))
                }
            }
        }
        var newBlacklist by remember { mutableStateOf("") }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = newBlacklist,
                onValueChange = { newBlacklist = it },
                label = { Text(stringResource(R.string.settings_url_filter_blacklist_hint)) },
                singleLine = true,
                modifier = Modifier.weight(1f).tvTextFieldEscape()
            )
            TextButton(
                onClick = {
                    val domain = newBlacklist.trim().lowercase()
                    if (domain.isNotEmpty()) {
                        val updated = settings.urlFilterBlacklist + domain
                        scope.launch {
                            repo.setUrlFilterBlacklist(updated)
                            ServiceLocator.urlFilterRepository.updateBlacklist(updated)
                        }
                        newBlacklist = ""
                    }
                }
            ) {
                Text("➕ " + stringResource(R.string.settings_url_filter_add))
            }
        }
        // Lista blanca: dominios que nunca se bloquean aunque figuren en las listas
        Text(
            stringResource(R.string.settings_url_filter_whitelist),
            style = MaterialTheme.typography.titleMedium
        )
        Text(
            stringResource(R.string.settings_url_filter_whitelist_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        settings.urlFilterWhitelist.forEach { domain ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    domain,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = {
                    val updated = settings.urlFilterWhitelist - domain
                    scope.launch { repo.setUrlFilterWhitelist(updated) }
                    ServiceLocator.urlFilterRepository.updateWhitelist(updated)
                }) {
                    Text("🗑️ " + stringResource(R.string.settings_url_filter_remove))
                }
            }
        }
        var newWhitelist by remember { mutableStateOf("") }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = newWhitelist,
                onValueChange = { newWhitelist = it },
                label = { Text(stringResource(R.string.settings_url_filter_whitelist_hint)) },
                singleLine = true,
                modifier = Modifier.weight(1f).tvTextFieldEscape()
            )
            TextButton(
                onClick = {
                    val domain = com.antiv.app.data.urlfilter.UrlFilterParser
                        .extractDomain(newWhitelist)
                    if (domain != null) {
                        val updated = settings.urlFilterWhitelist + domain
                        scope.launch { repo.setUrlFilterWhitelist(updated) }
                        ServiceLocator.urlFilterRepository.updateWhitelist(updated)
                        newWhitelist = ""
                    }
                }
            ) {
                Text("➕ " + stringResource(R.string.settings_url_filter_add))
            }
        }
    }
}

/** Sección "Escaneos" (antes en la pantalla única de ajustes). */
@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
private fun ScansSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    val context = LocalContext.current
    var showTimePicker by remember { mutableStateOf(false) }
    val selectedDayNames = dayLabelResources
        .mapIndexed { position, res -> (position + 1) to stringResource(res) }
        .filter { it.first in settings.scheduledScanDays }
        .map { it.second }

    SectionCard(title = "🔍 " + stringResource(R.string.settings_section_scans)) {
        SwitchRow(
            title = stringResource(R.string.settings_realtime),
            description = stringResource(R.string.settings_realtime_desc),
            checked = settings.realtimeEnabled,
            onChange = { enabled -> scope.launch { repo.setRealtimeEnabled(enabled) } }
        )
        // v1.4.1: las opciones de tiempo real son un submenú del interruptor:
        // apagado no se muestra nada; encendido, botón «⚙️ Configuración» que las despliega
        if (settings.realtimeEnabled) {
            var showRtConfig by remember { mutableStateOf(false) }
            com.antiv.app.ui.components.ExpandableHeader(
                text = (if (showRtConfig) "▾ " else "▸ ") + "⚙️ " + stringResource(R.string.set_rt_config),
                onToggle = { showRtConfig = !showRtConfig }
            )
            if (showRtConfig) {
                com.antiv.app.ui.components.Submenu { RealtimeOptions(settings, repo, scope) }
            }
        }
        // v1.2.5: "Arrancar AntiV al iniciar el sistema" se mueve a Ajustes →
        // Configuración general (encima de la sección Seguridad). El
        // interruptor de escanear al arrancar DEPENDE de este, así que se
        // deshabilita mientras el arranque esté apagado.
        SwitchRow(
            title = stringResource(R.string.settings_scan_on_boot),
            description = stringResource(R.string.settings_scan_on_boot_desc),
            checked = settings.scanOnBoot,
            enabled = settings.bootStart,
            onChange = { enabled -> scope.launch { repo.setScanOnBoot(enabled) } }
        )
        SwitchRow(
            title = stringResource(R.string.settings_scan_on_charge),
            description = stringResource(R.string.settings_scan_on_charge_desc),
            checked = settings.scanOnCharge,
            onChange = { enabled -> scope.launch { repo.setScanOnCharge(enabled) } }
        )
        SwitchRow(
            title = stringResource(R.string.settings_auto_scan),
            description = stringResource(R.string.settings_auto_scan_desc),
            checked = settings.autoScanEnabled,
            onChange = { enabled ->
                scope.launch {
                    repo.setAutoScanEnabled(enabled)
                    ScanScheduler.apply(context, repo.settingsBlocking())
                }
            }
        )
        if (settings.autoScanEnabled) {
            // v1.4.2: subgrupo del interruptor «Escaneo automatico» —
            // mismo estilo que el resto de submenus de la app (barra verde)
            Submenu {
        SwitchRow(
            title = "⚡ " + stringResource(R.string.settings_scan_charging_only),
            description = stringResource(R.string.settings_scan_charging_only_desc),
            checked = settings.scheduledScanOnlyCharging,
            onChange = { enabled ->
                scope.launch {
                    repo.setScheduledScanOnlyCharging(enabled)
                    ScanScheduler.apply(context, repo.settingsBlocking())
                }
            }
        )
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                "📅 " + stringResource(R.string.settings_scheduled_days),
                style = MaterialTheme.typography.titleMedium
            )
            Text(
                stringResource(R.string.settings_scheduled_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                dayLabelResources.forEachIndexed { position, res ->
                    val dayValue = position + 1
                    FilterChip(
                        selected = dayValue in settings.scheduledScanDays,
                        onClick = {
                            val newDays = if (dayValue in settings.scheduledScanDays) {
                                settings.scheduledScanDays - dayValue
                            } else {
                                settings.scheduledScanDays + dayValue
                            }
                            // al menos un día siempre seleccionado
                            if (newDays.isEmpty()) return@FilterChip
                            scope.launch {
                                repo.setScheduledScanDays(newDays)
                                ScanScheduler.apply(context, repo.settingsBlocking())
                            }
                        },
                        label = { Text(stringResource(res)) }
                    )
                }
            }
            if (settings.scheduledScanDays.isEmpty()) {
                Text(
                    stringResource(R.string.settings_days_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            } else {
                Text(
                    stringResource(
                        R.string.settings_scheduled_summary_fmt,
                        selectedDayNames.joinToString(", "),
                        Formatters.time(settings.scheduledScanHour, settings.scheduledScanMinute)
                    ),
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            // weight(1f): el botón conserva su ancho natural y no se
            // convierte en una píldora vertical con el texto envuelto
            Text(
                "⏰ " + stringResource(R.string.settings_scheduled_time),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.weight(1f)
            )
            FilledTonalButton(onClick = { showTimePicker = true }) {
                Text("✏️ " + Formatters.time(settings.scheduledScanHour, settings.scheduledScanMinute))
            }
        }
            }
        } else {
            Text(
                stringResource(R.string.settings_scheduled_disabled_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }

    // Selector de hora del escaneo automático: reloj Material en móvil/tablet;
    // en Android TV, botones − / + navegables con D-pad
    if (showTimePicker) {
        val isTv = remember {
            val um = context.getSystemService(android.content.Context.UI_MODE_SERVICE)
                as? android.app.UiModeManager
            um?.currentModeType == android.content.res.Configuration.UI_MODE_TYPE_TELEVISION
        }
        if (isTv) {
            TvTimeDialog(
                initialHour = settings.scheduledScanHour,
                initialMinute = settings.scheduledScanMinute,
                onDismiss = { showTimePicker = false },
                onConfirm = { h, m ->
                    showTimePicker = false
                    scope.launch {
                        repo.setScheduledScanTime(h, m)
                        ScanScheduler.apply(context, repo.settingsBlocking())
                    }
                }
            )
        } else {
        val timeState = rememberTimePickerState(
            initialHour = settings.scheduledScanHour,
            initialMinute = settings.scheduledScanMinute,
            is24Hour = true
        )
        AlertDialog(
            onDismissRequest = { showTimePicker = false },
            title = { Text(stringResource(R.string.dialog_time_title)) },
            text = { TimePicker(state = timeState) },
            confirmButton = {
                TextButton(onClick = {
                    showTimePicker = false
                    scope.launch {
                        repo.setScheduledScanTime(timeState.hour, timeState.minute)
                        ScanScheduler.apply(context, repo.settingsBlocking())
                    }
                }) {
                    Text("✅ " + stringResource(R.string.common_ok))
                }
            },
            dismissButton = {
                TextButton(onClick = { showTimePicker = false }) {
                    Text("❌ " + stringResource(R.string.common_cancel))
                }
            }
        )
        }
    }
}

/**
 * Selector de hora para Android TV: botones + / − para hora y minuto (minutos
 * de 5 en 5), todos enfocables con D-pad. El foco inicial cae en "+" de la hora.
 */
@Composable
private fun TvTimeDialog(
    initialHour: Int,
    initialMinute: Int,
    onDismiss: () -> Unit,
    onConfirm: (Int, Int) -> Unit
) {
    var hour by remember { mutableStateOf(initialHour.coerceIn(0, 23)) }
    var minute by remember { mutableStateOf((initialMinute.coerceIn(0, 59) / 5) * 5) }
    val firstFocus = remember { androidx.compose.ui.focus.FocusRequester() }
    LaunchedEffect(Unit) { runCatching { firstFocus.requestFocus() } }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.dialog_time_title)) },
        text = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(stringResource(R.string.tv_time_hour), style = MaterialTheme.typography.labelLarge)
                    FilledTonalButton(
                        onClick = { hour = (hour + 1) % 24 },
                        modifier = Modifier.focusRequester(firstFocus)
                    ) { Text("＋") }
                    Text(
                        "%02d".format(hour),
                        style = MaterialTheme.typography.displaySmall,
                        modifier = Modifier.padding(vertical = 8.dp)
                    )
                    FilledTonalButton(onClick = { hour = (hour + 23) % 24 }) { Text("－") }
                }
                Text(":", style = MaterialTheme.typography.displaySmall)
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(stringResource(R.string.tv_time_minute), style = MaterialTheme.typography.labelLarge)
                    FilledTonalButton(onClick = { minute = (minute + 5) % 60 }) { Text("＋") }
                    Text(
                        "%02d".format(minute),
                        style = MaterialTheme.typography.displaySmall,
                        modifier = Modifier.padding(vertical = 8.dp)
                    )
                    FilledTonalButton(onClick = { minute = (minute + 55) % 60 }) { Text("－") }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(hour, minute) }) { Text("✅ " + stringResource(R.string.common_ok)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("❌ " + stringResource(R.string.common_cancel)) }
        }
    )
}

/** Sección "Bases de datos de firmas" (antes en la pantalla única). */
@Composable
private fun DatabasesSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    val context = LocalContext.current
    val meta by ServiceLocator.signatureRepository.metaFlow.collectAsStateWithLifecycle()
    var showFrequencyMenu by remember { mutableStateOf(false) }

    // v1.3.6: estado REAL de la descarga (helper compartido). Antes por TAG:
    // el periódico está SIEMPRE en cola entre ejecuciones y aquí también se
    // mostraba "Actualizando" en cada apertura sin haber descarga.
    val updating = com.antiv.app.ui.components.rememberUpdateActivity(context).active

    SectionCard(title = "🗄️ " + stringResource(R.string.settings_section_databases)) {
        SwitchRow(
            title = stringResource(R.string.settings_clamav_enabled),
            description = stringResource(R.string.settings_clamav_enabled_desc),
            checked = settings.clamavEnabled,
            onChange = { enabled ->
                scope.launch {
                    repo.setClamavEnabled(enabled)
                    UpdateScheduler.apply(context, repo.settingsBlocking())
                }
            }
        )
        // v1.4.1: «Opciones avanzadas» (plegado por defecto), solo con las bases oficiales ON
        if (settings.clamavEnabled) {
            var showDbAdvanced by remember { mutableStateOf(false) }
            com.antiv.app.ui.components.ExpandableHeader(
                text = (if (showDbAdvanced) "▾ " else "▸ ") + "⚙️ " + stringResource(R.string.set_db_advanced),
                onToggle = { showDbAdvanced = !showDbAdvanced }
            )
            if (showDbAdvanced) {
            com.antiv.app.ui.components.Submenu {
            Text(
                "🔗 " + stringResource(R.string.settings_custom_db_url),
                style = MaterialTheme.typography.titleMedium
            )
            Text(
                stringResource(R.string.settings_custom_db_url_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            // v1.4.1: validar antes de guardar/usar; URL no válida = error
            // claro en el campo y NO se guarda ni se lanza la descarga
            var dbUrlError by remember { mutableStateOf(false) }
            EditableField(
                label = stringResource(R.string.settings_custom_db_url),
                initial = settings.customDbUrl,
                onSaved = { url ->
                    if (url.isBlank() ||
                        com.antiv.app.data.ClamAvDbDownloader.isValidHttpUrl(url)
                    ) {
                        dbUrlError = false
                        com.antiv.app.ServiceLocator.appScope.launch {
                            repo.setCustomDbUrl(url)
                            UpdateScheduler.apply(context, repo.settingsBlocking())
                        }
                    } else {
                        dbUrlError = true
                    }
                }
            )
            if (dbUrlError) {
                Text(
                    stringResource(R.string.settings_custom_db_url_error),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            // weight(1f): el botón conserva su ancho natural y no se
            // convierte en una píldora vertical con el texto envuelto
            Text(
                stringResource(R.string.settings_update_frequency),
                style = MaterialTheme.typography.titleMedium
            )
            Text(
                stringResource(R.string.settings_update_frequency_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Box {
                FilledTonalButton(onClick = { showFrequencyMenu = true }, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        stringResource(
                            frequencyOptions.firstOrNull { it.first == settings.dbUpdateIntervalHours }?.second
                                ?: R.string.freq_3h
                        )
                    )
                    Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                }
                DropdownMenu(
                    expanded = showFrequencyMenu,
                    onDismissRequest = { showFrequencyMenu = false }
                ) {
                    frequencyOptions.forEach { (hours, labelRes) ->
                        DropdownMenuItem(
                            text = { Text(stringResource(labelRes)) },
                            onClick = {
                                showFrequencyMenu = false
                                scope.launch {
                                    repo.setDbUpdateIntervalHours(hours)
                                    UpdateScheduler.apply(context, repo.settingsBlocking())
                                }
                            }
                        )
                    }
                }
            }
        }
        // FIX v1.1.19: "solo en WiFi" justo debajo del desplegable de
        // frecuencia ("Cada 24 horas")
        SwitchRow(
            title = stringResource(R.string.settings_update_wifi_only),
            description = stringResource(R.string.settings_update_wifi_only_desc),
            checked = settings.dbUpdateOnlyWifi,
            onChange = { enabled ->
                scope.launch {
                    repo.setDbUpdateOnlyWifi(enabled)
                    UpdateScheduler.apply(context, repo.settingsBlocking())
                }
            }
        )
        SwitchRow(
            title = stringResource(R.string.settings_update_charging_only),
            description = stringResource(R.string.settings_update_charging_only_desc),
            checked = settings.dbUpdateOnlyCharging,
            onChange = { enabled ->
                scope.launch {
                    repo.setDbUpdateOnlyCharging(enabled)
                    UpdateScheduler.apply(context, repo.settingsBlocking())
                }
            }
        )
        if (meta.signatures > 0) {
            Text(
                stringResource(
                    R.string.home_databases_loaded_fmt,
                    Formatters.compactCount(meta.signatures.toLong()),
                    Formatters.compactCount(maxOf(meta.signaturesSeen, meta.signatures).toLong()),
                    listOf(meta.mainSigs, meta.dailySigs, meta.customSigs).count { it > 0 }
                ),
                style = MaterialTheme.typography.bodySmall
            )
        }
        // FIX v1.1.13: la descarga va por WorkManager como en la pantalla
        // de Actualizaciones (sobrevive al cambio de menú y al cierre, con
        // notificación de progreso) y se puede detener en caliente
        Row(
            modifier = Modifier.fillMaxWidth().height(androidx.compose.foundation.layout.IntrinsicSize.Max),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilledTonalButton(
                enabled = !updating,
                onClick = {
                    val request = OneTimeWorkRequestBuilder<DatabaseUpdateWorker>()
                        .addTag(DatabaseUpdateWorker.TAG)
                        .setConstraints(
                            Constraints.Builder()
                                .setRequiredNetworkType(NetworkType.CONNECTED)
                                .build()
                        )
                        // v1.3.4: origen manual — la frescura no corta "Actualizar ahora"
                        .setInputData(workDataOf(DatabaseUpdateWorker.KEY_SOURCE to "manual"))
                        .build()
                    WorkManager.getInstance(context).enqueueUniqueWork(
                        DatabaseUpdateWorker.MANUAL_UNIQUE_NAME,
                        ExistingWorkPolicy.REPLACE,
                        request
                    )
                },
                modifier = Modifier.weight(1f).fillMaxHeight()
            ) {
                Text((if (updating) "⏳ " else "🔄 ") + stringResource(if (updating) R.string.home_updating else R.string.settings_update_now))
            }
            if (updating) {
                FilledTonalButton(onClick = { UpdateSession.cancel() }, modifier = Modifier.fillMaxHeight()) {
                    Text("⏹️ " + stringResource(R.string.scan_stop))
                }
            }
        }
    }
    ExtraDatabasesSection(settings, repo, scope)
    LanShareSection(settings, repo, scope)
}

/** Bases extra gratuitas sin clave: mismas opciones que ClamAV por fuente. */
@Composable
private fun ExtraDatabasesSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    val context = LocalContext.current
    SectionCard(title = "🧩 " + stringResource(R.string.extra_dbs_title)) {
        Text(
            stringResource(R.string.extra_dbs_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        for (source in com.antiv.app.data.extra.ExtraSources.Source.entries) {
            ExtraDatabaseCard(source, settings, repo, scope, context)
        }
    }
}

@Composable
private fun ExtraDatabaseCard(
    source: com.antiv.app.data.extra.ExtraSources.Source,
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope,
    context: android.content.Context
) {
    val config = settings.extraDb(source)
    val meta = remember(source, config.enabled) {
        com.antiv.app.data.extra.ExtraDatabaseRepository(context).meta(source)
    }
    var showAdvanced by remember(source) { mutableStateOf(false) }
    var showFrequencyMenu by remember(source) { mutableStateOf(false) }
    var updating by remember(source) { mutableStateOf(false) }
    val descriptionRes = when (source) {
        com.antiv.app.data.extra.ExtraSources.Source.ECHAP -> R.string.extra_echap_desc
        com.antiv.app.data.extra.ExtraSources.Source.AMNESTY -> R.string.extra_amnesty_desc
        com.antiv.app.data.extra.ExtraSources.Source.IREPAIR -> R.string.extra_irepair_desc
        com.antiv.app.data.extra.ExtraSources.Source.ESET -> R.string.extra_eset_desc
    }
    SwitchRow(
        title = source.displayName,
        description = stringResource(descriptionRes),
        checked = config.enabled,
        onChange = { enabled ->
            scope.launch {
                repo.setExtraDb(source.id, config.copy(enabled = enabled))
                UpdateScheduler.apply(context, repo.settingsBlocking())
                ServiceLocator.signatureRepository.refresh()
            }
        }
    )
    if (meta.indicators > 0) {
        Text(
            stringResource(
                R.string.extra_indicators,
                meta.indicators, meta.hashes, meta.packages, meta.domains
            ),
            style = MaterialTheme.typography.bodySmall
        )
    } else {
        Text(
            stringResource(R.string.extra_not_downloaded),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
    Text(
        stringResource(R.string.extra_attribution, source.attribution),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    if (config.enabled) {
        com.antiv.app.ui.components.ExpandableHeader(
            text = (if (showAdvanced) "▾ " else "▸ ") + "⚙️ " +
                stringResource(R.string.set_db_advanced),
            onToggle = { showAdvanced = !showAdvanced }
        )
        if (showAdvanced) {
            com.antiv.app.ui.components.Submenu {
                Text(
                    stringResource(R.string.settings_update_frequency),
                    style = MaterialTheme.typography.titleMedium
                )
                Box {
                    FilledTonalButton(
                        onClick = { showFrequencyMenu = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            stringResource(
                                frequencyOptions.firstOrNull {
                                    it.first == config.intervalHours
                                }?.second ?: R.string.freq_24h
                            )
                        )
                        Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                    }
                    DropdownMenu(
                        expanded = showFrequencyMenu,
                        onDismissRequest = { showFrequencyMenu = false }
                    ) {
                        frequencyOptions.forEach { (hours, labelRes) ->
                            DropdownMenuItem(
                                text = { Text(stringResource(labelRes)) },
                                onClick = {
                                    showFrequencyMenu = false
                                    scope.launch {
                                        repo.setExtraDb(
                                            source.id,
                                            config.copy(intervalHours = hours)
                                        )
                                        UpdateScheduler.apply(
                                            context, repo.settingsBlocking()
                                        )
                                    }
                                }
                            )
                        }
                    }
                }
                SwitchRow(
                    title = stringResource(R.string.settings_update_wifi_only),
                    description = stringResource(R.string.settings_update_wifi_only_desc),
                    checked = config.wifiOnly,
                    onChange = { enabled ->
                        scope.launch {
                            repo.setExtraDb(source.id, config.copy(wifiOnly = enabled))
                            UpdateScheduler.apply(context, repo.settingsBlocking())
                        }
                    }
                )
                SwitchRow(
                    title = stringResource(R.string.settings_update_charging_only),
                    description = stringResource(
                        R.string.settings_update_charging_only_desc
                    ),
                    checked = config.chargingOnly,
                    onChange = { enabled ->
                        scope.launch {
                            repo.setExtraDb(
                                source.id, config.copy(chargingOnly = enabled)
                            )
                            UpdateScheduler.apply(context, repo.settingsBlocking())
                        }
                    }
                )
            }
        }
        FilledTonalButton(
            enabled = !updating,
            onClick = {
                updating = true
                val request = OneTimeWorkRequestBuilder<
                    com.antiv.app.work.ExtraDatabaseWorker>()
                    .setConstraints(
                        Constraints.Builder()
                            .setRequiredNetworkType(NetworkType.CONNECTED)
                            .build()
                    )
                    .setInputData(
                        workDataOf(
                            com.antiv.app.work.ExtraDatabaseWorker.KEY_SOURCE_ID to
                                source.id,
                            com.antiv.app.work.ExtraDatabaseWorker.KEY_ORIGIN to "manual"
                        )
                    )
                    .build()
                WorkManager.getInstance(context).enqueueUniqueWork(
                    com.antiv.app.work.ExtraDatabaseWorker.manualName(source),
                    ExistingWorkPolicy.REPLACE,
                    request
                )
                updating = false
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("🔄 " + stringResource(R.string.extra_update_now))
        }
    }
}

/** Compartir bases originales firmadas por red local (opción 1). */
@Composable
private fun LanShareSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    val context = LocalContext.current
    val lanState by com.antiv.app.data.lan.LanShareManager.state
        .collectAsStateWithLifecycle()

    DisposableEffect(settings.lanShareEnabled) {
        if (settings.lanShareEnabled) {
            com.antiv.app.data.lan.LanShareManager.start(context)
            com.antiv.app.data.lan.LanShareManager.discover(context)
        }
        onDispose {
            if (!settings.lanShareEnabled) {
                com.antiv.app.data.lan.LanShareManager.stop()
            }
        }
    }

    SectionCard(title = "📡 " + stringResource(R.string.lan_title)) {
        Text(
            stringResource(R.string.lan_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        SwitchRow(
            title = stringResource(R.string.lan_enable),
            description = stringResource(R.string.lan_enable_desc),
            checked = settings.lanShareEnabled,
            onChange = { enabled ->
                scope.launch { repo.setLanShareEnabled(enabled) }
                if (enabled) {
                    com.antiv.app.data.lan.LanShareManager.start(context)
                    com.antiv.app.data.lan.LanShareManager.discover(context)
                } else {
                    com.antiv.app.data.lan.LanShareManager.stop()
                }
            }
        )
        if (settings.lanShareEnabled) {
            lanState.pendingPairing?.let { pending ->
                Text(
                    stringResource(R.string.lan_pairing_code, pending.sas),
                    style = MaterialTheme.typography.titleLarge
                )
                Text(
                    stringResource(R.string.lan_pairing_hint),
                    style = MaterialTheme.typography.bodySmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(
                        onClick = {
                            com.antiv.app.data.lan.LanShareManager.confirmPairing(true)
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("✅ " + stringResource(R.string.lan_confirm)) }
                    FilledTonalButton(
                        onClick = {
                            com.antiv.app.data.lan.LanShareManager.confirmPairing(false)
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("❌ " + stringResource(R.string.lan_reject)) }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = {
                        com.antiv.app.data.lan.LanShareManager.discover(context)
                    },
                    modifier = Modifier.weight(1f)
                ) { Text("🔍 " + stringResource(R.string.lan_searching)) }
                FilledTonalButton(
                    onClick = {
                        com.antiv.app.data.lan.LanShareManager.openPairingWindow()
                    },
                    modifier = Modifier.weight(1f)
                ) { Text(stringResource(R.string.lan_pair)) }
            }
            if (lanState.peers.isEmpty()) {
                Text(
                    stringResource(R.string.lan_no_devices),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            for (peer in lanState.peers) {
                Text(
                    peer.name + " · " + stringResource(
                        if (peer.paired) R.string.lan_paired else R.string.lan_not_paired
                    ),
                    style = MaterialTheme.typography.titleMedium
                )
                if (!peer.paired) {
                    FilledTonalButton(
                        onClick = {
                            com.antiv.app.data.lan.LanShareManager.pairWith(context, peer)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(stringResource(R.string.lan_pair)) }
                } else {
                    FilledTonalButton(
                        enabled = !lanState.busy,
                        onClick = {
                            com.antiv.app.data.lan.LanShareManager.syncFrom(context, peer)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("🔄 " + stringResource(R.string.lan_sync)) }
                }
            }
            if (lanState.status.isNotBlank()) {
                Text(lanState.status, style = MaterialTheme.typography.bodySmall)
            }
            FilledTonalButton(
                onClick = {
                    com.antiv.app.data.lan.LanShareManager.forgetPaired(context)
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text(stringResource(R.string.lan_forget)) }
        }
    }
}

/** Sección "Motores en línea" (antes en la pantalla única). */
@Composable
private fun OnlineSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {

    // FIX v1.2.4: estado VIVO del token/clave mientras el usuario escribe.
    // Antes solo se guardaban al pulsar "Listo" en el teclado: pegar la clave
    // y activar el interruptor directamente dejaba el campo SIN guardar y el
    // interruptor se negaba por "credenciales ausentes". Ahora el interruptor
    // guarda siempre el texto actual del campo, se haya pulsado "Listo" o no.
    // (Bug reportado en VirusTotal; Koodous tenía el mismo patrón.)
    var koodousTokenLive by remember(settings.koodousToken) { mutableStateOf(settings.koodousToken) }
    var virusTotalKeyLive by remember(settings.virusTotalApiKey) { mutableStateOf(settings.virusTotalApiKey) }
    var mdKeyLive by remember(settings.metaDefenderKey) { mutableStateOf(settings.metaDefenderKey) }
    var kasKeyLive by remember(settings.kasperskyKey) { mutableStateOf(settings.kasperskyKey) }
    var mbKeyLive by remember(settings.malwareBazaarKey) { mutableStateOf(settings.malwareBazaarKey) }
    var sbKeyLive by remember(settings.safeBrowsingKey) { mutableStateOf(settings.safeBrowsingKey) }

    SectionCard(title = "🌐 " + stringResource(R.string.settings_section_online)) {
        // v1.4.1: motores sin clave API. NordVPN consulta solo el hash (ON por
        // defecto); los de subida van apagados y analizan cualquier tipo de
        // archivo (también personales): aviso claro en cada descripción
        // v1.4.1: dos grupos dentro de la tarjeta: sin clave / con clave
        // v1.4.5 (TV): cada grupo (título + motores) es una unidad de revelado
        Column(
            modifier = Modifier.tvRevealUnit(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
        Text(
            stringResource(R.string.settings_group_nokey),
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        com.antiv.app.ui.components.Submenu {
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_nordvpn),
            tag = stringResource(R.string.settings_tag_nokey),
            description = stringResource(R.string.settings_nordvpn_desc),
            checked = settings.nordVpnEnabled,
            onChange = { enabled -> scope.launch { repo.setNordVpn(enabled) } }
        )
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_jotti),
            tag = stringResource(R.string.settings_tag_nokey),
            description = stringResource(R.string.settings_jotti_desc),
            checked = settings.jottiEnabled,
            onChange = { enabled -> scope.launch { repo.setJotti(enabled) } }
        )
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_drweb),
            tag = stringResource(R.string.settings_tag_nokey),
            description = stringResource(R.string.settings_drweb_desc),
            checked = settings.drWebEnabled,
            onChange = { enabled -> scope.launch { repo.setDrWeb(enabled) } }
        )
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_clamav_online),
            tag = stringResource(R.string.settings_tag_nokey),
            description = stringResource(R.string.settings_clamav_online_desc),
            checked = settings.clamAvOnlineEnabled,
            onChange = { enabled -> scope.launch { repo.setClamAvOnline(enabled) } }
        )
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_securezz),
            tag = stringResource(R.string.settings_tag_nokey),
            description = stringResource(R.string.settings_securezz_desc),
            checked = settings.securezzEnabled,
            onChange = { enabled -> scope.launch { repo.setSecureZZ(enabled) } }
        )
        if (settings.securezzEnabled) {
            var showSzLogin by remember { mutableStateOf(false) }
            var szResult by remember { mutableStateOf("") }
            val szTesting = stringResource(R.string.set_sz_testing)
            var szEmail by remember(settings.securezzEmail) { mutableStateOf(settings.securezzEmail) }
            var szPass by remember(settings.securezzPass) { mutableStateOf(settings.securezzPass) }
            com.antiv.app.ui.components.ExpandableHeader(
                text = (if (showSzLogin) "▾ " else "▸ ") + "🔑 " + stringResource(R.string.set_sz_login),
                onToggle = { showSzLogin = !showSzLogin }
            )
            if (showSzLogin) {
                com.antiv.app.ui.components.Submenu {
                    Text(
                        stringResource(R.string.set_sz_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    EditableField(
                        label = stringResource(R.string.set_sz_email),
                        initial = settings.securezzEmail,
                        onTextChanged = { szEmail = it },
                        onSaved = { v -> com.antiv.app.ServiceLocator.appScope.launch { repo.setSecureZZLogin(v, szPass) } }
                    )
                    EditableField(
                        label = stringResource(R.string.set_sz_pass),
                        initial = settings.securezzPass,
                        visualTransformation = PasswordVisualTransformation(),
                        secretEye = true,
                        onTextChanged = { szPass = it },
                        onSaved = { v -> com.antiv.app.ServiceLocator.appScope.launch { repo.setSecureZZLogin(szEmail, v) } }
                    )
                    FilledTonalButton(
                        onClick = {
                            szResult = szTesting
                            val e = szEmail; val pw = szPass
                            scope.launch {
                                repo.setSecureZZLogin(e, pw)
                                szResult = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                    com.antiv.app.online.SecurezzClient(e.trim(), pw).testLogin()
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("🧪 " + stringResource(R.string.set_sz_test)) }
                    if (szResult.isNotBlank()) {
                        Text(szResult, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        Text(
            stringResource(R.string.settings_nokey_upload_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        }
        }
        Column(
            modifier = Modifier.tvRevealUnit(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
        Text(
            stringResource(R.string.settings_group_withkey),
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        com.antiv.app.ui.components.Submenu {
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_koodous),
            tag = stringResource(R.string.settings_tag_withkey),
            description = stringResource(R.string.settings_koodous_desc),
            checked = settings.koodousEnabled,
            onChange = { enabled ->
                scope.launch { repo.setKoodous(enabled, koodousTokenLive) }
            }
        )
        // v1.4.1: motor encendido sin clave → aviso de que no funcionará
        if (settings.koodousEnabled && koodousTokenLive.isBlank()) {
            Text(
                stringResource(R.string.warn_missing_credentials),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        // v1.4.1: la clave solo se ve con el motor encendido; al apagar se
        // oculta pero NO se borra (se conserva en ajustes)
        if (settings.koodousEnabled) {
            EditableField(
                label = stringResource(R.string.settings_koodous_token),
                initial = settings.koodousToken,
                visualTransformation = PasswordVisualTransformation(),
                secretEye = true,
                onTextChanged = { koodousTokenLive = it },
                onSaved = { token -> com.antiv.app.ServiceLocator.appScope.launch { repo.setKoodous(repo.settings.first().koodousEnabled, token) } }
            )
        }
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_virustotal),
            tag = stringResource(R.string.settings_tag_withkey),
            description = stringResource(R.string.settings_virustotal_desc),
            checked = settings.virusTotalEnabled,
            onChange = { enabled ->
                scope.launch { repo.setVirusTotal(enabled, virusTotalKeyLive) }
            }
        )
        if (settings.virusTotalEnabled && virusTotalKeyLive.isBlank()) {
            Text(
                stringResource(R.string.warn_missing_credentials),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        if (settings.virusTotalEnabled) {
            EditableField(
                label = stringResource(R.string.settings_virustotal_key),
                initial = settings.virusTotalApiKey,
                visualTransformation = PasswordVisualTransformation(),
                secretEye = true,
                onTextChanged = { virusTotalKeyLive = it },
                onSaved = { apiKey -> com.antiv.app.ServiceLocator.appScope.launch { repo.setVirusTotal(repo.settings.first().virusTotalEnabled, apiKey) } }
            )
        }
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_md),
            tag = stringResource(R.string.settings_tag_withkey),
            description = stringResource(R.string.settings_md_desc),
            checked = settings.metaDefenderEnabled,
            onChange = { enabled ->
                scope.launch { repo.setMetaDefender(enabled, mdKeyLive) }
            }
        )
        if (settings.metaDefenderEnabled && mdKeyLive.isBlank()) {
            Text(
                stringResource(R.string.warn_missing_credentials),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        if (settings.metaDefenderEnabled) {
            EditableField(
                label = stringResource(R.string.set_md_key),
                initial = settings.metaDefenderKey,
                visualTransformation = PasswordVisualTransformation(),
                secretEye = true,
                onTextChanged = { mdKeyLive = it },
                onSaved = { key -> com.antiv.app.ServiceLocator.appScope.launch { repo.setMetaDefender(repo.settings.first().metaDefenderEnabled, key) } }
            )
        }
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_kas),
            tag = stringResource(R.string.settings_tag_withkey),
            description = stringResource(R.string.settings_kas_desc),
            checked = settings.kasperskyEnabled,
            onChange = { enabled ->
                scope.launch { repo.setKaspersky(enabled, kasKeyLive) }
            }
        )
        if (settings.kasperskyEnabled && kasKeyLive.isBlank()) {
            Text(
                stringResource(R.string.warn_missing_credentials),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        if (settings.kasperskyEnabled) {
            EditableField(
                label = stringResource(R.string.set_kas_key),
                initial = settings.kasperskyKey,
                visualTransformation = PasswordVisualTransformation(),
                secretEye = true,
                onTextChanged = { kasKeyLive = it },
                onSaved = { key -> com.antiv.app.ServiceLocator.appScope.launch { repo.setKaspersky(repo.settings.first().kasperskyEnabled, key) } }
            )
        }
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_mb),
            tag = stringResource(R.string.settings_tag_withkey),
            description = stringResource(R.string.settings_mb_desc),
            checked = settings.malwareBazaarEnabled,
            onChange = { enabled ->
                scope.launch { repo.setMalwareBazaar(enabled, mbKeyLive) }
            }
        )
        if (settings.malwareBazaarEnabled && mbKeyLive.isBlank()) {
            Text(
                stringResource(R.string.warn_missing_credentials),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        if (settings.malwareBazaarEnabled) {
            EditableField(
                label = stringResource(R.string.set_mb_key),
                initial = settings.malwareBazaarKey,
                visualTransformation = PasswordVisualTransformation(),
                secretEye = true,
                onTextChanged = { mbKeyLive = it },
                onSaved = { key -> com.antiv.app.ServiceLocator.appScope.launch { repo.setMalwareBazaar(repo.settings.first().malwareBazaarEnabled, key) } }
            )
        }
        SwitchRow(
            title = "☁️ " + stringResource(R.string.settings_sb),
            tag = stringResource(R.string.settings_tag_withkey),
            description = stringResource(R.string.settings_sb_desc),
            checked = settings.safeBrowsingEnabled,
            onChange = { enabled ->
                scope.launch { repo.setSafeBrowsing(enabled, sbKeyLive) }
            }
        )
        if (settings.safeBrowsingEnabled && sbKeyLive.isBlank()) {
            Text(
                stringResource(R.string.warn_missing_credentials),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        if (settings.safeBrowsingEnabled) {
            EditableField(
                label = stringResource(R.string.set_sb_key),
                initial = settings.safeBrowsingKey,
                visualTransformation = PasswordVisualTransformation(),
                secretEye = true,
                onTextChanged = { sbKeyLive = it },
                onSaved = { key -> com.antiv.app.ServiceLocator.appScope.launch { repo.setSafeBrowsing(repo.settings.first().safeBrowsingEnabled, key) } }
            )
        }
        }
        }
        Text(
            stringResource(R.string.set_cloud_order),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

/** v1.4.0: Offline / Online / Ambos + subida del archivo completo. */
@Composable
private fun ScanModeSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    SectionCard(title = "🎚️ " + stringResource(R.string.set_sec_mode)) {
        val options = listOf(
            "both" to R.string.set_mode_both,
            "offline" to R.string.set_mode_offline,
            "online" to R.string.set_mode_online
        )
        var modeMenu by remember { mutableStateOf(false) }
        val currentLabel = options.firstOrNull { it.first == settings.scanMode }?.second
            ?: R.string.set_mode_both
        Box {
            OutlinedButton(
                onClick = { modeMenu = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(currentLabel))
                Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
            }
            DropdownMenu(expanded = modeMenu, onDismissRequest = { modeMenu = false }) {
                options.forEach { (value, label) ->
                    DropdownMenuItem(
                        text = { Text(stringResource(label)) },
                        onClick = {
                            modeMenu = false
                            scope.launch { repo.setScanMode(value) }
                        }
                    )
                }
            }
        }
        // Opt-in con confirmación: activar la subida del archivo completo
        // exige aceptar el aviso de privacidad (qué se envía y a qué
        // motores). Apagarla es inmediato, sin diálogo.
        var showUploadConfirm by remember { mutableStateOf(false) }
        SwitchRow(
            title = stringResource(R.string.set_upload_full),
            description = stringResource(R.string.set_upload_privacy),
            checked = settings.uploadFullFile,
            onChange = { on ->
                if (on) showUploadConfirm = true
                else scope.launch { repo.setUploadFullFile(false) }
            }
        )
        if (showUploadConfirm) {
            AlertDialog(
                onDismissRequest = { showUploadConfirm = false },
                confirmButton = {
                    TextButton(onClick = {
                        showUploadConfirm = false
                        scope.launch { repo.setUploadFullFile(true) }
                    }) {
                        Text(stringResource(R.string.common_ok))
                    }
                },
                dismissButton = {
                    TextButton(onClick = { showUploadConfirm = false }) {
                        Text(stringResource(R.string.common_cancel))
                    }
                },
                title = { Text(stringResource(R.string.set_upload_confirm_title)) },
                text = { Text(stringResource(R.string.set_upload_confirm_text)) }
            )
        }
    }
}

/** v1.4.0: comprobación online al instalar, vigilancia de descargas y riesgo por permisos
 *  (v1.4.1: sin tarjeta propia; cuelga del interruptor «Protección en tiempo real»). */
@Composable
private fun RealtimeOptions(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    val context = LocalContext.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SwitchRow(
            title = "🌐 " + stringResource(R.string.set_rt_online),
            description = stringResource(R.string.set_rt_online_desc),
            checked = settings.realtimeOnlineCheck,
            onChange = { on -> scope.launch { repo.setRealtimeOnlineCheck(on) } }
        )
        SwitchRow(
            title = "⬇️ " + stringResource(R.string.set_rt_downloads),
            description = stringResource(R.string.set_rt_downloads_desc),
            checked = settings.downloadWatch,
            onChange = { on ->
                scope.launch { repo.setDownloadWatch(on) }
                com.antiv.app.work.DownloadScanWorker.apply(context, on && settings.realtimeEnabled)
            }
        )
        SwitchRow(
            title = "⚠️ " + stringResource(R.string.set_rt_risk),
            description = stringResource(R.string.set_rt_risk_desc),
            checked = settings.permissionRiskEnabled,
            onChange = { on -> scope.launch { repo.setPermissionRisk(on) } }
        )
    }
}

/**
 * Sub-pantalla "Cortafuegos" (v1.2.2): contiene la tarjeta "Ajustes del
 * cortafuegos" que antes vivía en la pestaña Cortafuegos. La lógica de
 * arranque del servicio es la misma (rememberFirewallEnable).
 */
@Composable
fun SettingsFirewallScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val settings by ServiceLocator.settingsRepository.settings
        .collectAsStateWithLifecycle(initialValue = AppSettings())
    val (fwEnableUi, enableFirewall) = rememberFirewallEnable()
    val fwStateTop by ServiceLocator.firewallRepository.state.collectAsStateWithLifecycle()
    val policyTechS = com.antiv.app.data.firewall.FirewallRepository.policyTechnique(
        settings.firewallMode, settings.firewallTechnique, fwStateTop.running, fwStateTop.backend
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SettingsSubHeader(stringResource(R.string.settings_hub_firewall), onBack)

        // v1.2.6: copia de la sección "Activar cortafuegos" de la pantalla
        // Cortafuegos, en PRIMER lugar dentro de Ajustes → Cortafuegos
        SectionCard(title = "🛡️ " + stringResource(R.string.nav_firewall)) {
            SwitchRow(
                title = stringResource(R.string.fw_master),
                description = stringResource(R.string.fw_master_desc),
                checked = settings.firewallEnabled,
                onChange = { enabled ->
                    scope.launch {
                        ServiceLocator.settingsRepository.setFirewallEnabled(enabled)
                    }
                    if (enabled) {
                        enableFirewall(settings.firewallMode)
                    } else {
                        ServiceLocator.firewallRepository.setLastError(null)
                        context.startService(
                            Intent(context, FirewallVpnService::class.java)
                                .setAction(FirewallVpnService.ACTION_STOP)
                        )
                    }
                }
            )
        }

        SectionCard(title = "⚙️ " + stringResource(R.string.fw_settings)) {
            Text(
                stringResource(R.string.fw_mode),
                style = MaterialTheme.typography.titleMedium
            )
            var showFwModeMenu by remember { mutableStateOf(false) }
            // v1.3.3: añade los métodos por políticas de sistema
            val fwModeOptions = listOf("auto", "policy", "vpn", "root", "shizuku", "dhizuku")
            Box {
                OutlinedButton(
                    onClick = { showFwModeMenu = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        stringResource(
                            when (settings.firewallMode) {
                                "root" -> R.string.fw_mode_root
                                "shizuku" -> R.string.fw_mode_shizuku
                                "dhizuku" -> R.string.fw_mode_dhizuku
                                "auto" -> R.string.fw_mode_auto
                                "policy", "connmgr", "npm" -> R.string.fw_mode_policy
                                else -> R.string.fw_mode_vpn
                            }
                        )
                    )
                    Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                }
                DropdownMenu(
                    expanded = showFwModeMenu,
                    onDismissRequest = { showFwModeMenu = false }
                ) {
                    fwModeOptions.forEach { mode ->
                        DropdownMenuItem(
                            text = {
                                Text(
                                    stringResource(
                                        when (mode) {
                                            "root" -> R.string.fw_mode_root
                                            "shizuku" -> R.string.fw_mode_shizuku
                                            "dhizuku" -> R.string.fw_mode_dhizuku
                                            "auto" -> R.string.fw_mode_auto
                                            "policy", "connmgr", "npm" -> R.string.fw_mode_policy
                                            else -> R.string.fw_mode_vpn
                                        }
                                    )
                                )
                            },
                            onClick = {
                                showFwModeMenu = false
                                scope.launch {
                                    ServiceLocator.settingsRepository.setFirewallMode(mode)
                                    ServiceLocator.firewallRepository.setLastError(null)
                                    if (settings.firewallEnabled) {
                                        // v1.4.1: cambio en caliente: el propio servicio para el
                                        // método anterior y arranca el nuevo (sin STOP aparte)
                                        enableFirewall(mode)
                                    }
                                }
                            }
                        )
                    }
                }
            }
            Text(
                stringResource(
                    when (settings.firewallMode) {
                        "root" -> R.string.fw_mode_desc_root
                        "shizuku" -> R.string.fw_mode_desc_shizuku
                        "dhizuku" -> R.string.fw_mode_desc_dhizuku
                        "auto" -> R.string.fw_mode_desc_auto
                        "policy", "connmgr", "npm" -> R.string.fw_mode_desc_policy
                        else -> R.string.fw_mode_desc_vpn
                    }
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            // v1.4.1: ajustes avanzados — técnica concreta de bloqueo
            var showFwAdvanced by remember { mutableStateOf(false) }
            com.antiv.app.ui.components.ExpandableHeader(
                text = (if (showFwAdvanced) "▾ " else "▸ ") + "⚙️ " + stringResource(R.string.fw_adv_title),
                onToggle = { showFwAdvanced = !showFwAdvanced }
            )
            if (showFwAdvanced) {
                com.antiv.app.ui.components.Submenu {
                Text(
                    "🛠️ " + stringResource(R.string.fw_tech_title),
                    style = MaterialTheme.typography.titleSmall
                )
                var showTechMenu by remember { mutableStateOf(false) }
                val techs = listOf("auto", "iptables", "connmgr", "npm")
                @Composable
                fun techName(t: String) = stringResource(
                    when (t) {
                        "iptables" -> R.string.fw_tech_iptables
                        "connmgr" -> R.string.fw_tech_connmgr
                        "npm" -> R.string.fw_tech_npm
                        else -> R.string.fw_tech_auto
                    }
                )
                Box {
                    OutlinedButton(
                        onClick = { showTechMenu = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(techName(settings.firewallTechnique))
                        Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                    }
                    DropdownMenu(
                        expanded = showTechMenu,
                        onDismissRequest = { showTechMenu = false }
                    ) {
                        techs.forEach { t ->
                            DropdownMenuItem(
                                text = { Text(techName(t)) },
                                onClick = {
                                    showTechMenu = false
                                    scope.launch {
                                        ServiceLocator.settingsRepository.setFirewallTechnique(t)
                                        ServiceLocator.firewallRepository.setLastError(null)
                                        if (settings.firewallEnabled) {
                                            enableFirewall(settings.firewallMode)
                                        }
                                    }
                                }
                            )
                        }
                    }
                }
                Text(
                    stringResource(
                        if (settings.firewallMode == "auto" || settings.firewallMode == "vpn")
                            R.string.fw_tech_na else R.string.fw_tech_desc
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                // v1.4.1: portal cautivo dentro de «Ajustes avanzados», plegado.
                // Android detecta el portal solo; esto es opcional, para fijar
                // las URLs a mano. Solo con métodos donde `settings put global`
                // funciona (root y Shizuku); Automático: visible parado, oculto
                // si en marcha resolvió a VPN, connmgr/npm o Dhizuku.
                val showCaptive = when (settings.firewallMode) {
                    "root", "shizuku" -> true
                    "auto" -> !(fwStateTop.running &&
                        (fwStateTop.backend != "iptables" || fwStateTop.provider == "dhizuku"))
                    else -> false
                }
                if (showCaptive) {
                    Text(
                        "📶 " + stringResource(R.string.fw_captive_title),
                        style = MaterialTheme.typography.titleSmall
                    )
                    CaptivePortalContent(mode = settings.firewallMode)
                }
                }
            }
            if (fwEnableUi.waitingShizuku) {
                Text(
                    stringResource(R.string.priv_permission_request),
                    style = MaterialTheme.typography.bodySmall
                )
            }
            if (fwEnableUi.waitingDhizuku) {
                Text(
                    stringResource(R.string.priv_permission_dhizuku),
                    style = MaterialTheme.typography.bodySmall
                )
            }
            // v1.4.1: pantalla apagada y LAN solo existen con iptables/VPN; los
            // métodos por políticas (connmgr/npm) no los aplican.
            // Activar el corte con pantalla apagada exige confirmar el aviso:
            // también rompe notificaciones push y mensajería en segundo plano.
            // Apagarlo es inmediato, sin diálogo.
            var showScreenOffWarn by remember { mutableStateOf(false) }
            val applyScreenOff: (Boolean) -> Unit = { enabled ->
                scope.launch {
                    ServiceLocator.settingsRepository.setFirewallScreenOff(enabled)
                    if (ServiceLocator.firewallRepository.state.value.running) {
                        context.startForegroundService(
                            Intent(context, FirewallVpnService::class.java)
                                .setAction(FirewallVpnService.ACTION_REAPPLY)
                        )
                    }
                }
            }
            if (policyTechS == null) SwitchRow(
                title = stringResource(R.string.fw_screen_off),
                description = stringResource(R.string.fw_screen_off_desc),
                checked = settings.firewallScreenOff,
                onChange = { enabled ->
                    if (enabled) showScreenOffWarn = true else applyScreenOff(false)
                }
            )
            if (showScreenOffWarn) {
                AlertDialog(
                    onDismissRequest = { showScreenOffWarn = false },
                    confirmButton = {
                        TextButton(onClick = {
                            showScreenOffWarn = false
                            applyScreenOff(true)
                        }) {
                            Text(stringResource(R.string.common_ok))
                        }
                    },
                    dismissButton = {
                        TextButton(onClick = { showScreenOffWarn = false }) {
                            Text(stringResource(R.string.common_cancel))
                        }
                    },
                    title = { Text(stringResource(R.string.fw_screen_off_warn_title)) },
                    text = { Text(stringResource(R.string.fw_screen_off_warn_text)) }
                )
            }
            // v1.3.10: la opción global "Permitir conexiones entrantes" se
            // elimina — las respuestas a conexiones iniciadas desde fuera
            // pasan siempre y el control fino por app vive en los chips
            // "Conexiones entrantes" de Cortafuegos → Apps
        }

        // v1.4.0: control «Servidor» (OFF por defecto) y su estado REAL; antes
        // estaba en la pestaña Cortafuegos
        val fwStateS by ServiceLocator.firewallRepository.state.collectAsStateWithLifecycle()
        val serverAvailableS = if (fwStateS.running) fwStateS.backend == "iptables"
        else com.antiv.app.data.firewall.FirewallRepository.serverCapableMode(settings.firewallMode, settings.firewallTechnique)

        // v1.3.37: soporte de «Acceso Bluetooth» (Android 12+ y método
        // privilegiado) y «Ubicación» (método privilegiado). Sin soporte, su
        // interruptor queda APAGADO y bloqueado (voz 13:01)
        var btSupportedS by remember { mutableStateOf(false) }
        var locSupportedS by remember { mutableStateOf(false) }
        LaunchedEffect(settings.firewallMode, fwStateS.running, fwStateS.provider) {
            val priv = withContext(Dispatchers.IO) {
                if (fwStateS.running) fwStateS.provider.isNotBlank()
                else settings.firewallMode != "vpn" && runCatching {
                    ServiceLocator.firewallRepository.shellAvailableBlocking(settings.firewallMode)
                }.getOrDefault(false)
            }
            btSupportedS = priv && android.os.Build.VERSION.SDK_INT >= 31
            locSupportedS = priv
        }

        // v1.4.2: aviso unico si la migracion LAN cambio el comportamiento
        // (el viejo interruptor estaba apagado y la LAN queda bloqueada)
        var showLanNotice by remember { mutableStateOf(false) }
        LaunchedEffect(Unit) {
            showLanNotice = ServiceLocator.settingsRepository.consumeFirewallLanNotice()
        }
        if (showLanNotice) {
            AlertDialog(
                onDismissRequest = { showLanNotice = false },
                confirmButton = {
                    TextButton(onClick = { showLanNotice = false }) {
                        Text(stringResource(R.string.common_ok))
                    }
                },
                title = { Text(stringResource(R.string.fw_lan_notice_title)) },
                text = { Text(stringResource(R.string.fw_lan_notice_text)) }
            )
        }

        // v1.3.44: «Compartir datos» — el punto de acceso sigue teniendo
        // internet con el cortafuegos encendido (encendido por defecto)
        SectionCard(title = stringResource(R.string.fw_tether_card), icon = Icons.Filled.Wifi) {
            SwitchRow(
                title = stringResource(R.string.fw_tether_pick),
                description = stringResource(R.string.fw_tether_pick_desc),
                checked = settings.firewallTether,
                onChange = { on ->
                    scope.launch { ServiceLocator.settingsRepository.setFirewallTether(on) }
                    if (fwStateS.running) {
                        context.startForegroundService(
                            Intent(context, FirewallVpnService::class.java)
                                .setAction(FirewallVpnService.ACTION_REAPPLY)
                        )
                    }
                }
            )
        }
        // v1.4.2: «Red local (LAN)» — la LAN esta bloqueada para TODAS las
        // apps; el interruptor muestra el chip "Red local" por app (lista
        // blanca, solo eficaz con iptables) en Cortafuegos
        SectionCard(title = stringResource(R.string.fw_lan_card), icon = Icons.Filled.Home) {
            SwitchRow(
                title = stringResource(R.string.fw_lan_pick),
                description = stringResource(R.string.fw_lan_pick_desc),
                checked = settings.firewallLanPick,
                onChange = { on ->
                    scope.launch { ServiceLocator.settingsRepository.setFirewallLanPick(on) }
                    if (on && !serverAvailableS) {
                        android.widget.Toast.makeText(
                            context,
                            context.getString(R.string.fw_lan_unavailable),
                            android.widget.Toast.LENGTH_LONG
                        ).show()
                    }
                    if (fwStateS.running) {
                        context.startForegroundService(
                            Intent(context, FirewallVpnService::class.java)
                                .setAction(FirewallVpnService.ACTION_REAPPLY)
                        )
                    }
                }
            )
            val lanRulesS by ServiceLocator.firewallRepository.rulesFlow.collectAsStateWithLifecycle()
            val lanCount = lanRulesS.values.count { it.lan }
            Text(
                when {
                    !settings.firewallLanPick -> stringResource(R.string.fw_lan_status_blocked)
                    lanCount == 0 -> stringResource(R.string.fw_lan_status_none)
                    lanCount == 1 -> stringResource(R.string.fw_lan_status_one)
                    else -> stringResource(R.string.fw_lan_status_many, lanCount)
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        // v1.4.1: «Servidor» OCULTO si el método real no es iptables (VPN,
        // connmgr/npm, o respaldo a VPN). Parado, se decide por el modo elegido.
        if (serverAvailableS) {
            SectionCard(title = stringResource(R.string.fw_toggle_server), icon = Icons.Filled.Dns) {
                SwitchRow(
                    title = stringResource(R.string.fw_server_master),
                    description = stringResource(R.string.fw_server_master_desc),
                    checked = settings.firewallServerControl,
                    onChange = { on ->
                        scope.launch { ServiceLocator.settingsRepository.setFirewallServerControl(on) }
                        if (on && !serverAvailableS) {
                            android.widget.Toast.makeText(
                                context,
                                context.getString(R.string.fw_server_unavailable),
                                android.widget.Toast.LENGTH_LONG
                            ).show()
                        }
                        if (fwStateS.running) {
                            context.startForegroundService(
                                Intent(context, FirewallVpnService::class.java)
                                    .setAction(FirewallVpnService.ACTION_REAPPLY)
                            )
                        }
                    }
                )
                val srvRulesS by ServiceLocator.firewallRepository.rulesFlow.collectAsStateWithLifecycle()
                val srvAllowedCount = srvRulesS.values.count { it.server }
                val srvShowCount = settings.firewallServerControl && srvAllowedCount > 0 &&
                    (fwStateS.serverStatus == "ok" || fwStateS.serverStatus == "off")
                Text(
                    if (srvShowCount) {
                        if (srvAllowedCount == 1) stringResource(R.string.fw_server_status_apps_one)
                        else stringResource(R.string.fw_server_status_apps_many, srvAllowedCount)
                    } else
                    stringResource(
                        when {
                            !settings.firewallServerControl -> R.string.fw_server_status_off
                            !serverAvailableS -> R.string.fw_server_status_unavail
                            fwStateS.serverStatus == "ok" -> R.string.fw_server_status_ok
                            fwStateS.serverStatus == "v4only" -> R.string.fw_server_status_v4only
                            fwStateS.serverStatus == "fail" -> R.string.fw_server_status_fail
                            fwStateS.serverStatus == "unavailable" -> R.string.fw_server_status_unavail
                            else -> R.string.fw_server_status_off
                        }
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (fwStateS.serverStatus == "fail" && settings.firewallServerControl)
                        MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (settings.firewallServerControl && fwStateS.serverDetail.isNotBlank()) {
                    androidx.compose.foundation.text.selection.SelectionContainer {
                        Text(
                            fwStateS.serverDetail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // v1.3.37: tarjetas «Bluetooth» y «Ubicación» — el interruptor muestra
        // u oculta la fila y el filtro de cada app en el Cortafuegos. ON por
        // defecto; sin soporte, apagado y BLOQUEADO (no se puede encender)
        SectionCard(title = stringResource(R.string.fw_bt_card), icon = Icons.Filled.Bluetooth) {
            SwitchRow(
                title = stringResource(R.string.fw_bt_pick),
                description = stringResource(R.string.fw_bt_pick_desc),
                checked = settings.firewallBtPick && btSupportedS,
                enabled = btSupportedS,
                onChange = { on ->
                    scope.launch { ServiceLocator.settingsRepository.setFirewallBtPick(on) }
                }
            )
            if (!btSupportedS) {
                Text(
                    stringResource(R.string.fw_bt_unsupported),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        SectionCard(title = stringResource(R.string.fw_loc_card), icon = Icons.Filled.LocationOn) {
            SwitchRow(
                title = stringResource(R.string.fw_loc_pick),
                description = stringResource(R.string.fw_loc_pick_desc),
                checked = settings.firewallLocPick && locSupportedS,
                enabled = locSupportedS,
                onChange = { on ->
                    scope.launch { ServiceLocator.settingsRepository.setFirewallLocPick(on) }
                }
            )
            if (!locSupportedS) {
                Text(
                    stringResource(R.string.fw_loc_unsupported),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        // v1.3.42: diagnostico del bloqueo local — reglas reales y checks, para
        // que se pueda mandar una captura cuando algo no cuadra
        SectionCard(title = "\uD83E\uDE7A " + stringResource(R.string.fw_diag_title)) {
            LanDiagnosticsContent(settings.firewallMode, fwStateS.running)
        }
    }
}

/** v1.3.42: diagnostico del bloqueo de red local (reglas reales + checks). */
@Composable
private fun androidx.compose.foundation.layout.ColumnScope.LanDiagnosticsContent(
    mode: String,
    running: Boolean
) {
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    LaunchedEffect(running) {
        if (running) {
            text = withContext(Dispatchers.IO) {
                ServiceLocator.firewallRepository.lanDiagnosticsBlocking(mode)
            }
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            stringResource(R.string.fw_diag_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (!running) {
            Text(
                stringResource(R.string.fw_diag_off),
                style = MaterialTheme.typography.bodySmall
            )
        }
        val clipboard = androidx.compose.ui.platform.LocalClipboardManager.current
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton(
                onClick = {
                    busy = true
                    scope.launch {
                        text = withContext(Dispatchers.IO) {
                            ServiceLocator.firewallRepository.lanDiagnosticsBlocking(mode)
                        }
                        busy = false
                    }
                },
                enabled = !busy,
                modifier = Modifier.weight(1f)
            ) { Text("\uD83D\uDD0E " + stringResource(R.string.fw_diag_run)) }
            // v1.3.45: copiar el texto tal cual al portapapeles
            FilledTonalButton(
                onClick = {
                    clipboard.setText(
                        androidx.compose.ui.text.AnnotatedString(text)
                    )
                },
                enabled = text.isNotBlank(),
                modifier = Modifier.weight(1f)
            ) { Text("\uD83D\uDCCB " + stringResource(R.string.fw_diag_copy)) }
        }
        if (text.isNotBlank()) {
            Text(
                text,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace
            )
        }
        // v1.3.46: «Limpiar» abajo del todo y a lo ancho de la tarjeta (al lado
        // de los otros dos no cabia y el texto se partia en vertical)
        FilledTonalButton(
            onClick = { text = "" },
            enabled = text.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) { Text("\uD83E\uDDF9 " + stringResource(R.string.fw_diag_clear)) }
    }
}

/** Gestión del portal cautivo (URLs de detección de Android) con shell.
 *  v1.4.1: contenido sin tarjeta propia; vive plegado en Ajustes avanzados. */
@Composable
private fun androidx.compose.foundation.layout.ColumnScope.CaptivePortalContent(mode: String) {
    val scope = rememberCoroutineScope()
    var current by remember { mutableStateOf<com.antiv.app.data.firewall.FirewallRepository.CaptiveState?>(null) }
    var showEdit by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        current = withContext(Dispatchers.IO) {
            ServiceLocator.firewallRepository.captivePortalBlocking(mode)
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            stringResource(R.string.fw_captive_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            stringResource(
                R.string.fw_captive_current_fmt,
                current?.http ?: "?", current?.https ?: "?"
            ),
            style = MaterialTheme.typography.bodySmall
        )
        current?.error?.let { e ->
            Text(
                stringResource(R.string.fw_captive_read_err_fmt, e),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        if (feedback.isNotBlank()) {
            Text(
                feedback,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth().height(androidx.compose.foundation.layout.IntrinsicSize.Max),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            FilledTonalButton(onClick = { showEdit = true }, modifier = Modifier.weight(1f).fillMaxHeight()) {
                Text("✏️ " + stringResource(R.string.fw_captive_edit))
            }
            FilledTonalButton(onClick = {
                scope.launch {
                    feedback = withContext(Dispatchers.IO) {
                        val err = ServiceLocator.firewallRepository.captivePortalSetBlocking(
                            mode, null, null
                        )
                        current = ServiceLocator.firewallRepository.captivePortalBlocking(mode)
                        err ?: ""
                    }
                }
            }, modifier = Modifier.weight(1f).fillMaxHeight()) {
                Text("🗑️ " + stringResource(R.string.fw_captive_remove))
            }
        }
        if (showEdit) {
            var httpValue by remember { mutableStateOf(current?.http?.takeIf { !it.startsWith("(") } ?: "") }
            var httpsValue by remember { mutableStateOf(current?.https?.takeIf { !it.startsWith("(") } ?: "") }
            AlertDialog(
                onDismissRequest = { showEdit = false },
                title = { Text(stringResource(R.string.fw_captive_edit)) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = httpValue,
                            onValueChange = { httpValue = it },
                            label = { Text("HTTP") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().tvTextFieldEscape()
                        )
                        OutlinedTextField(
                            value = httpsValue,
                            onValueChange = { httpsValue = it },
                            label = { Text("HTTPS") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().tvTextFieldEscape()
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = {
                        scope.launch {
                            feedback = withContext(Dispatchers.IO) {
                                val err = ServiceLocator.firewallRepository.captivePortalSetBlocking(
                                    mode, httpValue.trim(), httpsValue.trim()
                                )
                                current = ServiceLocator.firewallRepository.captivePortalBlocking(mode)
                                err ?: ""
                            }
                            showEdit = false
                        }
                    }) { Text("✅ " + stringResource(R.string.common_ok)) }
                },
                dismissButton = {
                    TextButton(onClick = { showEdit = false }) {
                        Text("❌ " + stringResource(R.string.common_cancel))
                    }
                }
            )
        }
    }
}

/**
 * Sub-pantalla "Configuración general" (v1.2.2): seguridad, apariencia,
 * diagnóstico y acerca de, en ese orden.
 */
@Composable
fun SettingsGeneralScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val repo = ServiceLocator.settingsRepository
    val settings by repo.settings.collectAsStateWithLifecycle(initialValue = AppSettings())
    val scope = rememberCoroutineScope()
    var showThemeMenu by remember { mutableStateOf(false) }
    var showLanguageMenu by remember { mutableStateOf(false) }
    var lockNoCredentials by remember { mutableStateOf(false) }
    // Activar el bloqueo exige confirmar la credencial del sistema (API 29: intent de KeyguardManager)
    val enableLockLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) {
            lockNoCredentials = false
            ServiceLocator.appLockManager.unlock()
            scope.launch { repo.setAppLockEnabled(true) }
        }
    }

    val versionName = remember {
        try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "?"
        } catch (_: Exception) {
            "?"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SettingsSubHeader(stringResource(R.string.settings_hub_general), onBack)

        // ---- Seguridad ------------------------------------------------------
        // v1.2.5: "Arrancar AntiV al iniciar el sistema" vive AQUÍ (encima de
        // la sección de Seguridad, dentro de Configuración general), movido
        // desde la sub-pantalla Antivirus.
        SectionCard(title = "🔒 " + stringResource(R.string.settings_section_security)) {
            SwitchRow(
                title = stringResource(R.string.settings_boot_start),
                description = stringResource(R.string.settings_boot_start_desc),
                checked = settings.bootStart,
                onChange = { enabled -> scope.launch { repo.setBootStart(enabled) } }
            )
            SwitchRow(
                title = stringResource(R.string.settings_app_lock),
                description = stringResource(R.string.settings_app_lock_desc),
                checked = settings.appLockEnabled,
                onChange = { enabled ->
                    if (enabled && !DeviceCredential.isDeviceSecure(context)) {
                        lockNoCredentials = true
                    } else if (!enabled && settings.appLockEnabled) {
                        // FIX v1.1.16: DESACTIVAR el bloqueo exige confirmar la
                        // credencial del dispositivo (como para desbloquear)
                        val activity =
                            context as? androidx.fragment.app.FragmentActivity
                        if (activity == null) {
                            lockNoCredentials = false
                            scope.launch { repo.setAppLockEnabled(false) }
                        } else {
                            DeviceCredential.authenticate(
                                activity,
                                onSuccess = {
                                    lockNoCredentials = false
                                    scope.launch { repo.setAppLockEnabled(false) }
                                },
                                onError = { message -> lockNoCredentials = message != null }
                            )
                        }
                    } else if (enabled && !settings.appLockEnabled) {
                        // Solo queda activado si el usuario supera la credencial ahora
                        lockNoCredentials = false
                        val activity = context as? androidx.fragment.app.FragmentActivity
                        if (android.os.Build.VERSION.SDK_INT >= 30 && activity != null) {
                            DeviceCredential.authenticate(
                                activity,
                                onSuccess = {
                                    lockNoCredentials = false
                                    ServiceLocator.appLockManager.unlock()
                                    scope.launch { repo.setAppLockEnabled(true) }
                                },
                                onError = { message -> lockNoCredentials = message != null }
                            )
                        } else {
                            val intent = DeviceCredential.createApi29Intent(
                                context,
                                context.getString(R.string.lock_title),
                                context.getString(R.string.lock_subtitle)
                            )
                            if (intent != null) enableLockLauncher.launch(intent)
                            else lockNoCredentials = true
                        }
                    } else {
                        lockNoCredentials = false
                        scope.launch { repo.setAppLockEnabled(enabled) }
                    }
                }
            )
            if (settings.appLockEnabled) {
                var showLockModeMenu by remember { mutableStateOf(false) }
                val lockModes = listOf(
                    "task" to R.string.lock_mode_task,
                    "1" to R.string.lock_mode_1,
                    "5" to R.string.lock_mode_5,
                    "15" to R.string.lock_mode_15,
                    "always" to R.string.lock_mode_always
                )
                val currentLockLabel = lockModes.firstOrNull { it.first == settings.appLockMode }?.second
                    ?: R.string.lock_mode_task
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        stringResource(R.string.settings_lock_mode),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        stringResource(R.string.settings_lock_mode_desc),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Box(modifier = Modifier.fillMaxWidth()) {
                        FilledTonalButton(
                            onClick = { showLockModeMenu = true },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                stringResource(currentLockLabel),
                                modifier = Modifier.weight(1f)
                            )
                            Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                        }
                        DropdownMenu(
                            expanded = showLockModeMenu,
                            onDismissRequest = { showLockModeMenu = false }
                        ) {
                            lockModes.forEach { (value, label) ->
                                DropdownMenuItem(
                                    text = { Text(stringResource(label)) },
                                    onClick = {
                                        showLockModeMenu = false
                                        scope.launch { repo.setAppLockMode(value) }
                                    }
                                )
                            }
                        }
                    }
                }
            }
            if (lockNoCredentials) {
                Text(
                    stringResource(R.string.settings_app_lock_no_credentials),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }

        // ---- Copia de seguridad (v1.4.1) ------------------------------------
        BackupSection()

        // ---- Apariencia -----------------------------------------------------
        SectionCard(title = "🎨 " + stringResource(R.string.settings_section_appearance)) {
            SwitchRow(
                title = stringResource(R.string.settings_persistent_notif),
                description = stringResource(R.string.settings_persistent_notif_desc),
                checked = settings.persistentNotification,
                onChange = { enabled ->
                    scope.launch {
                        repo.setPersistentNotification(enabled)
                        if (enabled) com.antiv.app.service.StatusService.start(context)
                    }
                }
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                // weight(1f): el botón conserva su ancho natural y no se
                // convierte en una píldora vertical con el texto envuelto
                Text(
                    stringResource(R.string.settings_theme),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f)
                )
                Box {
                    FilledTonalButton(onClick = { showThemeMenu = true }) {
                        Text(stringResource(themeLabel(settings.themeMode)))
                        Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                    }
                    DropdownMenu(
                        expanded = showThemeMenu,
                        onDismissRequest = { showThemeMenu = false }
                    ) {
                        ThemeMode.entries.forEach { mode ->
                            DropdownMenuItem(
                                text = { Text(stringResource(themeLabel(mode))) },
                                onClick = {
                                    showThemeMenu = false
                                    scope.launch { repo.setThemeMode(mode) }
                                }
                            )
                        }
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                // weight(1f): el botón conserva su ancho natural y no se
                // convierte en una píldora vertical con el texto envuelto
                Text(
                    stringResource(R.string.settings_language),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f)
                )
                Box {
                    FilledTonalButton(onClick = { showLanguageMenu = true }) {
                        Text(stringResource(languageLabel(settings.language)))
                        Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
                    }
                    DropdownMenu(
                        expanded = showLanguageMenu,
                        onDismissRequest = { showLanguageMenu = false }
                    ) {
                        LanguageOption.entries.forEach { option ->
                            DropdownMenuItem(
                                text = { Text(stringResource(languageLabel(option))) },
                                onClick = {
                                    showLanguageMenu = false
                                    scope.launch {
                                        repo.setLanguage(option)
                                        (context as? Activity)?.recreate()
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }

        // ---- Historial (v1.2.3) --------------------------------------------
        SectionCard(title = "🕘 " + stringResource(R.string.settings_history_title)) {
            Text(
                stringResource(R.string.settings_history_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            HistoryLimitRow(
                label = stringResource(R.string.settings_history_entries),
                current = settings.historyMaxEntries,
                options = listOf(0, 50, 100, 500, 1000)
            ) { value ->
                scope.launch {
                    repo.setHistoryMaxEntries(value)
                    ServiceLocator.historyRepository.applyRetention()
                }
            }
            HistoryLimitRow(
                label = stringResource(R.string.settings_history_days),
                current = settings.historyExpiryDays,
                options = listOf(0, 7, 30, 90, 365)
            ) { value ->
                scope.launch {
                    repo.setHistoryExpiryDays(value)
                    ServiceLocator.historyRepository.applyRetention()
                }
            }
        }

        // ---- Diagnóstico ------------------------------------------------------
        SectionCard(title = "🩺 " + stringResource(R.string.settings_diagnostics_title)) {
            Text(
                stringResource(R.string.settings_diagnostics_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            var diagText by remember { mutableStateOf(com.antiv.app.CrashReporter.read()) }
            Text(
                diagText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            val diagScope = rememberCoroutineScope()
            var diagMsg by remember { mutableStateOf<Int?>(null) }
            val exportLogs = rememberLauncherForActivityResult(
                ActivityResultContracts.CreateDocument("text/plain")
            ) { uri ->
                if (uri != null) {
                    diagScope.launch {
                        val ok = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                            runCatching {
                                context.contentResolver.openOutputStream(uri, "wt")!!.use {
                                    it.write(com.antiv.app.CrashReporter.exportFull().toByteArray(Charsets.UTF_8))
                                }
                            }.isSuccess
                        }
                        diagMsg = if (ok) R.string.settings_diagnostics_export_ok
                        else R.string.settings_diagnostics_export_err
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth()
                    .height(androidx.compose.foundation.layout.IntrinsicSize.Max),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = { exportLogs.launch("antiv-logs.txt") },
                    modifier = Modifier.weight(1f).fillMaxHeight()
                ) {
                    Text(
                        "📤 " + stringResource(R.string.settings_diagnostics_export),
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center
                    )
                }
                var showClearDiagConfirm by remember { mutableStateOf(false) }
                FilledTonalButton(
                    // v1.4.1: confirmación antes de borrar, por si se pulsa
                    // Limpiar queriendo Exportar y se pierde todo
                    onClick = { showClearDiagConfirm = true },
                    modifier = Modifier.weight(1f).fillMaxHeight()
                ) {
                    Text(
                        "🧹 " + stringResource(R.string.settings_diagnostics_clear),
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center
                    )
                }
                if (showClearDiagConfirm) {
                    AlertDialog(
                        onDismissRequest = { showClearDiagConfirm = false },
                        title = { Text(stringResource(R.string.settings_diagnostics_clear_confirm_title)) },
                        text = { Text(stringResource(R.string.settings_diagnostics_clear_confirm_msg)) },
                        confirmButton = {
                            TextButton(onClick = {
                                showClearDiagConfirm = false
                                com.antiv.app.CrashReporter.clear()
                                diagText = com.antiv.app.CrashReporter.read()
                            }) {
                                Text("🧹 " + stringResource(R.string.settings_diagnostics_clear_confirm_action))
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showClearDiagConfirm = false }) {
                                Text("❌ " + stringResource(R.string.common_cancel))
                            }
                        }
                    )
                }
            }
            diagMsg?.let {
                Text(
                    stringResource(it),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // ---- Acerca de ------------------------------------------------------
        // v1.4.3 (TV): la tarjeta entera es enfocable (sin acción) para que
        // el D-pad pueda bajar hasta ella y el scroll la muestre completa;
        // antes no había ningún elemento enfocable y era inalcanzable
        val aboutInteraction = remember { MutableInteractionSource() }
        val aboutFocused by aboutInteraction.collectIsFocusedAsState()
        SectionCard(
            title = "ℹ️ " + stringResource(R.string.settings_section_about),
            modifier = Modifier
                .border(
                    width = if (aboutFocused) 2.dp else 0.dp,
                    color = if (aboutFocused) MaterialTheme.colorScheme.primary else Color.Transparent,
                    shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp)
                )
                .focusable(interactionSource = aboutInteraction)
        ) {
            Text(
                stringResource(R.string.settings_version_fmt, versionName),
                style = MaterialTheme.typography.bodyMedium
            )
            Text(
                stringResource(R.string.settings_about_body),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

/**
 * Sección "Lista blanca" (v1.2.3): apps y archivos que el usuario ha marcado
 * como de confianza desde el Historial. Sus hashes SHA-256 se omiten en los
 * escaneos (manual, compartido, programado y en tiempo real).
 */
@Composable
private fun WhitelistSection() {
    val scope = rememberCoroutineScope()
    val entries by ServiceLocator.historyRepository.allowlistEntries()
        .collectAsStateWithLifecycle(initialValue = emptyList())

    SectionCard(title = "📋 " + stringResource(R.string.settings_whitelist_title)) {
        Text(
            stringResource(R.string.settings_whitelist_desc),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (entries.isEmpty()) {
            Text(
                stringResource(R.string.settings_whitelist_empty),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            entries.forEach { entry ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            if (entry.packageName.isNullOrBlank() || entry.packageName == "share") {
                                stringResource(R.string.settings_whitelist_hash_fmt, entry.sha256.take(20))
                            } else {
                                entry.packageName
                            },
                            style = MaterialTheme.typography.titleSmall
                        )
                        Text(
                            Formatters.dateTime(entry.addedAt),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    TextButton(onClick = {
                        scope.launch { ServiceLocator.historyRepository.untrust(entry.sha256) }
                    }) {
                        Text("🗑️ " + stringResource(R.string.settings_whitelist_remove))
                    }
                }
            }
        }
    }
}

/** Fila de selección numérica (desplegable) para la retención del historial. */
@Composable
private fun HistoryLimitRow(label: String, current: Int, options: List<Int>, onSelect: (Int) -> Unit) {
    var showMenu by remember { mutableStateOf(false) }
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
        Box {
            FilledTonalButton(onClick = { showMenu = true }) {
                Text(
                    if (current <= 0) stringResource(R.string.history_unlimited)
                    else current.toString()
                )
                Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
            }
            DropdownMenu(expanded = showMenu, onDismissRequest = { showMenu = false }) {
                options.forEach { value ->
                    DropdownMenuItem(
                        text = {
                            Text(
                                if (value <= 0) stringResource(R.string.history_unlimited)
                                else value.toString()
                            )
                        },
                        onClick = {
                            showMenu = false
                            onSelect(value)
                        }
                    )
                }
            }
        }
    }
}

/**
 * Sección "Protección de URLs": VPN local que filtra el DNS del dispositivo
 * y bloquea por defecto los dominios de las listas (small.oisd.nl por
 * defecto, opcionalmente nsfw-small.oisd.nl para pornografia, y filtros
 * personalizados que el usuario puede añadir o quitar). La activación pide
 * el consentimiento del sistema para VPN una sola vez.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun UrlFilterSection(
    settings: AppSettings,
    repo: SettingsRepository,
    scope: CoroutineScope
) {
    val context = LocalContext.current
    val filterStats by ServiceLocator.urlFilterRepository.stats.collectAsStateWithLifecycle()

    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        if (VpnService.prepare(context) == null) {
            context.startForegroundService(Intent(context, UrlFilterVpnService::class.java))
        } else {
            // El usuario canceló el diálogo del sistema: revertimos el ajuste
            scope.launch { repo.setUrlFilterEnabled(false) }
        }
    }

    var waitingShizuku by remember { mutableStateOf(false) }
    var waitingDhizuku by remember { mutableStateOf(false) }

    // Resultado del permiso de Shizuku (mismo patrón que ScanScreen)
    DisposableEffect(Unit) {
        val listener = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
            if (requestCode == REQUEST_SHIZUKU_URLFILTER) {
                waitingShizuku = false
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    context.startForegroundService(Intent(context, UrlFilterVpnService::class.java))
                }
            }
        }
        Shizuku.addRequestPermissionResultListener(listener)
        onDispose { Shizuku.removeRequestPermissionResultListener(listener) }
    }

    // Arranque según el modo seleccionado: VPN pide el consentimiento del
    // sistema; shell (root/Shizuku/Dhizuku) comprueba y pide permiso antes
    fun enableUrlFilter(mode: String) {
        when (mode) {
            "root" -> context.startForegroundService(
                Intent(context, UrlFilterVpnService::class.java)
            )
            "shizuku" -> {
                if (!PrivilegedAvailability.shizukuBinderPresent()) {
                    ServiceLocator.urlFilterRepository.setLastError(
                        context.getString(R.string.priv_unavailable_shizuku)
                    )
                } else if (PrivilegedAvailability.shizukuGranted()) {
                    context.startForegroundService(Intent(context, UrlFilterVpnService::class.java))
                } else {
                    waitingShizuku = true
                    PrivilegedAvailability.requestShizukuPermission(REQUEST_SHIZUKU_URLFILTER)
                }
            }
            "dhizuku" -> {
                if (PrivilegedAvailability.dhizukuGranted(context)) {
                    context.startForegroundService(Intent(context, UrlFilterVpnService::class.java))
                } else {
                    waitingDhizuku = true
                    PrivilegedAvailability.requestDhizukuPermission { granted ->
                        waitingDhizuku = false
                        if (granted) {
                            context.startForegroundService(Intent(context, UrlFilterVpnService::class.java))
                        }
                    }
                }
            }
            // v1.4.3: "auto" NO pide el consentimiento VPN por adelantado.
            // El servicio resuelve root y solo cae a VPN si no hay privilegio;
            // si entonces falta el consentimiento, lo avisa el propio servicio
            // (mismo arreglo que el cortafuegos: en Android TV el diálogo del
            // sistema puede no existir y el arranque moría sin probar root)
            "auto" -> context.startForegroundService(
                Intent(context, UrlFilterVpnService::class.java)
            )
            else -> {
                val prepare = VpnService.prepare(context)
                if (prepare != null) {
                    vpnLauncher.launch(prepare)
                } else {
                    context.startForegroundService(Intent(context, UrlFilterVpnService::class.java))
                }
            }
        }
    }

    SectionCard(title = "🔗 " + stringResource(R.string.settings_section_urlfilter)) {
        SwitchRow(
            title = stringResource(R.string.settings_url_filter_master),
            description = stringResource(R.string.settings_url_filter_master_desc),
            checked = settings.urlFilterEnabled,
            onChange = { enabled ->
                if (enabled) {
                    enableUrlFilter(settings.urlFilterMode)
                    scope.launch {
                        repo.setUrlFilterEnabled(true)
                        if (ServiceLocator.urlFilterRepository.isStale()) {
                            ServiceLocator.urlFilterRepository.refreshLists()
                        }
                    }
                } else {
                    scope.launch { repo.setUrlFilterEnabled(false) }
                    ServiceLocator.urlFilterRepository.setLastError(null)
                    context.startService(
                        Intent(context, UrlFilterVpnService::class.java)
                            .setAction(UrlFilterVpnService.ACTION_STOP)
                    )
                }
            }
        )
        // v1.4.1: diagnóstico (modo en uso, consultas DNS recibidas, dominios cargados)
        val urlDiag by ServiceLocator.urlFilterRepository.diag.collectAsStateWithLifecycle()
        if (settings.urlFilterEnabled) {
            Text(
                if (urlDiag.activeMode.isBlank()) {
                    stringResource(R.string.settings_url_diag_off)
                } else {
                    stringResource(
                        R.string.settings_url_diag_fmt,
                        urlDiag.activeMode, urlDiag.queries, urlDiag.loadedDomains
                    )
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        // v1.4.1: DNS privado de Android = el DNS cifrado del sistema se salta el filtro
        run {
            val pdCtx = LocalContext.current
            var pdTick by remember { mutableStateOf(0) }
            val pdLive = remember(pdTick, settings.urlFilterEnabled, urlDiag.queries) {
                com.antiv.app.service.PrivateDnsGuard.live(pdCtx)
            }
            if (settings.urlFilterEnabled && pdLive.mode == "hostname") {
                Text(
                    stringResource(R.string.settings_pdns_warn, pdLive.host.ifBlank { "?" }),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
                OutlinedButton(
                    onClick = {
                        com.antiv.app.service.PrivateDnsGuard.openSettingsIntents().any { i ->
                            runCatching { pdCtx.startActivity(i) }.isSuccess
                        }
                        pdTick++
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text(stringResource(R.string.settings_pdns_open)) }
            }
            // v1.4.1: ya no hay interruptor — el ajuste es automático siempre.
            // Aviso informativo para que el usuario entienda por qué la app
            // desactiva el DNS privado del sistema
            Text(
                stringResource(R.string.settings_pdns_always),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        // v1.2.7: el "Modo de funcionamiento" pasa JUSTO DEBAJO del
        // interruptor maestro ("Protección de URLs"), como pide el informe;
        // después van los filtros independientes (anuncios, pornografía)
        Text(
            stringResource(R.string.settings_url_filter_mode),
            style = MaterialTheme.typography.titleMedium
        )
        var showUrlModeMenu by remember { mutableStateOf(false) }
        // v1.2.6: "Automático" es la PRIMERA opción y el modo por defecto —
        // elige iptables por root si está disponible y si no la VPN local
        val urlModeOptions = listOf("auto", "vpn", "root", "shizuku", "dhizuku")
        Box {
            OutlinedButton(
                onClick = { showUrlModeMenu = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    stringResource(
                        when (settings.urlFilterMode) {
                            "auto" -> R.string.settings_url_filter_mode_auto
                            "root" -> R.string.settings_url_filter_mode_root
                            "shizuku" -> R.string.settings_url_filter_mode_shizuku
                            "dhizuku" -> R.string.settings_url_filter_mode_dhizuku
                            else -> R.string.settings_url_filter_mode_vpn
                        }
                    )
                )
                Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
            }
            DropdownMenu(
                expanded = showUrlModeMenu,
                onDismissRequest = { showUrlModeMenu = false }
            ) {
                urlModeOptions.forEach { mode ->
                    DropdownMenuItem(
                        text = {
                            Text(
                                stringResource(
                                    when (mode) {
                                        "auto" -> R.string.settings_url_filter_mode_auto
                                        "root" -> R.string.settings_url_filter_mode_root
                                        "shizuku" -> R.string.settings_url_filter_mode_shizuku
                                        "dhizuku" -> R.string.settings_url_filter_mode_dhizuku
                                        else -> R.string.settings_url_filter_mode_vpn
                                    }
                                )
                            )
                        },
                        onClick = {
                            showUrlModeMenu = false
                            scope.launch {
                                repo.setUrlFilterMode(mode)
                                ServiceLocator.urlFilterRepository.setLastError(null)
                                if (settings.urlFilterEnabled) {
                                    // Reinicia el servicio para aplicar el nuevo modo
                                    context.startService(
                                        Intent(context, UrlFilterVpnService::class.java)
                                            .setAction(UrlFilterVpnService.ACTION_STOP)
                                    )
                                    enableUrlFilter(mode)
                                }
                            }
                        }
                    )
                }
            }
        }
        if (settings.urlFilterMode !in listOf("vpn", "auto")) {
            Text(
                stringResource(R.string.settings_url_filter_mode_desc_shell),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (waitingShizuku) {
            Text(
                stringResource(R.string.priv_permission_request),
                style = MaterialTheme.typography.bodySmall
            )
        }
        if (waitingDhizuku) {
            Text(
                stringResource(R.string.priv_permission_dhizuku),
                style = MaterialTheme.typography.bodySmall
            )
        }
        // v1.2.7: TIPO de servidor DNS del upstream cifrado — DoH (HTTPS,
        // RFC 8484) o DoT (TLS directo, RFC 7766); debajo se personaliza el
        // servidor del tipo elegido
        Text(
            stringResource(R.string.settings_url_dns_type),
            style = MaterialTheme.typography.titleMedium
        )
        var showDnsTypeMenu by remember { mutableStateOf(false) }
        Box {
            OutlinedButton(
                onClick = { showDnsTypeMenu = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    stringResource(
                        when (settings.urlDnsServerType) {
                            "dot" -> R.string.settings_url_dns_dot
                            "system" -> R.string.settings_url_dns_system
                            "doh" -> R.string.settings_url_dns_doh
                            else -> R.string.settings_url_dns_system
                        }
                    )
                )
                Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
            }
            DropdownMenu(
                expanded = showDnsTypeMenu,
                onDismissRequest = { showDnsTypeMenu = false }
            ) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.settings_url_dns_system)) },
                    onClick = {
                        showDnsTypeMenu = false
                        scope.launch { repo.setUrlDnsServerType("system") }
                    }
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.settings_url_dns_doh)) },
                    onClick = {
                        showDnsTypeMenu = false
                        scope.launch { repo.setUrlDnsServerType("doh") }
                    }
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.settings_url_dns_dot)) },
                    onClick = {
                        showDnsTypeMenu = false
                        scope.launch { repo.setUrlDnsServerType("dot") }
                    }
                )
            }
        }

        // FIX v1.2.0: servidor DoH personalizado del upstream cifrado
        // (visible si el tipo elegido es DoH)
        if (settings.urlDnsServerType == "system") {
            Text(
                stringResource(R.string.settings_url_dns_system_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (settings.urlDnsServerType == "doh") {
        Text(
            stringResource(R.string.settings_url_doh),
            style = MaterialTheme.typography.titleMedium
        )
        Text(
            if (settings.urlDohEndpoint.isBlank()) {
                stringResource(R.string.settings_url_doh_empty)
            } else {
                settings.urlDohEndpoint
            },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        var showDohDialog by remember { mutableStateOf(false) }
        OutlinedButton(
            onClick = { showDohDialog = true },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("✏️ " + stringResource(R.string.settings_url_doh_edit))
        }
        if (showDohDialog) {
            var dohValue by remember { mutableStateOf(settings.urlDohEndpoint) }
            var dohError by remember { mutableStateOf(false) }
            AlertDialog(
                onDismissRequest = { showDohDialog = false },
                title = { Text(stringResource(R.string.settings_url_doh)) },
                text = {
                    Column {
                        Text(
                            stringResource(R.string.settings_url_doh_desc),
                            style = MaterialTheme.typography.bodySmall
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = dohValue,
                            onValueChange = { dohValue = it; dohError = false },
                            isError = dohError,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().tvTextFieldEscape()
                        )
                        if (dohError) {
                            Text(
                                stringResource(R.string.settings_url_doh_err),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = {
                        val trimmed = dohValue.trim()
                        if (trimmed.isBlank() || trimmed.startsWith("https://")) {
                            scope.launch { repo.setUrlDohEndpoint(trimmed) }
                            showDohDialog = false
                        } else {
                            dohError = true
                        }
                    }) { Text("✅ " + stringResource(R.string.common_ok)) }
                },
                dismissButton = {
                    TextButton(onClick = { showDohDialog = false }) {
                        Text("❌ " + stringResource(R.string.common_cancel))
                    }
                }
            )
        }
        }

        // v1.2.7: servidor DoT personalizado (DNS over TLS) cuando el tipo
        // elegido en el desplegable es DoT
        if (settings.urlDnsServerType == "dot") {
            Text(
                stringResource(R.string.settings_url_dot),
                style = MaterialTheme.typography.titleMedium
            )
            Text(
                if (settings.urlDotEndpoint.isBlank()) {
                    stringResource(R.string.settings_url_dot_empty)
                } else {
                    settings.urlDotEndpoint
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            var showDotDialog by remember { mutableStateOf(false) }
            OutlinedButton(
                onClick = { showDotDialog = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("✏️ " + stringResource(R.string.settings_url_doh_edit))
            }
            if (showDotDialog) {
                var dotValue by remember { mutableStateOf(settings.urlDotEndpoint) }
                var dotError by remember { mutableStateOf(false) }
                AlertDialog(
                    onDismissRequest = { showDotDialog = false },
                    title = { Text(stringResource(R.string.settings_url_dot)) },
                    text = {
                        Column {
                            Text(
                                stringResource(R.string.settings_url_dot_desc),
                                style = MaterialTheme.typography.bodySmall
                            )
                            Spacer(Modifier.height(8.dp))
                            OutlinedTextField(
                                value = dotValue,
                                onValueChange = { dotValue = it; dotError = false },
                                isError = dotError,
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth().tvTextFieldEscape()
                            )
                            if (dotError) {
                                Text(
                                    stringResource(R.string.settings_url_dot_err),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            val trimmed = dotValue.trim()
                            // host o host:puerto (1-65535); sin puerto → 853
                            val idx = trimmed.lastIndexOf(':')
                            val port = if (idx > 0) trimmed.substring(idx + 1).toIntOrNull() else null
                            val host = if (idx > 0) trimmed.substring(0, idx) else trimmed
                            if (trimmed.isBlank() || (host.isNotBlank() && (port == null || port in 1..65535))) {
                                scope.launch { repo.setUrlDotEndpoint(trimmed) }
                                showDotDialog = false
                            } else {
                                dotError = true
                            }
                        }) { Text("✅ " + stringResource(R.string.common_ok)) }
                    },
                    dismissButton = {
                        TextButton(onClick = { showDotDialog = false }) {
                            Text("❌ " + stringResource(R.string.common_cancel))
                        }
                    }
                )
            }
        }

    }
}

/** Código de petición del permiso de Shizuku para la Protección de URL. */
private const val REQUEST_SHIZUKU_URLFILTER = 99
