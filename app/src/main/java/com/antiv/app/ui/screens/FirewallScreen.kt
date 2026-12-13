package com.antiv.app.ui.screens

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import com.antiv.app.ui.nav.tvTrackFocus
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.firewall.FirewallRepository
import com.antiv.app.data.settings.AppSettings
import com.antiv.app.service.FirewallVpnService
import com.antiv.app.ui.components.SectionCard
import com.antiv.app.ui.components.SwitchRow
import com.antiv.app.ui.components.rememberFirewallEnable
import com.antiv.app.ui.icons.FilterList
import com.antiv.app.ui.icons.Bluetooth
import com.antiv.app.ui.icons.Dns
import com.antiv.app.ui.icons.Home
import com.antiv.app.ui.icons.LocationOn
import com.antiv.app.ui.icons.SignalCellular
import com.antiv.app.ui.icons.Wifi
import com.antiv.app.util.Formatters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Pestaña "Cortafuegos" (v1.2.0): bloqueo de red por app en Wi-Fi y datos
 * móviles (roaming incluido) con las dos políticas globales de la tarjeta
 * principal, listas por tipo de app y — en los modos privilegiados
 * (root/Shizuku/Dhizuku) — acciones sobre paquetes (forzar detención,
 * deshabilitar/habilitar, desinstalar) y portal cautivo. Los ajustes del
 * cortafuegos (método, políticas, pantalla apagada, LAN, arranque) viven
 * desde la v1.2.2 en Configuración → Cortafuegos.
 */
private object FwIconCache {
    private val cache = object : android.util.LruCache<String, androidx.compose.ui.graphics.ImageBitmap>(400) {}
    fun get(pkg: String): androidx.compose.ui.graphics.ImageBitmap? = cache.get(pkg)
    fun put(pkg: String, img: androidx.compose.ui.graphics.ImageBitmap) { cache.put(pkg, img) }
}

/** v1.3.10: icono real de la app (fallback: inicial sobre un círculo gris). */
@Composable
private fun AppIcon(pkg: String, label: String, size: Dp) {
    val context = LocalContext.current
    // v1.4.1: el icono se decodifica FUERA del hilo principal y se cachea en
    // memoria (antes se pintaba en cada tarjeta durante la composición)
    val imageState = androidx.compose.runtime.produceState<androidx.compose.ui.graphics.ImageBitmap?>(
        initialValue = FwIconCache.get(pkg), pkg
    ) {
        // v1.4.2: al FILTRAR, Compose reusa el hueco y produceState NO
        // reinicia el valor (se quedaba el icono de la app anterior). Se
        // asigna siempre el del paquete actual
        value = FwIconCache.get(pkg) ?: withContext(Dispatchers.IO) {
            runCatching {
                    val d = context.packageManager.getApplicationIcon(pkg)
                    val w = d.intrinsicWidth.takeIf { it > 0 } ?: 48
                    val h = d.intrinsicHeight.takeIf { it > 0 } ?: 48
                    val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
                    val canvas = Canvas(bmp)
                    d.setBounds(0, 0, w, h)
                    d.draw(canvas)
                    bmp.asImageBitmap().also { FwIconCache.put(pkg, it) }
                }.getOrNull()
        }
    }
    val image = imageState.value
    if (image != null) {
        Image(
            bitmap = image,
            contentDescription = label,
            modifier = Modifier.size(size)
        )
    } else {
        Box(
            modifier = Modifier
                .size(size)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.surfaceVariant),
            contentAlignment = Alignment.Center
        ) {
            Text(
                label.take(1).uppercase(),
                style = MaterialTheme.typography.titleMedium
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FirewallScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val settings by ServiceLocator.settingsRepository.settings
        .collectAsStateWithLifecycle(initialValue = AppSettings())
    val fwState by ServiceLocator.firewallRepository.state.collectAsStateWithLifecycle()
    val serverAvailable = if (fwState.running) fwState.backend == "iptables"
    else com.antiv.app.data.firewall.FirewallRepository.serverCapableMode(settings.firewallMode, settings.firewallTechnique)
    // v1.4.1: métodos por políticas (connmgr = toda la red, npm = solo datos
    // móviles): no hay Wi-Fi y datos por separado → un único control
    val policyTech = com.antiv.app.data.firewall.FirewallRepository.policyTechnique(
        settings.firewallMode, settings.firewallTechnique, fwState.running, fwState.backend
    )
    val rules by ServiceLocator.firewallRepository.rulesFlow.collectAsStateWithLifecycle()

    // v1.3.37: «Acceso Bluetooth» necesita Android 12+ (BLUETOOTH_CONNECT) y
    // un método privilegiado que ejecute pm grant/revoke. Si no se cumple, la
    // fila, su separador y el grupo del filtro se OCULTAN (voz 12:54)
    var btAvailable by remember { mutableStateOf(false) }
    var gpsAvailable by remember { mutableStateOf(false) }
    LaunchedEffect(settings.firewallMode, fwState.running, fwState.provider) {
        val priv = withContext(Dispatchers.IO) {
            if (fwState.running) fwState.provider.isNotBlank()
            else settings.firewallMode != "vpn" && runCatching {
                ServiceLocator.firewallRepository.shellAvailableBlocking(settings.firewallMode)
            }.getOrDefault(false)
        }
        btAvailable = priv && android.os.Build.VERSION.SDK_INT >= 31
        // la ubicación es un permiso por app desde Android 6: solo privilegio
        gpsAvailable = priv
    }
    // v1.3.37: los interruptores de Ajustes muestran/ocultan fila y filtro
    val btRowVisible = btAvailable && settings.firewallBtPick
    val locRowVisible = gpsAvailable && settings.firewallLocPick
    // v1.3.41 (voz 13:47): lo que este oculto por su interruptor de Ajustes
    // tampoco sale en filtros ni lotes (Bluetooth, Ubicación y los demás)
    val lanVisible = settings.firewallLanPick
    val srvVisible = settings.firewallServerControl && serverAvailable
    // v1.3.39 (voz 13:24, corrige la de 13:23): TODOS los chips de acceso
    // (datos, Wi-Fi, red local, servidor, Bluetooth, ubicación) SIN color
    // de relleno en NINGÚN estado — selected = false siempre y solo cambia
    // el icono. Si más adelante quiere el verde claro, se retoca.

    // v1.4.1: la lista sale de la caché en memoria al instante (2.ª entrada) y
    // se refresca en segundo plano; la pantalla se abre sin esperar
    var apps by remember {
        mutableStateOf<List<FirewallRepository.AppEntry>>(
            ServiceLocator.firewallRepository.cachedApps() ?: emptyList()
        )
    }
    var appsLoading by remember { mutableStateOf(ServiceLocator.firewallRepository.cachedApps() == null) }
    // v1.4.2: al abrir el cortafuegos APAGADO se limpian reglas ANTIV_* huerfanas
    LaunchedEffect(Unit) {
        com.antiv.app.service.FirewallOrphanCleaner.cleanIfFirewallOff(context.applicationContext, allowRootProbe = true)
    }
    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            ServiceLocator.firewallRepository.installedApps()
        }
        appsLoading = false
    }
    // v1.4.1: las tarjetas se componen por tandas (antes TODAS a la vez, con
    // cientos de apps bloqueaba el hilo principal al entrar)
    var shownCount by remember { mutableStateOf(12) }

    var search by remember { mutableStateOf("") }
    // v1.3.35: dialogo de filtros + acciones en lote (maqueta v3 aprobada)
    var showFilterDialog by remember { mutableStateOf(false) }
    // filtros de estado combinables: "all" | "active" | "blocked"
    var fData by remember { mutableStateOf("all") }
    var fWifi by remember { mutableStateOf("all") }
    var fLan by remember { mutableStateOf("all") }
    var fServer by remember { mutableStateOf("all") }
    var fBt by remember { mutableStateOf("all") }
    var fLoc by remember { mutableStateOf("all") }
    // TV (D-pad): foco inicial en el primer chip del dialogo
    val dlgFirstFocus = remember { FocusRequester() }
    LaunchedEffect(showFilterDialog) {
        if (showFilterDialog) {
            kotlinx.coroutines.delay(250)
            runCatching { dlgFirstFocus.requestFocus() }
        }
    }
    // v1.2.1: el filtro por defecto de la lista de apps es «Usuario»
    var fwFilter by remember { mutableStateOf("user") }
    var selectedApp by remember { mutableStateOf<FirewallRepository.AppEntry?>(null) }
    var actionResult by remember { mutableStateOf("") }

    // v1.2.2: la lógica de arranque vive en ui/components (compartida con
    // Ajustes → Cortafuegos)
    val (_, enableFirewall) = rememberFirewallEnable()

    // v1.4.5: el interruptor dice lo GUARDADO, no si el motor esta vivo. En la
    // tele el sistema puede matar el servicio: quedaba el interruptor en ON y
    // la pantalla vacia. Al entrar, si esta encendido y no corre, se intenta
    // arrancar UNA vez (sin bucles).
    var autoStartTried by remember { mutableStateOf(false) }
    LaunchedEffect(settings.firewallEnabled, fwState.running) {
        if (settings.firewallEnabled && !fwState.running && !autoStartTried) {
            autoStartTried = true
            kotlinx.coroutines.delay(700)
            if (!ServiceLocator.firewallRepository.state.value.running) {
                enableFirewall(settings.firewallMode)
            }
        }
    }

    /** Guarda el cambio de regla y reaplica en caliente si está corriendo. */
    fun setRule(
        entry: FirewallRepository.AppEntry,
        wifi: Boolean?,
        mobile: Boolean?,
        inbound: Boolean? = null,
        outbound: Boolean? = null,
        bypass: Boolean? = null,
        server: Boolean? = null,
        lan: Boolean? = null,
        btDenied: Boolean? = null,
        locDenied: Boolean? = null
    ) {
        scope.launch {
            val current = rules[entry.uid] ?: entry.toRule(false, false)
            val updated = current.copy(
                wifiBlocked = wifi ?: current.wifiBlocked,
                mobileBlocked = mobile ?: current.mobileBlocked,
                inboundBlocked = inbound ?: current.inboundBlocked,
                outboundBlocked = outbound ?: current.outboundBlocked,
                bypass = bypass ?: current.bypass,
                server = server ?: current.server,
                lan = lan ?: current.lan,
                btDenied = btDenied ?: current.btDenied,
                locDenied = locDenied ?: current.locDenied
            )
            ServiceLocator.firewallRepository.updateRule(updated)
            if (ServiceLocator.firewallRepository.state.value.running) {
                // v1.4.5: reponer reglas va a un servicio que YA esta en primer
                // plano: startService basta y evita la obligacion de volver a
                // llamar a startForeground en 5 s (una de las formas de que la
                // app se cerrara de golpe al tocar un permiso). Si falla, se
                // registra y la app sigue.
                runCatching {
                    context.startService(
                        Intent(context, FirewallVpnService::class.java)
                            .setAction(FirewallVpnService.ACTION_REAPPLY)
                    )
                }.onFailure {
                    com.antiv.app.CrashReporter.log("reaplicar cortafuegos no arranco: " + it)
                }
            }
        }
    }

    val filtered = apps.filter { app ->
        val byType = when (fwFilter) {
            "user" -> !app.isSystem
            "system" -> app.isSystem
            "internet" -> app.hasInternet
            "disabled" -> !app.enabled
            else -> true
        }
        byType && (app.label.contains(search, true) || app.pkg.contains(search, true))
    }
    // v1.3.35: filtros de estado combinables (Datos/Wi-Fi/Red local/Servidor)
    val stateFiltered = filtered.filter { app ->
        val r = rules[app.uid]
        (fData == "all" || (fData == "blocked") == (r?.mobileBlocked == true)) &&
            (fWifi == "all" || (fWifi == "blocked") == (r?.wifiBlocked == true)) &&
            (!lanVisible || fLan == "all" || (fLan == "blocked") == (r?.lan != true)) &&
            (!srvVisible || fServer == "all" || (fServer == "blocked") == (r?.server != true)) &&
            (!btRowVisible || fBt == "all" ||
                (fBt == "blocked") == (r?.btDenied == true || !app.btGranted)) &&
            (!locRowVisible || fLoc == "all" ||
                (fLoc == "blocked") == (r?.locDenied == true || !app.locGranted))
    }
    val filtersActive = fwFilter != "user" || fData != "all" ||
        fWifi != "all" || (fLan != "all" && lanVisible) || (fServer != "all" && srvVisible) ||
        (fBt != "all" && btRowVisible) || (fLoc != "all" && locRowVisible)
    // v1.4.2: AntiV esta protegido — no cuenta en NINGUN lote (ni X ni N)
    val batchable = stateFiltered.filter { it.pkg != context.packageName }
    // v1.4.2: AntiV siempre AL FINAL de la lista, separado del resto
    // (con cualquier orden, filtro o busqueda activos)
    val othersCount = stateFiltered.count { it.pkg != context.packageName }
    val ordered = stateFiltered.sortedBy { it.pkg == context.packageName }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // v1.2.2: símbolo del escudo antes del texto del título
        SectionCard(title = "🛡️ " + stringResource(R.string.nav_firewall)) {
            SwitchRow(
                // v1.2.8: sin descripción (la pide el informe; los detalles
                // del backend se muestran debajo cuando está activo)
                title = stringResource(R.string.fw_master),
                description = stringResource(
                    when (policyTech) {
                        "connmgr" -> R.string.fw_master_short_connmgr
                        "npm" -> R.string.fw_master_short_npm
                        else -> R.string.fw_master_short
                    }
                ),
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
            if (fwState.running) {
                Text(
                    stringResource(
                        R.string.fw_backend_fmt,
                        // v1.3.3: nombres de los backends por políticas
                        when (fwState.backend) {
                            FirewallVpnService.BACKEND_VPN -> stringResource(R.string.fw_mode_vpn)
                            FirewallVpnService.BACKEND_CONNMGR -> stringResource(R.string.fw_mode_connmgr)
                            FirewallVpnService.BACKEND_NPM -> stringResource(R.string.fw_mode_npm)
                            else -> stringResource(R.string.fw_mode_iptables)
                        } + when (fwState.provider) {
                            "root" -> " · root"
                            "shizuku" -> " · Shizuku"
                            "dhizuku" -> " · Dhizuku"
                            else -> ""
                        },
                        fwState.blockedApps
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                // v1.4.1: aviso claro del alcance real de npm
                if (fwState.backend == FirewallVpnService.BACKEND_NPM) {
                    Text(
                        stringResource(R.string.fw_npm_note),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Text(
                    stringResource(
                        R.string.fw_stats_fmt,
                        Formatters.compactCount(fwState.droppedPackets)
                    ) + " · " +
                        Formatters.compactCount(fwState.droppedBytes),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            // v1.4.5: encendido en Ajustes pero el motor no corre (la tele mata
            // el servicio): se dice claro en vez de dejar la pantalla a medias
            if (!fwState.running && settings.firewallEnabled) {
                Text(
                    stringResource(R.string.fw_not_running),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            // v1.2.9: se elimina la advertencia "Si Android activa «Bloquear
            // conexiones sin VPN»…" de esta pantalla
            fwState.lastError?.let { message ->
                Text(
                    message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            // v1.3.9: aviso no fatal del bloqueo de entrantes por app
            fwState.inboundWarning?.let { message ->
                Text(
                    message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }

        // v1.2.2: la tarjeta "Ajustes del cortafuegos" se movió a
        // Configuración → Cortafuegos (SettingsFirewallScreen)

        // v1.3.7: el portal cautivo se gestiona ahora en Ajustes →
        // Cortafuegos (SettingsFirewallScreen)

        // v1.3.40 (voz 13:35): con el cortafuegos APAGADO se oculta toda la
        // tarjeta «Apps» (buscador, filtros y lista).
        // v1.4.5: se muestra con el INTERRUPTOR encendido, no solo con el motor
        // en marcha. Antes, si el sistema mataba el servicio, la tarjeta
        // desaparecia entera y la pantalla se quedaba vacia sin explicar nada.
        if (settings.firewallEnabled) SectionCard(title = "📱 " + stringResource(R.string.fw_apps)) {
            if (!fwState.running) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        stringResource(R.string.fw_not_running),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.weight(1f)
                    )
                    FilledTonalButton(onClick = { enableFirewall(settings.firewallMode) }) {
                        Text(stringResource(R.string.fw_retry_start))
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                // v1.4.5 (TV): buscador con el campo de TV, para que el mando
                // no se quede atrapado dentro (OK escribe, Arriba/Abajo o Atras salen)
                com.antiv.app.ui.components.TvSearchField(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = stringResource(R.string.fw_search_hint),
                    modifier = Modifier.weight(1f)
                )
                // v1.3.35: icono de filtro — abre el dialogo de filtros y
                // acciones en lote; punto verde cuando hay filtros activos
                IconButton(
                    onClick = { showFilterDialog = true },
                    modifier = Modifier.background(
                        MaterialTheme.colorScheme.secondaryContainer,
                        CircleShape
                    )
                ) {
                    Box {
                        Icon(
                            imageVector = Icons.Filled.FilterList,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        if (filtersActive) {
                            Box(
                                modifier = Modifier
                                    .align(Alignment.TopEnd)
                                    .offset(x = 4.dp, y = (-4).dp)
                                    .size(10.dp)
                                    .background(MaterialTheme.colorScheme.primary, CircleShape)
                            )
                        }
                    }
                }
            }
            // v1.3.35: chips compactos de los filtros activos + contador,
            // visibles al buscar o filtrar (maqueta v3 aprobada)
            if (filtersActive || search.isNotBlank()) {
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (fwFilter != "user") {
                        FilterChip(
                            selected = true,
                            onClick = { showFilterDialog = true },
                            label = {
                                Text(stringResource(when (fwFilter) {
                                    "system" -> R.string.fw_filter_system
                                    "internet" -> R.string.fw_filter_internet
                                    "disabled" -> R.string.fw_filter_disabled
                                    else -> R.string.fw_filter_all
                                }))
                            }
                        )
                    }
                    if (fWifi != "all") {
                        FilterChip(selected = true, onClick = { showFilterDialog = true }, label = {
                            Text(stringResource(R.string.fw_grp_wifi) + ": " + stringResource(if (fWifi == "active") R.string.fw_dlg_active else R.string.fw_dlg_blocked).replaceFirstChar { it.lowercase() })
                        })
                    }
                    if (fData != "all") {
                        FilterChip(selected = true, onClick = { showFilterDialog = true }, label = {
                            Text(stringResource(R.string.fw_grp_data) + ": " + stringResource(if (fData == "active") R.string.fw_dlg_active else R.string.fw_dlg_blocked).replaceFirstChar { it.lowercase() })
                        })
                    }
                    if (fLan != "all" && lanVisible) {
                        FilterChip(selected = true, onClick = { showFilterDialog = true }, label = {
                            Text(stringResource(R.string.fw_lan_card) + ": " + stringResource(if (fLan == "active") R.string.fw_dlg_active else R.string.fw_dlg_blocked).replaceFirstChar { it.lowercase() })
                        })
                    }
                    if (fServer != "all" && srvVisible) {
                        FilterChip(selected = true, onClick = { showFilterDialog = true }, label = {
                            Text(stringResource(R.string.fw_toggle_server) + ": " + stringResource(if (fServer == "active") R.string.fw_dlg_active else R.string.fw_dlg_blocked).replaceFirstChar { it.lowercase() })
                        })
                    }
                    if (fBt != "all" && btRowVisible) {
                        FilterChip(selected = true, onClick = { showFilterDialog = true }, label = {
                            Text(stringResource(R.string.fw_grp_bt) + ": " + stringResource(if (fBt == "active") R.string.fw_dlg_active else R.string.fw_dlg_blocked).replaceFirstChar { it.lowercase() })
                        })
                    }
                    if (fLoc != "all" && locRowVisible) {
                        FilterChip(selected = true, onClick = { showFilterDialog = true }, label = {
                            Text(stringResource(R.string.fw_grp_loc) + ": " + stringResource(if (fLoc == "active") R.string.fw_dlg_active else R.string.fw_dlg_blocked).replaceFirstChar { it.lowercase() })
                        })
                    }
                    if (filtersActive) {
                        FilterChip(
                            selected = false,
                            onClick = { fwFilter = "user"; fData = "all"; fWifi = "all"; fLan = "all"; fServer = "all"; fBt = "all"; fLoc = "all" },
                            label = { Text("\u2715", color = MaterialTheme.colorScheme.error) }
                        )
                    }
                }
                Text(
                    stringResource(
                        R.string.fw_dlg_showing,
                        stateFiltered.count { it.pkg != context.packageName },
                        filtered.count { it.pkg != context.packageName }
                    ),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = androidx.compose.ui.text.style.TextAlign.End
                )
            }

            // v1.3.35: dialogo de filtros + acciones en lote (maqueta v3)
            if (showFilterDialog) {
                Dialog(onDismissRequest = { showFilterDialog = false }) {
                    Surface(
                        shape = RoundedCornerShape(28.dp),
                        color = MaterialTheme.colorScheme.surface,
                        tonalElevation = 6.dp
                    ) {
                        Column(
                            modifier = Modifier
                                .verticalScroll(rememberScrollState())
                                .padding(horizontal = 20.dp, vertical = 16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                "🔽 " + stringResource(R.string.fw_dlg_filter_title),
                                style = MaterialTheme.typography.titleLarge
                            )
                            FilterChipGroup(
                                title = stringResource(R.string.fw_dlg_type),
                                options = listOf(
                                    "all" to stringResource(R.string.fw_filter_all),
                                    "user" to stringResource(R.string.fw_filter_user),
                                    "system" to stringResource(R.string.fw_filter_system),
                                    "internet" to stringResource(R.string.fw_filter_internet),
                                    "disabled" to stringResource(R.string.fw_filter_disabled)
                                ),
                                selected = fwFilter,
                                onSelect = { fwFilter = it },
                                firstRequester = dlgFirstFocus
                            )
                            val stateOpts = listOf(
                                "all" to stringResource(R.string.fw_dlg_all),
                                "active" to stringResource(R.string.fw_dlg_active),
                                "blocked" to stringResource(R.string.fw_dlg_blocked)
                            )
                            FilterChipGroup(title = stringResource(R.string.fw_grp_data), options = stateOpts, selected = fData, onSelect = { fData = it }, icon = Icons.Filled.SignalCellular)
                            FilterChipGroup(title = stringResource(R.string.fw_grp_wifi), options = stateOpts, selected = fWifi, onSelect = { fWifi = it }, icon = Icons.Filled.Wifi)
                            if (lanVisible) {
                                FilterChipGroup(title = stringResource(R.string.fw_lan_card), options = stateOpts, selected = fLan, onSelect = { fLan = it }, icon = Icons.Filled.Home)
                            }
                            if (srvVisible) {
                                FilterChipGroup(title = stringResource(R.string.fw_toggle_server), options = stateOpts, selected = fServer, onSelect = { fServer = it }, icon = Icons.Filled.Dns)
                            }
                            if (btRowVisible) {
                                FilterChipGroup(title = stringResource(R.string.fw_grp_bt), options = stateOpts, selected = fBt, onSelect = { fBt = it }, icon = Icons.Filled.Bluetooth)
                            }
                            if (locRowVisible) {
                                FilterChipGroup(title = stringResource(R.string.fw_grp_loc), options = stateOpts, selected = fLoc, onSelect = { fLoc = it }, icon = Icons.Filled.LocationOn)
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    stringResource(R.string.fw_dlg_combine),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.weight(1f)
                                )
                                TextButton(onClick = {
                                    fwFilter = "user"; fData = "all"; fWifi = "all"; fLan = "all"; fServer = "all"; fBt = "all"; fLoc = "all"
                                }) { Text(stringResource(R.string.fw_dlg_clear)) }
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Text(
                                "🚫 " + stringResource(R.string.fw_dlg_batch_title),
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                stringResource(R.string.fw_dlg_batch_sub, batchable.size),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )

                            // v1.2.8: acciones por lotes con ALCANCE POR COLUMNA. Cada botón
                            // abre un menú (v1.3.10): "Bloquear/Desbloquear todo", "Solo
                            // Wi-Fi", "Solo datos", "Solo entrantes" y "Solo salientes".
                            // batchRules conservan las columnas que no cambian y descartan
                            // las reglas que quedan vacías (nada bloqueado = sin regla).
                            fun batchRules(
                                wifi: Boolean?,
                                mobile: Boolean?,
                                inbound: Boolean? = null,
                                outbound: Boolean? = null
                            ): List<FirewallRepository.AppRule> {
                                val snapshot = ServiceLocator.firewallRepository.rulesSnapshot()
                                // v1.4.2: AntiV esta protegido — los lotes nunca lo tocan
                                val vis = batchable.map { it.uid }.toSet()
                                return apps.mapNotNull { app ->
                                    val current = snapshot[app.uid] ?: app.toRule(false, false)
                                    val sc = app.uid in vis // v1.4.1: solo actúa sobre las apps visibles
                                    val w = (if (sc) wifi else null) ?: current.wifiBlocked
                                    val m = (if (sc) mobile else null) ?: current.mobileBlocked
                                    val i = (if (sc) inbound else null) ?: current.inboundBlocked
                                    val o = (if (sc) outbound else null) ?: current.outboundBlocked
                                    // v1.3.12: la EXCLUSIÓN (bypass) se conserva — una app
                                    // solo excluida no se pierde con las acciones por lotes
                                    if (w || m || i || o || current.bypass || current.server || current.lan || current.btDenied || current.locDenied) {
                                        app.toRule(w, m).copy(
                                            inboundBlocked = i, outboundBlocked = o,
                                            bypass = current.bypass, server = current.server,
                                            lan = current.lan, btDenied = current.btDenied,
                                            locDenied = current.locDenied
                                        )
                                    } else null
                                }
                            }
                            fun applyBatch(rules: List<FirewallRepository.AppRule>) {
                                scope.launch {
                                    ServiceLocator.firewallRepository.replaceRules(rules)
                                    if (ServiceLocator.firewallRepository.state.value.running) {
                                        context.startForegroundService(
                                            Intent(context, FirewallVpnService::class.java)
                                                .setAction(FirewallVpnService.ACTION_REAPPLY)
                                        )
                                    }
                                }
                            }
                            // v1.4.1: dos filas con título; recuentos sobre las apps visibles.
                            // «Bloqueada» = Wi-Fi Y datos; las parciales no cuentan en Bloquear/Desbloquear todo.
                            val nVis = batchable.size
                            val cBoth = batchable.count { rules[it.uid]?.wifiBlocked == true && rules[it.uid]?.mobileBlocked == true }
                            val cNone = batchable.count { rules[it.uid]?.wifiBlocked != true && rules[it.uid]?.mobileBlocked != true }
                            val cWifi = batchable.count { rules[it.uid]?.wifiBlocked == true }
                            val cData = batchable.count { rules[it.uid]?.mobileBlocked == true }
                            if (policyTech != null) {
                                // Modos connmgr/npm: Wi-Fi y datos no se separan
                                Text(
                                    "🌐 " + stringResource(R.string.fw_batch_title_net),
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                                ) {
                                    val net = policyTech == "connmgr"
                                    FilledTonalButton(
                                        onClick = { applyBatch(batchRules(if (net) true else null, true)) },
                                        modifier = Modifier.weight(1f).fillMaxHeight()
                                    ) { Text("🚫 " + stringResource(R.string.fw_batch_block) + "\n($cBoth/$nVis)", textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
                                    FilledTonalButton(
                                        onClick = { applyBatch(batchRules(if (net) false else null, false)) },
                                        modifier = Modifier.weight(1f).fillMaxHeight()
                                    ) { Text("✅ " + stringResource(R.string.fw_batch_allow) + "\n($cNone/$nVis)", textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
                                }
                            } else {
                                // v1.3.35: «Internet (Wi-Fi y datos)» separado en dos
                                // secciones (Wi-Fi y Datos), cada una con la misma forma
                                // que «Red local»: fila ancha Permitir / Bloquear
Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        Icons.Filled.Wifi,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        stringResource(R.string.fw_grp_wifi),
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                if (batchable.isNotEmpty()) {
                                    val wifiBlockedN = cWifi
                                    val wifiAllowedN = nVis - wifiBlockedN
                                    val wifiAllBlocked = wifiBlockedN == nVis
                                    if (wifiBlockedN > 0 && !wifiAllBlocked) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                                        ) {
                                            FilledTonalButton(
                                                onClick = { applyBatch(batchRules(false, null)) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_allow_fmt, wifiAllowedN, nVis), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                            FilledTonalButton(
                                                onClick = { applyBatch(batchRules(true, null)) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_deny_fmt, wifiBlockedN, nVis), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                        }
                                    } else {
                                        FilledTonalButton(
                                            onClick = { applyBatch(batchRules(if (wifiAllBlocked) false else true, null)) },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                stringResource(
                                                    if (wifiAllBlocked) R.string.fw_lan_all_allow_fmt else R.string.fw_lan_all_deny_fmt,
                                                    wifiAllowedN, nVis
                                                ),
                                                modifier = Modifier.fillMaxWidth(),
                                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                            )
                                        }
                                    }
                                }
Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        Icons.Filled.SignalCellular,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        stringResource(R.string.fw_grp_data),
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                if (batchable.isNotEmpty()) {
                                    val dataBlockedN = cData
                                    val dataAllowedN = nVis - dataBlockedN
                                    val dataAllBlocked = dataBlockedN == nVis
                                    if (dataBlockedN > 0 && !dataAllBlocked) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                                        ) {
                                            FilledTonalButton(
                                                onClick = { applyBatch(batchRules(null, false)) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_allow_fmt, dataAllowedN, nVis), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                            FilledTonalButton(
                                                onClick = { applyBatch(batchRules(null, true)) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_deny_fmt, dataBlockedN, nVis), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                        }
                                    } else {
                                        FilledTonalButton(
                                            onClick = { applyBatch(batchRules(null, if (dataAllBlocked) false else true)) },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                stringResource(
                                                    if (dataAllBlocked) R.string.fw_lan_all_allow_fmt else R.string.fw_lan_all_deny_fmt,
                                                    dataAllowedN, nVis
                                                ),
                                                modifier = Modifier.fillMaxWidth(),
                                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                            )
                                        }
                                    }
                                }
                            }
                            // v1.4.2: seccion «Red local» — su propio encabezado, boton por
                            // lotes y chips por app; todo oculto con el interruptor apagado
                            if (settings.firewallLanPick && batchable.isNotEmpty()) Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    Icons.Filled.Home,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    stringResource(R.string.fw_batch_title_local),
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            // v1.4.2: «Red local» por lotes — permitir/denegar ACCESO a la LAN
                            // a TODAS las apps visibles (lista blanca; gris + aviso sin iptables)
                            if (settings.firewallLanPick && batchable.isNotEmpty()) {
                                val lanAllowed = batchable.count { rules[it.uid]?.lan == true }
                                val lanAll = lanAllowed == batchable.size
                                fun applyLan(target: Boolean) {
                                    if (!serverAvailable) {
                                        android.widget.Toast.makeText(
                                            context,
                                            context.getString(R.string.fw_lan_unavailable),
                                            android.widget.Toast.LENGTH_LONG
                                        ).show()
                                        return
                                    }
                                    val uids = batchable.map { it.uid }.toSet()
                                    val snapshot = ServiceLocator.firewallRepository.rulesSnapshot()
                                    val out = apps.mapNotNull { app ->
                                        val cur = snapshot[app.uid] ?: app.toRule(false, false)
                                        val ln = if (app.uid in uids) target else cur.lan
                                        if (cur.wifiBlocked || cur.mobileBlocked || cur.inboundBlocked ||
                                            cur.outboundBlocked || cur.bypass || cur.server || ln || cur.btDenied || cur.locDenied
                                        ) cur.copy(lan = ln) else null
                                    }
                                    applyBatch(out)
                                }
                                val lanMixed = lanAllowed > 0 && !lanAll
                                if (lanMixed) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        FilledTonalButton(
                                            onClick = { applyLan(true) },
                                            modifier = Modifier.weight(1f).fillMaxHeight()
                                                .alpha(if (serverAvailable) 1f else 0.4f)
                                        ) {
                                            Text(stringResource(R.string.fw_lan_half_allow_fmt, lanAllowed, batchable.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                        }
                                        FilledTonalButton(
                                            onClick = { applyLan(false) },
                                            modifier = Modifier.weight(1f).fillMaxHeight()
                                                .alpha(if (serverAvailable) 1f else 0.4f)
                                        ) {
                                            Text(stringResource(R.string.fw_lan_half_deny_fmt, lanAllowed, batchable.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                        }
                                    }
                                } else {
                                    FilledTonalButton(
                                        onClick = { applyLan(!lanAll) },
                                        modifier = Modifier.fillMaxWidth().alpha(if (serverAvailable) 1f else 0.4f)
                                    ) {
                                        Text(
                                            stringResource(
                                                if (lanAll) R.string.fw_lan_all_deny_fmt else R.string.fw_lan_all_allow_fmt,
                                                lanAllowed, batchable.size
                                            ),
                                            modifier = Modifier.fillMaxWidth(),
                                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                        )
                                    }
                                }
                            }
                            // v1.4.2: seccion «Servidor» aparte (conexiones entrantes), con
                            // sus textos propios para no confundirla con la de red local
                            if (settings.firewallServerControl && serverAvailable && batchable.isNotEmpty()) Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    Icons.Filled.Dns,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    stringResource(R.string.fw_batch_title_server),
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            // v1.4.1: permitir/denegar «Servidor» a TODAS las apps de la lista
                            // visible (respeta el filtro Usuario/Sistema/búsqueda). Un solo
                            // botón de ancho completo que alterna según el estado: si todas
                            // lo tienen permitido ofrece denegar; si no, ofrece permitir y
                            // muestra cuántas lo tienen (estado mixto). Solo con el interruptor
                            // general de Servidor encendido.
                            if (settings.firewallServerControl && serverAvailable && batchable.isNotEmpty()) {
                                val srvAllowed = batchable.count { rules[it.uid]?.server == true }
                                val srvAll = srvAllowed == batchable.size
                                fun applyServer(target: Boolean) {
                                    if (!serverAvailable) {
                                        android.widget.Toast.makeText(
                                            context,
                                            context.getString(R.string.fw_server_unavailable),
                                            android.widget.Toast.LENGTH_LONG
                                        ).show()
                                        return
                                    }
                                    val uids = batchable.map { it.uid }.toSet()
                                    val snapshot = ServiceLocator.firewallRepository.rulesSnapshot()
                                    val out = apps.mapNotNull { app ->
                                        val cur = snapshot[app.uid] ?: app.toRule(false, false)
                                        val srv = if (app.uid in uids) target else cur.server
                                        if (cur.wifiBlocked || cur.mobileBlocked || cur.inboundBlocked ||
                                            cur.outboundBlocked || cur.bypass || srv || cur.lan || cur.btDenied || cur.locDenied
                                        ) cur.copy(server = srv) else null
                                    }
                                    applyBatch(out)
                                }
                                val srvMixed = srvAllowed > 0 && !srvAll
                                if (srvMixed) {
                                    // Estado mixto: dos mitades de la misma altura
                                    Row(
                                        modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        FilledTonalButton(
                                            onClick = { applyServer(true) },
                                            modifier = Modifier.weight(1f).fillMaxHeight()
                                                .alpha(if (serverAvailable) 1f else 0.4f)
                                        ) {
                                            Text(stringResource(R.string.fw_srv_half_allow_fmt, srvAllowed, batchable.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                        }
                                        FilledTonalButton(
                                            onClick = { applyServer(false) },
                                            modifier = Modifier.weight(1f).fillMaxHeight()
                                                .alpha(if (serverAvailable) 1f else 0.4f)
                                        ) {
                                            Text(stringResource(R.string.fw_srv_half_deny_fmt, srvAllowed, batchable.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                        }
                                    }
                                } else {
                                    FilledTonalButton(
                                        onClick = { applyServer(!srvAll) },
                                        modifier = Modifier.fillMaxWidth().alpha(if (serverAvailable) 1f else 0.4f)
                                    ) {
                                        Text(
                                            stringResource(
                                                if (srvAll) R.string.fw_srv_all_deny_fmt else R.string.fw_srv_all_allow_fmt,
                                                srvAllowed, batchable.size
                                            ),
                                            modifier = Modifier.fillMaxWidth(),
                                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                        )
                                    }
                                }
                            }

                            // v1.3.39: acciones en lote de «Bluetooth» y «Ubicación»,
                            // mismo patrón que Red local/Servidor. Solo actúan sobre
                            // las apps visibles que DECLARAN el permiso; las que no lo
                            // declaran se saltan (su chip ya sale deshabilitado).
                            if (btRowVisible && batchable.isNotEmpty()) {
                                val btTargets = batchable.filter { it.btDeclared }
                                if (btTargets.isNotEmpty()) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            Icons.Filled.Bluetooth,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Text(
                                            stringResource(R.string.fw_bt_card),
                                            style = MaterialTheme.typography.labelLarge,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    val btAllowed = btTargets.count { rules[it.uid]?.btDenied != true && it.btGranted }
                                    val btAll = btAllowed == btTargets.size
                                    fun applyBt(allow: Boolean) {
                                        val deny = !allow
                                        scope.launch {
                                            val ok = mutableSetOf<String>()
                                            var firstErr: String? = null
                                            withContext(Dispatchers.IO) {
                                                btTargets.forEach { t ->
                                                    val err = ServiceLocator.firewallRepository.shellActionBlocking(
                                                        settings.firewallMode,
                                                        if (deny) "bt_revoke" else "bt_grant",
                                                        t.pkg
                                                    )
                                                    if (err == null) ok.add(t.pkg) else if (firstErr == null) firstErr = err
                                                }
                                            }
                                            if (ok.isNotEmpty()) {
                                                apps = apps.map { if (it.pkg in ok) it.copy(btGranted = !deny) else it }
                                                val uids = btTargets.filter { it.pkg in ok }.map { it.uid }.toSet()
                                                val snapshot = ServiceLocator.firewallRepository.rulesSnapshot()
                                                val out = apps.mapNotNull { a ->
                                                    val cur = snapshot[a.uid] ?: a.toRule(false, false)
                                                    val bt = if (a.uid in uids) deny else cur.btDenied
                                                    if (cur.wifiBlocked || cur.mobileBlocked || cur.inboundBlocked ||
                                                        cur.outboundBlocked || cur.bypass || cur.server || cur.lan || bt || cur.locDenied
                                                    ) cur.copy(btDenied = bt) else null
                                                }
                                                applyBatch(out)
                                            }
                                            if (firstErr != null) {
                                                android.widget.Toast.makeText(
                                                    context, firstErr, android.widget.Toast.LENGTH_LONG
                                                ).show()
                                            }
                                        }
                                    }
                                    if (btAllowed > 0 && !btAll) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                                        ) {
                                            FilledTonalButton(
                                                onClick = { applyBt(true) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_allow_fmt, btAllowed, btTargets.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                            FilledTonalButton(
                                                onClick = { applyBt(false) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_deny_fmt, btTargets.size - btAllowed, btTargets.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                        }
                                    } else {
                                        FilledTonalButton(
                                            onClick = { applyBt(!btAll) },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                stringResource(
                                                    if (btAll) R.string.fw_lan_all_deny_fmt else R.string.fw_lan_all_allow_fmt,
                                                    btAllowed, btTargets.size
                                                ),
                                                modifier = Modifier.fillMaxWidth(),
                                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                            )
                                        }
                                    }
                                }
                            }
                            if (locRowVisible && batchable.isNotEmpty()) {
                                val locTargets = batchable.filter { it.locDeclared }
                                if (locTargets.isNotEmpty()) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            Icons.Filled.LocationOn,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Text(
                                            stringResource(R.string.fw_loc_card),
                                            style = MaterialTheme.typography.labelLarge,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    val locAllowed = locTargets.count { rules[it.uid]?.locDenied != true && it.locGranted }
                                    val locAll = locAllowed == locTargets.size
                                    fun applyLoc(allow: Boolean) {
                                        val deny = !allow
                                        scope.launch {
                                            val ok = mutableSetOf<String>()
                                            var firstErr: String? = null
                                            withContext(Dispatchers.IO) {
                                                locTargets.forEach { t ->
                                                    val err = ServiceLocator.firewallRepository.shellActionBlocking(
                                                        settings.firewallMode,
                                                        if (deny) "loc_revoke" else "loc_grant",
                                                        t.pkg
                                                    )
                                                    // como el chip por app: tras la orden
                                                    // se RELEE el estado real del sistema
                                                    val real = err == null && runCatching {
                                                        context.packageManager.checkPermission(
                                                            "android.permission.ACCESS_FINE_LOCATION", t.pkg
                                                        ) == android.content.pm.PackageManager.PERMISSION_GRANTED ||
                                                            context.packageManager.checkPermission(
                                                                "android.permission.ACCESS_COARSE_LOCATION", t.pkg
                                                            ) == android.content.pm.PackageManager.PERMISSION_GRANTED
                                                    }.getOrDefault(false)
                                                    if (err == null && real == !deny) ok.add(t.pkg)
                                                    else if (firstErr == null) firstErr = err
                                                        ?: context.getString(R.string.fw_err_no_privileges)
                                                }
                                            }
                                            if (ok.isNotEmpty()) {
                                                apps = apps.map { if (it.pkg in ok) it.copy(locGranted = !deny) else it }
                                                val uids = locTargets.filter { it.pkg in ok }.map { it.uid }.toSet()
                                                val snapshot = ServiceLocator.firewallRepository.rulesSnapshot()
                                                val out = apps.mapNotNull { a ->
                                                    val cur = snapshot[a.uid] ?: a.toRule(false, false)
                                                    val lc = if (a.uid in uids) deny else cur.locDenied
                                                    if (cur.wifiBlocked || cur.mobileBlocked || cur.inboundBlocked ||
                                                        cur.outboundBlocked || cur.bypass || cur.server || cur.lan || cur.btDenied || lc
                                                    ) cur.copy(locDenied = lc) else null
                                                }
                                                applyBatch(out)
                                            }
                                            if (firstErr != null) {
                                                android.widget.Toast.makeText(
                                                    context, firstErr, android.widget.Toast.LENGTH_LONG
                                                ).show()
                                            }
                                        }
                                    }
                                    if (locAllowed > 0 && !locAll) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                                        ) {
                                            FilledTonalButton(
                                                onClick = { applyLoc(true) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_allow_fmt, locAllowed, locTargets.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                            FilledTonalButton(
                                                onClick = { applyLoc(false) },
                                                modifier = Modifier.weight(1f).fillMaxHeight()
                                            ) {
                                                Text(stringResource(R.string.fw_lan_half_deny_fmt, locTargets.size - locAllowed, locTargets.size), modifier = Modifier.fillMaxWidth(), textAlign = androidx.compose.ui.text.style.TextAlign.Center)
                                            }
                                        }
                                    } else {
                                        FilledTonalButton(
                                            onClick = { applyLoc(!locAll) },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                stringResource(
                                                    if (locAll) R.string.fw_lan_all_deny_fmt else R.string.fw_lan_all_allow_fmt,
                                                    locAllowed, locTargets.size
                                                ),
                                                modifier = Modifier.fillMaxWidth(),
                                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                            )
                                        }
                                    }
                                }
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End
                            ) {
                                TextButton(onClick = { showFilterDialog = false }) {
                                    Text(stringResource(R.string.fw_dlg_close))
                                }
                            }
                        }
                    }
                }
            }
            Text(
                stringResource(R.string.fw_apply_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (stateFiltered.isEmpty()) {
                Text(
                    stringResource(R.string.fw_empty_list),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            // v1.3.13: cada app va en una TARJETA separada — borde redondeado
            // y fondo alterno (fila par más clara, impar más oscura) para
            // distinguir de un vistazo qué chips pertenecen a cada aplicación
            if (appsLoading || shownCount < stateFiltered.size) {
                androidx.compose.material3.LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            LaunchedEffect(stateFiltered.size, shownCount) {
                if (shownCount < stateFiltered.size) {
                    kotlinx.coroutines.delay(40)
                    shownCount += 16
                }
            }
            ordered.take(shownCount).forEachIndexed { index, app ->
                val rule = rules[app.uid]
                // v1.4.2: AntiV aparece protegido — chips fijos (Internet y
                // Red local permitidos, Servidor apagado) y sin efecto
                val isSelf = app.pkg == context.packageName
                if (isSelf) {
                    if (othersCount > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text(
                        "🛡️ " + stringResource(R.string.fw_self_protected),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                val cardShape = RoundedCornerShape(14.dp)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(cardShape)
                        .background(
                            MaterialTheme.colorScheme.surfaceVariant.copy(
                                alpha = if (index % 2 == 0) 0.35f else 0.12f
                            ),
                            cardShape
                        )
                        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, cardShape)
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    // v1.3.10: fila 1 — icono + nombre + paquete; tocar la
                    // fila abre las acciones privilegiadas de la app
                    // v1.4.3 (TV): la fila resalta al tener el foco del D-pad
                    // para que se vea qué app se abre con Enter/OK
                    val appRowInteraction = remember { MutableInteractionSource() }
                    val appRowFocused by appRowInteraction.collectIsFocusedAsState()
                    Row(
                        modifier = Modifier
                            .tvTrackFocus("app:" + app.pkg)
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(
                                if (appRowFocused) MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                                else Color.Transparent
                            )
                            .clickable(
                                interactionSource = appRowInteraction,
                                indication = LocalIndication.current
                            ) { selectedApp = app },
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        AppIcon(pkg = app.pkg, label = app.label, size = 44.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.label, style = MaterialTheme.typography.bodyMedium)
                            Text(
                                app.pkg,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    // v1.2.1: el emoji delante del texto indica el estado
                    // del bloqueo (🚫 bloqueada, ✅ permitida).
                    // v1.3.10: fila 2 — conexión Wi-Fi y conexión de datos
                    if (policyTech != null) {
                        // fila de ancho completo con el único control
                        val net = policyTech == "connmgr"
                        val on = if (net) (rule?.wifiBlocked == true || rule?.mobileBlocked == true)
                        else rule?.mobileBlocked == true
                        FilterChip(
                            modifier = Modifier.fillMaxWidth().alpha(if (isSelf) 0.4f else 1f),
                            selected = false,
                            onClick = {
                                if (!isSelf) {
                                    if (net) setRule(app, wifi = !on, mobile = !on)
                                    else setRule(app, wifi = null, mobile = !on)
                                }
                            },
                            label = {
                                Text(
                                    (if (on) "🚫 " else "✅ ") + stringResource(
                                        if (net) R.string.fw_toggle_network else R.string.fw_toggle_mobile
                                    ),
                                    modifier = Modifier.fillMaxWidth(),
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                )
                            }
                        )
                    } else
                    // v1.3.36: Wi-Fi y datos en DOS FILAS a todo el ancho
                    // (antes lado a lado, botones muy altos); datos primero
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        // v1.3.39: color NEUTRO en ambos estados (voz 13:21) —
                        // ya no se pone verde al bloquear; solo cambia el icono
                        FilterChip(
                            modifier = Modifier.fillMaxWidth().alpha(if (isSelf) 0.4f else 1f),
                            selected = false,
                            onClick = {
                                if (!isSelf) setRule(app, wifi = null, mobile = !(rule?.mobileBlocked ?: false))
                            },
                            label = {
                                // v1.4.5: ACTIVO = icono real de datos;
                                // bloqueado = icono de prohibido (como antes)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (rule?.mobileBlocked == true) {
                                        Text("🚫 ")
                                    } else {
                                        Icon(
                                            Icons.Filled.SignalCellular,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp)
                                        )
                                        Spacer(Modifier.width(6.dp))
                                    }
                                    Text(stringResource(R.string.fw_toggle_mobile))
                                }
                            }
                        )
                        FilterChip(
                            modifier = Modifier.fillMaxWidth().alpha(if (isSelf) 0.4f else 1f),
                            selected = false,
                            onClick = {
                                if (!isSelf) setRule(app, wifi = !(rule?.wifiBlocked ?: false), mobile = null)
                            },
                            label = {
                                // v1.4.5: ACTIVO = icono real de Wi-Fi;
                                // bloqueado = icono de prohibido (como antes)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (rule?.wifiBlocked == true) {
                                        Text("🚫 ")
                                    } else {
                                        Icon(
                                            Icons.Filled.Wifi,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp)
                                        )
                                        Spacer(Modifier.width(6.dp))
                                    }
                                    Text(stringResource(R.string.fw_toggle_wifi))
                                }
                            }
                        )
                    }
                    // v1.4.2: «Red local» — lista blanca de ACCESO a la LAN por
                    // app. Gris + aviso si el modo activo no usa iptables.
                    // Solo se muestra con el selector de red local ENCENDIDO.
                    // v1.3.36: separador sobre los permisos especiales (red
                    // local / servidor); solo si al menos uno esta visible
                    if (settings.firewallLanPick || (settings.firewallServerControl && serverAvailable)) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    if (settings.firewallLanPick) Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val lanOn = isSelf || rule?.lan == true
                        FilterChip(
                            selected = false,
                            modifier = Modifier.fillMaxWidth().alpha(if (serverAvailable && !isSelf) 1f else 0.4f),
                            onClick = {
                                if (isSelf) {
                                } else if (!serverAvailable) {
                                    android.widget.Toast.makeText(
                                        context,
                                        context.getString(R.string.fw_lan_unavailable),
                                        android.widget.Toast.LENGTH_LONG
                                    ).show()
                                } else {
                                    setRule(app, wifi = null, mobile = null, lan = !(rule?.lan ?: false))
                                }
                            },
                            label = {
                                // v1.3.35: permitida = icono real de red local;
                                // bloqueada = icono de prohibido (como wifi/datos)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (lanOn) {
                                        Icon(
                                            Icons.Filled.Home,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp)
                                        )
                                        Spacer(Modifier.width(6.dp))
                                    } else {
                                        Text("🚫 ")
                                    }
                                    Text(stringResource(if (lanOn) R.string.fw_lan_chip_on else R.string.fw_lan_chip_off))
                                }
                            }
                        )
                    }
                    // v1.4.0: «Servidor» — lista blanca de entrantes LAN por app.
                    // Gris + aviso si el modo activo no usa iptables.
                    // Solo se muestra con el interruptor general de Servidor ENCENDIDO.
                    if (settings.firewallServerControl && serverAvailable) Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val srvOn = !isSelf && rule?.server == true
                        FilterChip(
                            selected = false,
                            modifier = Modifier.fillMaxWidth().alpha(if (serverAvailable && !isSelf) 1f else 0.4f),
                            onClick = {
                                if (isSelf) {
                                } else if (!serverAvailable) {
                                    android.widget.Toast.makeText(
                                        context,
                                        context.getString(R.string.fw_server_unavailable),
                                        android.widget.Toast.LENGTH_LONG
                                    ).show()
                                } else {
                                    setRule(app, wifi = null, mobile = null, server = !(rule?.server ?: false))
                                }
                            },
                            label = {
                                // v1.3.35: permitida = icono real de servidor;
                                // bloqueada = icono de prohibido
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (srvOn) {
                                        Icon(
                                            Icons.Filled.Dns,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp)
                                        )
                                        Spacer(Modifier.width(6.dp))
                                    } else {
                                        Text("🚫 ")
                                    }
                                    Text(stringResource(if (srvOn) R.string.fw_local_on else R.string.fw_local_off))
                                }
                            }
                        )
                    }
                    // v1.3.37: «Acceso Bluetooth» — fila propia con su separador
                    // fino, debajo de Accesos de servidor (voz 12:54). El estado
                    // inicial es el permiso REAL del sistema (voz 12:55). Fila y
                    // separador ocultos si el dispositivo no lo soporta.
                    // La línea fina es COMPARTIDA por Bluetooth y Ubicación:
                    // se ve si al menos una de las dos filas esta visible
                    if (btRowVisible || locRowVisible) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    if (btRowVisible) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            // v1.3.38: app sin permiso Bluetooth declarado:
                            // chip bloqueado y DESHABILITADO (no pulsable)
                            val btOn = isSelf || (app.btDeclared && rule?.btDenied != true && app.btGranted)
                            val btInteractive = !isSelf && app.btDeclared
                            // v1.3.40 (foto 13:32): MISMO estilo que Datos/Wi-Fi —
                            // sin enabled=false (ese estilo sale más oscuro y sin
                            // borde); inactivo = atenuado al 40 % y clic sin efecto
                            FilterChip(
                                selected = false,
                                modifier = Modifier.fillMaxWidth().alpha(if (btInteractive) 1f else 0.4f),
                                onClick = {
                                    if (btInteractive) {
                                        val deny = btOn
                                        scope.launch {
                                            val err = withContext(Dispatchers.IO) {
                                                ServiceLocator.firewallRepository.shellActionBlocking(
                                                    settings.firewallMode,
                                                    if (deny) "bt_revoke" else "bt_grant",
                                                    app.pkg
                                                )
                                            }
                                            if (err == null) {
                                                apps = apps.map {
                                                    if (it.pkg == app.pkg) it.copy(btGranted = !deny) else it
                                                }
                                                setRule(app, wifi = null, mobile = null, btDenied = deny)
                                            } else {
                                                android.widget.Toast.makeText(
                                                    context, err, android.widget.Toast.LENGTH_LONG
                                                ).show()
                                            }
                                        }
                                    }
                                },
                                label = {
                                    // Permitido = icono real de Bluetooth;
                                    // denegado = icono de prohibido
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        if (btOn) {
                                            Icon(
                                                Icons.Filled.Bluetooth,
                                                contentDescription = null,
                                                modifier = Modifier.size(18.dp)
                                            )
                                            Spacer(Modifier.width(6.dp))
                                        } else {
                                            Text("🚫 ")
                                        }
                                        Text(stringResource(if (btOn) R.string.fw_bt_chip_on else R.string.fw_bt_chip_off))
                                    }
                                }
                            )
                        }
                    }
                    // v1.3.37: «Ubicación» (GPS) — fila propia debajo de
                    // Bluetooth, mismo comportamiento (voz 12:58): estado del
                    // sistema, pm grant/revoke con método privilegiado, oculta
                    // si no lo soporta. Tras la orden se RELEE el estado real.
                    if (locRowVisible) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            // v1.3.38: app sin permiso de ubicación declarado:
                            // chip bloqueado y DESHABILITADO (no pulsable)
                            val locOn = isSelf || (app.locDeclared && rule?.locDenied != true && app.locGranted)
                            val locInteractive = !isSelf && app.locDeclared
                            FilterChip(
                                selected = false,
                                modifier = Modifier.fillMaxWidth().alpha(if (locInteractive) 1f else 0.4f),
                                onClick = {
                                    if (locInteractive) {
                                        val deny = locOn
                                        scope.launch {
                                            val err = withContext(Dispatchers.IO) {
                                                ServiceLocator.firewallRepository.shellActionBlocking(
                                                    settings.firewallMode,
                                                    if (deny) "loc_revoke" else "loc_grant",
                                                    app.pkg
                                                )
                                            }
                                            val realGranted = err == null && runCatching {
                                                context.packageManager.checkPermission(
                                                    "android.permission.ACCESS_FINE_LOCATION", app.pkg
                                                ) == android.content.pm.PackageManager.PERMISSION_GRANTED ||
                                                    context.packageManager.checkPermission(
                                                        "android.permission.ACCESS_COARSE_LOCATION", app.pkg
                                                    ) == android.content.pm.PackageManager.PERMISSION_GRANTED
                                            }.getOrDefault(false)
                                            if (err == null && realGranted == !deny) {
                                                apps = apps.map {
                                                    if (it.pkg == app.pkg) it.copy(locGranted = realGranted) else it
                                                }
                                                setRule(app, wifi = null, mobile = null, locDenied = deny)
                                            } else {
                                                android.widget.Toast.makeText(
                                                    context,
                                                    err
                                                        ?: context.getString(R.string.fw_err_no_privileges),
                                                    android.widget.Toast.LENGTH_LONG
                                                ).show()
                                            }
                                        }
                                    }
                                },
                                label = {
                                    // Permitida = icono real de ubicación;
                                    // denegada = icono de prohibido
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        if (locOn) {
                                            Icon(
                                                Icons.Filled.LocationOn,
                                                contentDescription = null,
                                                modifier = Modifier.size(18.dp)
                                            )
                                            Spacer(Modifier.width(6.dp))
                                        } else {
                                            Text("🚫 ")
                                        }
                                        Text(stringResource(if (locOn) R.string.fw_loc_chip_on else R.string.fw_loc_chip_off))
                                    }
                                }
                            )
                        }
                    }
                }
            }
        }
        if (policyTech == null) Text(
            stringResource(R.string.fw_policy_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }

    selectedApp?.let { app ->
        AlertDialog(
            onDismissRequest = { selectedApp = null },
            title = { Text(app.label) },
            text = {
                Column {
                    Text(
                        app.pkg,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (actionResult.isNotBlank()) {
                        Text(
                            actionResult,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                    if (settings.firewallMode != "vpn") {
                        Text(
                            stringResource(R.string.fw_action_title),
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.padding(top = 8.dp)
                        )
                        // v1.3.35: para AntiV (protegida) no hay acciones;
                        // explicar por que la lista esta vacia
                        if (app.pkg == context.packageName) {
                            Text(
                                stringResource(R.string.fw_self_priv_note),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(top = 4.dp)
                            )
                        }
                        if (app.pkg != context.packageName) TextButton(onClick = {
                            scope.launch {
                                actionResult = withContext(Dispatchers.IO) {
                                    ServiceLocator.firewallRepository.shellActionBlocking(
                                        settings.firewallMode, "force_stop", app.pkg
                                    ) ?: ""
                                }
                            }
                        }) { Text("⛔ " + stringResource(R.string.fw_action_force_stop)) }
                        // v1.4.2: AntiV (protegida) solo ofrece cerrar; el resto, solo
                        // Deshabilitar si esta habilitada / Habilitar si no
                        if (app.pkg != context.packageName) {
                        if (app.enabled) TextButton(onClick = {
                            scope.launch {
                                actionResult = withContext(Dispatchers.IO) {
                                    ServiceLocator.firewallRepository.shellActionBlocking(
                                        settings.firewallMode, "disable", app.pkg
                                    ) ?: ""
                                }
                            }
                        }) { Text("🚫 " + stringResource(R.string.fw_action_disable)) }
                        else TextButton(onClick = {
                            scope.launch {
                                actionResult = withContext(Dispatchers.IO) {
                                    ServiceLocator.firewallRepository.shellActionBlocking(
                                        settings.firewallMode, "enable", app.pkg
                                    ) ?: ""
                                }
                            }
                        }) { Text("✅ " + stringResource(R.string.fw_action_enable)) }
                        var confirmUninstall by remember(app.pkg) { mutableStateOf(false) }
                        TextButton(onClick = { confirmUninstall = true }) {
                            Text("🗑️ " + stringResource(R.string.fw_action_uninstall))
                        }
                        if (confirmUninstall) AlertDialog(
                            onDismissRequest = { confirmUninstall = false },
                            title = { Text(stringResource(R.string.fw_uninstall_confirm)) },
                            confirmButton = {
                                TextButton(onClick = {
                                    confirmUninstall = false
                                    scope.launch {
                                        actionResult = withContext(Dispatchers.IO) {
                                            ServiceLocator.firewallRepository.shellActionBlocking(
                                                settings.firewallMode, "uninstall", app.pkg
                                            ) ?: ""
                                        }
                                    }
                                }) { Text("✅ " + stringResource(R.string.backup_yes)) }
                            },
                            dismissButton = {
                                TextButton(onClick = { confirmUninstall = false }) {
                                    Text("❌ " + stringResource(R.string.backup_no))
                                }
                            }
                        )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { selectedApp = null }) {
                    Text("❌ " + stringResource(R.string.common_cancel))
                }
            }
        )
    }
}


/** v1.3.35: grupo de chips de un filtro del dialogo del Cortafuegos
 * (Titulo + chips en fila que saltan de linea si no caben). */
@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
private fun FilterChipGroup(
    title: String,
    options: List<Pair<String, String>>,
    selected: String,
    onSelect: (String) -> Unit,
    firstRequester: FocusRequester? = null,
    icon: ImageVector? = null
) {
    // v1.3.41 (foto 13:48): icono REAL delante del título (como los chips),
    // nunca emoji
    Row(verticalAlignment = Alignment.CenterVertically) {
        if (icon != null) {
            Icon(
                icon,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.width(6.dp))
        }
        Text(title, style = MaterialTheme.typography.titleSmall)
    }
    androidx.compose.foundation.layout.FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        options.forEachIndexed { i, (value, label) ->
            FilterChip(
                selected = selected == value,
                onClick = { onSelect(value) },
                label = { Text(label) },
                modifier = if (i == 0 && firstRequester != null) {
                    Modifier.focusRequester(firstRequester)
                } else {
                    Modifier
                }
            )
        }
    }
}
