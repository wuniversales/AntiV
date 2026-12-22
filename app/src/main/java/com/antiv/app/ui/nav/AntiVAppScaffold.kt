package com.antiv.app.ui.nav

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import com.antiv.app.ui.icons.CloudSync
import androidx.compose.material.icons.filled.Search
import com.antiv.app.ui.icons.Security
import androidx.compose.material.icons.filled.Settings
import com.antiv.app.ui.icons.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteScaffold
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.antiv.app.R
import com.antiv.app.ui.screens.FirewallScreen
import com.antiv.app.ui.screens.HistoryScreen
import com.antiv.app.ui.screens.HomeScreen
import com.antiv.app.ui.screens.PendingDetectionsScreen
import com.antiv.app.ui.screens.ScanReportScreen
import com.antiv.app.ui.screens.ScanScreen
import com.antiv.app.ui.screens.SettingsAntivirusScreen
import com.antiv.app.ui.screens.SettingsFirewallScreen
import com.antiv.app.ui.screens.SettingsGeneralScreen
import com.antiv.app.ui.screens.SettingsScreen
import com.antiv.app.ui.screens.SettingsWebProtectionScreen
import com.antiv.app.ui.screens.UpdatesScreen

private data class Destination(val route: String, @StringRes val labelRes: Int, val icon: ImageVector)

// Orden pedido (v1.2.5): Inicio a la IZQUIERDA de Actualizaciones y el
// Historial sale de la barra (se abre con un botón dentro de Inicio).
private val destinations = listOf(
    Destination("scan", R.string.nav_scan, Icons.Filled.Search),
    Destination("firewall", R.string.nav_firewall, Icons.Filled.Shield),
    Destination("home", R.string.nav_home, Icons.Filled.Security),
    Destination("updates", R.string.nav_updates, Icons.Filled.CloudSync),
    Destination("settings", R.string.nav_settings, Icons.Filled.Settings)
)

/**
 * Andamiaje adaptativo con NavigationSuiteScaffold (Material 3):
 *  - barra inferior en teléfonos,
 *  - raíl lateral en tablets,
 *  - el mismo conjunto de destinos es navegable con mando D-pad en Android TV.
 */
@Composable
fun AntiVAppScaffold() {
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: destinations.first().route

    // v1.2.7: la notificación de detecciones pide abrir el informe completo.
    // v1.3.0: también acepta "scan_report" (pantalla propia del informe,
    // fuera de las pestañas de la barra inferior). Se consume UNA sola vez.
    val requestedTab by NavigationBus.requestedTab.collectAsState()
    LaunchedEffect(requestedTab) {
        val tab = requestedTab ?: return@LaunchedEffect
        NavigationBus.requestedTab.value = null
        if (destinations.any { it.route == tab } || tab == "scan_report") {
            navController.navigate(tab) {
                popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                launchSingleTop = true
                restoreState = true
            }
        }
    }

    NavigationSuiteScaffold(
        navigationSuiteItems = {
            destinations.forEach { destination ->
                item(
                    selected = currentRoute == destination.route,
                    onClick = {
                        // v1.4.4 (TV): OK en una pestaña del menú lateral abre
                        // la pantalla con el foco en su PRIMERA opción, no en
                        // la recordada; el foco recordado solo se restaura al
                        // volver con Atrás desde un submenú
                        TvFocusState.lastFocusByScreen.remove(destination.route)
                        // v1.3.3: todo toque en "Escanear" (incluso estando ya
                        // en ella) avisa a la pantalla para salir de la vista
                        // de resultado y mostrar de nuevo las opciones
                        if (destination.route == "scan") {
                            NavigationBus.scanTabReselects.value += 1
                        }
                        if (destination.route == "settings") {
                            // FIX v1.2.3: la pestaña Ajustes SIEMPRE abre su
                            // pantalla principal; se descartan las sub-pantallas
                            // (Antivirus / Cortafuegos / General) que quedaran
                            // en la pila, sin restaurarlas al volver
                            navController.navigate("settings") {
                                popUpTo(navController.graph.findStartDestination().id)
                                launchSingleTop = true
                            }
                        } else if (destination.route == "home") {
                            // FIX v1.2.5: el menú "Inicio" NO se abría al cambiar
                            // entre pestañas. Es el DESTINO INICIAL y el patrón
                            // popUpTo(start)+saveState+restoreState falla al
                            // navegar hacia el propio inicio (issue conocido de
                            // navigation-compose): la entrada nunca vuelve a
                            // restaurarse. "Inicio" está siempre al fondo de la
                            // pila, así que basta volver a él (popBackStack) y
                            // solo se navega si no estuviera en la pila.
                            if (!navController.popBackStack("home", false)) {
                                navController.navigate("home") { launchSingleTop = true }
                            }
                        } else {
                            navController.navigate(destination.route) {
                                popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        }
                    },
                    icon = { Icon(destination.icon, contentDescription = null) },
                    // maxLines=1: "Actualizaciones" no parte en dos líneas en teléfonos
                    label = {
                        Text(
                            stringResource(destination.labelRes),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                )
            }
        }
    ) {
        NavHost(
            navController = navController,
            // Siempre abre en "Inicio": con el reordenamiento de la barra
            // (v1.1.4) destinations.first() era Escanear y cambió la pestaña
            // inicial por accidente
            startDestination = "home",
            // FIX v1.1.3: el título de cada pantalla quedaba debajo de la barra
            // de estado (reloj/batería superpuestos al texto "Actualizaciones")
            modifier = Modifier.fillMaxSize().statusBarsPadding()
        ) {
            composable("home") { TvEntryFocus(screenKey = "home") {
                HomeScreen(
                    onOpenScan = {
                        // FIX v1.1.18: mismas opciones que la barra inferior
                        // (popUpTo+saveState+restoreState) — antes el push
                        // simple dejaba una pila asimétrica y al pulsar
                        // "Inicio" la app no volvía al menú principal
                        navController.navigate("scan") {
                            popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                            launchSingleTop = true
                            restoreState = true
                        }
                    },
                    onOpenUpdates = {
                        navController.navigate("updates") {
                            popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                            launchSingleTop = true
                            restoreState = true
                        }
                    },
                    // v1.2.5: el Historial sale de la barra inferior y se abre
                    // desde Inicio con el botón "🗂️ Historial"
                    onOpenHistory = {
                        navController.navigate("history") { launchSingleTop = true }
                    },
                    onOpenPending = {
                        navController.navigate("pending_detections") { launchSingleTop = true }
                    },
                    // Salud accionable: ruta exacta del problema. Las
                    // sub-pantallas de ajustes se apilan sobre el hub
                    // "settings" para que su "← Ajustes" vuelva al hub y
                    // no a Inicio; la sección concreta la pide
                    // NavigationBus.requestedSection (scroll en SectionCard).
                    onOpenRoute = { route ->
                        if (route.startsWith("settings_")) {
                            // Como la pestaña Ajustes: hub limpio, sin
                            // restaurar sub-pantallas guardadas que
                            // quedarían debajo de la destino
                            navController.navigate("settings") {
                                popUpTo(navController.graph.findStartDestination().id)
                                launchSingleTop = true
                            }
                            navController.navigate(route) { launchSingleTop = true }
                        } else {
                            navController.navigate(route) {
                                popUpTo(navController.graph.findStartDestination().id) {
                                    saveState = true
                                }
                                launchSingleTop = true
                                restoreState = true
                            }
                        }
                    }
                )
            } }
            composable("scan") { TvEntryFocus(screenKey = "scan") { ScanScreen() } }
            // v1.3.0: informe completo del último escaneo (la abren el botón
            // "Ver informe completo" y el toque en la notificación de resultado)
            composable("scan_report") {
                TvEntryFocus(screenKey = "scan_report", skipBackButton = true) {
                    ScanReportScreen(onBack = { navController.popBackStack() })
                }
            }
            composable("updates") { TvEntryFocus(screenKey = "updates") { UpdatesScreen() } }
            // v1.2.5: sub-pantalla abierta desde Inicio (con botón "← Inicio")
            composable("history") {
                TvEntryFocus(screenKey = "history", skipBackButton = true) {
                    HistoryScreen(onBack = { navController.popBackStack() })
                }
            }
            composable("pending_detections") {
                TvEntryFocus(screenKey = "pending_detections", skipBackButton = true) {
                    PendingDetectionsScreen(onBack = { navController.popBackStack() })
                }
            }
            composable("firewall") { TvEntryFocus(screenKey = "firewall") { FirewallScreen() } }
            // v1.2.2: Ajustes es un menú con tres grupos; cada uno abre su
            // sub-pantalla encima (el botón "← Ajustes" hace popBackStack)
            composable("settings") { TvEntryFocus(screenKey = "settings") {
                SettingsScreen(
                    onOpenAntivirus = {
                        navController.navigate("settings_antivirus") { launchSingleTop = true }
                    },
                    onOpenWebProtection = {
                        navController.navigate("settings_web") { launchSingleTop = true }
                    },
                    onOpenFirewall = {
                        navController.navigate("settings_firewall") { launchSingleTop = true }
                    },
                    onOpenGeneral = {
                        navController.navigate("settings_general") { launchSingleTop = true }
                    }
                )
            } }
            composable("settings_antivirus") {
                TvEntryFocus(
                    screenKey = "settings_antivirus",
                    skipBackButton = true,
                    restoreLast = false
                ) {
                    SettingsAntivirusScreen(onBack = { navController.popBackStack() })
                }
            }
            composable("settings_web") {
                TvEntryFocus(
                    screenKey = "settings_web",
                    skipBackButton = true,
                    restoreLast = false
                ) {
                    SettingsWebProtectionScreen(onBack = { navController.popBackStack() })
                }
            }
            composable("settings_firewall") {
                TvEntryFocus(
                    screenKey = "settings_firewall",
                    skipBackButton = true,
                    restoreLast = false
                ) {
                    SettingsFirewallScreen(onBack = { navController.popBackStack() })
                }
            }
            composable("settings_general") {
                TvEntryFocus(
                    screenKey = "settings_general",
                    skipBackButton = true,
                    restoreLast = false
                ) {
                    SettingsGeneralScreen(onBack = { navController.popBackStack() })
                }
            }
        }
    }
}
