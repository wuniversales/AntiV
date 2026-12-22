package com.antiv.app.ui.nav

import kotlinx.coroutines.flow.MutableStateFlow

/**
 * v1.2.7: puente MainActivity → andamiaje de navegación. La notificación de
 * detecciones lleva el extra "antiv_tab" ("scan" = informe completo en la
 * pestaña Escanear); MainActivity lo publica aquí (onCreate y onNewIntent,
 * la actividad es singleTask) y AntiVAppScaffold consume el destino una vez.
 */
object NavigationBus {
    val requestedTab = MutableStateFlow<String?>(null)

    /**
     * v1.3.3: contador de toques en la pestaña "Escanear" (aunque ya estuviera
     * seleccionada). La pantalla de escaneo lo observa para salir de la vista
     * de resultado y volver a mostrar todas las opciones de análisis.
     */
    val scanTabReselects = MutableStateFlow(0)

    /**
     * Salud accionable (Inicio): título exacto de la sección de ajustes a
     * la que hay que hacer scroll al llegar (p. ej. "🌐 Motores en línea").
     * SectionCard lo consume una vez cuando su título coincide.
     */
    val requestedSection = MutableStateFlow<String?>(null)
}
