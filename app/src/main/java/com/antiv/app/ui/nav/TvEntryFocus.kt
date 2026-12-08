package com.antiv.app.ui.nav

import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import androidx.compose.foundation.focusGroup
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import kotlinx.coroutines.delay
import java.util.concurrent.ConcurrentHashMap

/**
 * Foco en Android TV (regla genérica, v1.4.3):
 *
 *  - Al entrar en una pantalla (pestaña del menú o sub-pantalla), el foco del
 *    mando va a la PRIMERA opción del contenido: al elemento etiquetado como
 *    "first" si la pantalla lo marca, y si no al primer enfocable del grupo.
 *  - Al volver con Atrás, se restaura el último elemento enfocado de ESA
 *    pantalla: los componentes etiquetados con [Modifier.tvTrackFocus] se
 *    registran en un [TvScreenTracker] y recuerdan el último foco
 *    ([TvFocusState.lastFocusByScreen] sobrevive a la recomposición).
 *  - Solo en TV (UiModeManager = TELEVISION): en móvil y tablet no hace nada.
 *  - [skipBackButton]: en sub-pantallas el primer foco sería "← Ajustes";
 *    se baja un paso para quedar en la primera opción real.
 */
object TvFocusState {
    /** Último elemento enfocado por pantalla (route → id), fuera de la composición. */
    val lastFocusByScreen = ConcurrentHashMap<String, String>()
}

/** Registro de los elementos etiquetados de una pantalla (para restaurar foco). */
class TvScreenTracker(private val screenKey: String) {
    private val requesters = ConcurrentHashMap<String, FocusRequester>()
    /** Alto del viewport de la pantalla en px (lo anota TvEntryFocus); lo usa
     * SectionCard para NO expandir tarjetas más altas que la pantalla. */
    @Volatile var viewportHeightPx: Int = 0
    val lastId: String? get() = TvFocusState.lastFocusByScreen[screenKey]
    fun register(id: String, requester: FocusRequester) { requesters[id] = requester }
    fun unregister(id: String, requester: FocusRequester) { requesters.remove(id, requester) }
    fun requesterFor(id: String): FocusRequester? = requesters[id]
    fun onFocused(id: String) { TvFocusState.lastFocusByScreen[screenKey] = id }
}

val LocalTvScreenTracker = compositionLocalOf<TvScreenTracker?> { null }

/**
 * Etiqueta un elemento enfocable para que la pantalla recuerde su foco (TV):
 * al recibir el foco lo anota como último de la pantalla, y al volver a la
 * pantalla [TvEntryFocus] puede devolvérselo. Sin tracker (móvil/tablet o
 * fuera de una pantalla con TvEntryFocus) no hace nada.
 *
 * (v1.4.4: el scroll a la tarjeta entera NO se hace aquí; lo hace el
 * BringIntoViewResponder de SectionCard, que expande el rect de la fila al
 * de la tarjeta en el mismo gesto — un solo scroll, sin rebote.)
 */
fun Modifier.tvTrackFocus(id: String): Modifier = composed {
    val tracker = LocalTvScreenTracker.current ?: return@composed this
    val requester = remember { FocusRequester() }
    DisposableEffect(id) {
        tracker.register(id, requester)
        onDispose { tracker.unregister(id, requester) }
    }
    this
        .focusRequester(requester)
        .onFocusChanged { if (it.isFocused) tracker.onFocused(id) }
}

@Composable
fun TvEntryFocus(
    screenKey: String,
    skipBackButton: Boolean = false,
    // v1.4.4: los submenús de Ajustes abren SIEMPRE con el foco y el scroll
    // arriba (primera opción), sin restaurar el último foco de la visita
    // anterior. En las pantallas principales se sigue restaurando.
    restoreLast: Boolean = true,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val isTv = remember {
        val um = context.getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        um?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
    }
    if (!isTv) {
        content()
        return
    }
    val tracker = remember(screenKey) { TvScreenTracker(screenKey) }
    val requester = remember { FocusRequester() }
    val focusManager = LocalFocusManager.current
    CompositionLocalProvider(LocalTvScreenTracker provides tracker) {
        Box(
            modifier = Modifier
                .focusRequester(requester)
                .focusGroup()
                .onGloballyPositioned { tracker.viewportHeightPx = it.size.height }
        ) { content() }
    }
    LaunchedEffect(Unit) {
        // espera a que el contenido esté medido y a que termine la transición
        delay(250)
        // v1.4.3: al volver Atrás, restaura el último elemento enfocado de
        // esta pantalla; si no hay registro, la opción marcada "first". El
        // contenido puede tardar en componerse: reintenta un momento.
        // v1.4.4: solo se restaura el foco recordado al volver con Atrás;
        // las entradas "frescas" (menú lateral o primera visita) y los
        // submenús de Ajustes (restoreLast=false) van a la primera opción
        val remembered = if (restoreLast) tracker.lastId else null
        val wanted = listOfNotNull(remembered, "first")
        var done = false
        if (wanted.isNotEmpty()) {
            repeat(20) {
                if (done) return@repeat
                for (id in wanted) {
                    val r = tracker.requesterFor(id) ?: continue
                    if (runCatching { r.requestFocus() }.isSuccess) {
                        done = true
                        break
                    }
                }
                // v1.4.4: cuando no hay foco que restaurar (entrada fresca o
                // submenú de Ajustes) no espera el registro: prueba ya el
                // primer enfocable del grupo (bajando un paso si hay "←")
                if (!done && remembered == null) {
                    if (runCatching { requester.requestFocus() }.isSuccess) {
                        if (skipBackButton) {
                            delay(50)
                            runCatching { focusManager.moveFocus(FocusDirection.Down) }
                        }
                        done = true
                    }
                }
                if (!done) delay(100)
            }
        }
        if (done) return@LaunchedEffect
        // Sin registro: primer enfocable del grupo (en sub-pantallas, el
        // botón "←"; se baja un paso a la primera opción real)
        runCatching { requester.requestFocus() }
        if (skipBackButton) {
            delay(50)
            runCatching { focusManager.moveFocus(FocusDirection.Down) }
        }
    }
}
