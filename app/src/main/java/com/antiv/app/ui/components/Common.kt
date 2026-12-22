package com.antiv.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.composed
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import androidx.compose.runtime.setValue
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.BringIntoViewResponder
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewResponder
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.ui.nav.NavigationBus
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.unit.IntSize
import com.antiv.app.ui.nav.LocalTvScreenTracker
import com.antiv.app.ui.nav.tvTrackFocus
import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Box
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.focus.FocusDirection

/** v1.4.4 (TV): cuánto scrollear para mostrar un rect (fila o tarjeta):
 *  - si ya se ve ENTERO, no scrollea NADA;
 *  - si está cortado por arriba, alinea su borde superior (cabecera visible);
 *  - si cabe entero, scrollea lo mínimo para verlo completo;
 *  - si es más alto que el viewport, deja su cabecera arriba.
 * Se instala con CompositionLocalProvider(LocalBringIntoViewSpec provides
 * TopSnapBringIntoViewSpec) en la raíz de la app. */
@OptIn(ExperimentalFoundationApi::class)
val TopSnapBringIntoViewSpec = object : BringIntoViewSpec {
    override fun calculateScrollDistance(
        offset: Float,
        size: Float,
        containerSize: Float
    ): Float {
        val end = offset + size
        return when {
            offset >= 0f && end <= containerSize -> 0f
            offset < 0f -> offset
            size <= containerSize -> end - containerSize
            else -> offset
        }
    }
}

/** v1.4.5 (TV): marca un bloque (tarjeta, submenú, grupo de una tarjeta
 * larga...) como UNIDAD DE REVELADO. Cuando una opción de dentro gana el
 * foco con el D-pad, el responder expande el rect de la fila al rect del
 * bloque ANTES de que llegue al contenedor con scroll, pero SOLO si el
 * bloque cabe en pantalla; si es más alto que el viewport se deja el rect
 * de la fila (scroll mínimo para verla) y el foco puede recorrer todas las
 * filas. Las unidades se encadenan de dentro afuera (fila → submenú →
 * tarjeta) y cada nivel solo agranda el rect si cabe. Cuánto scrollear —o
 * NADA si ya se ve entera— lo decide TopSnapBringIntoViewSpec. El foco NO
 * se mueve: sigue en la opción. Fuera de TV no hace nada. */
@OptIn(ExperimentalFoundationApi::class)
fun Modifier.tvRevealUnit(): Modifier = composed {
    val tracker = LocalTvScreenTracker.current ?: return@composed this
    val unitSize = remember { mutableStateOf(IntSize.Zero) }
    val revealResponder = remember {
        object : BringIntoViewResponder {
            override fun calculateRectForParent(localRect: Rect): Rect {
                val s = unitSize.value
                val viewport = tracker.viewportHeightPx
                return if (s == IntSize.Zero || viewport <= 0 || s.height > viewport) localRect
                else Rect(0f, 0f, s.width.toFloat(), s.height.toFloat())
            }

            // la unidad no scrollea por sí misma; scrollea el contenedor
            override suspend fun bringChildIntoView(rect: () -> Rect?) = Unit
        }
    }
    this
        .onGloballyPositioned { unitSize.value = it.size }
        .bringIntoViewResponder(revealResponder)
}

/** Tarjeta de sección reutilizable en todas las pantallas. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    // v1.3.37: icono real opcional delante del titulo (sin emoji)
    icon: androidx.compose.ui.graphics.vector.ImageVector? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    // Salud accionable: si Inicio pidió esta sección exacta, scroll hasta
    // ella al componer y consumir la petición (una sola vez).
    val bringIntoViewRequester = remember { BringIntoViewRequester() }
    val requestedSection by NavigationBus.requestedSection.collectAsStateWithLifecycle()
    LaunchedEffect(requestedSection) {
        if (requestedSection != null && requestedSection == title) {
            NavigationBus.requestedSection.value = null
            runCatching { bringIntoViewRequester.bringIntoView() }
        }
    }
    Card(
        modifier = modifier
            .fillMaxWidth()
            .bringIntoViewRequester(bringIntoViewRequester)
            // v1.4.4/v1.4.5 (TV): la tarjeta es una unidad de revelado
            .tvRevealUnit()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (icon != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    androidx.compose.material3.Icon(
                        icon,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(title, style = MaterialTheme.typography.titleMedium)
                }
            } else {
                Text(title, style = MaterialTheme.typography.titleMedium)
            }
            content()
        }
    }
}

/** Fila de ajuste con interruptor (título + descripción + switch). */
@Composable
fun SwitchRow(
    title: String,
    // v1.2.8: descripción opcional — algunos interruptores van sin texto
    // explicativo (p. ej. "Activar cortafuegos")
    description: String?,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    enabled: Boolean = true,
    // v1.4.1: etiqueta pequeña bajo el nombre (p. ej. "✔ Sin clave API")
    tag: String? = null
) {
    // v1.4.3 (TV): el objetivo de foco es TODA la fila, no solo el Switch de
    // la derecha. Con el foco pegado al extremo derecho, el buscador del
    // D-pad castigaba la distancia horizontal y se saltaba las cabeceras y
    // desplegables que había entre dos interruptores. Al tener todas las
    // filas el mismo ancho, arriba/abajo las recorre en orden. El Switch de
    // dentro ya no es focusable: Enter/OK actúa sobre la fila entera.
    val interactionSource = remember { MutableInteractionSource() }
    val focused by interactionSource.collectIsFocusedAsState()
    val rowShape = RoundedCornerShape(8.dp)
    Row(
        modifier = Modifier
            .tvTrackFocus("switch:" + title)
            .fillMaxWidth()
            .clip(rowShape)
            .background(
                if (focused) MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                else Color.Transparent,
                rowShape
            )
            .toggleable(
                value = checked,
                interactionSource = interactionSource,
                indication = LocalIndication.current,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onChange
            ),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            tag?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            description?.let {
                Text(it, style = MaterialTheme.typography.bodySmall)
            }
        }
        Spacer(Modifier.width(12.dp))
        // onCheckedChange = null: la fila gestiona el gesto y el foco; el
        // Switch queda solo como indicador visual y no roba el foco del D-pad
        Switch(
            checked = checked,
            onCheckedChange = null,
            enabled = enabled,
            modifier = Modifier.focusProperties { canFocus = false }
        )
    }
}

/** v1.4.3 (TV): cabecera de submenú desplegable alcanzable con el D-pad.
 * Ocupa todo el ancho — los TextButton estrechos quedaban invisibles para el
 * buscador de foco al moverse entre interruptores — y resalta el fondo al
 * tener el foco. Enter/OK expande o pliega (clickable gestiona las teclas). */
@Composable
fun ExpandableHeader(
    text: String,
    onToggle: () -> Unit,
    color: Color = MaterialTheme.colorScheme.primary,
    style: TextStyle = MaterialTheme.typography.labelLarge
) {
    val interactionSource = remember { MutableInteractionSource() }
    val focused by interactionSource.collectIsFocusedAsState()
    val shape = RoundedCornerShape(8.dp)
    Row(
        modifier = Modifier
            // sin la flecha de estado: el id no cambia al expandir/plegar
            .tvTrackFocus("header:" + text.removePrefix("▾ ").removePrefix("▸ "))
            .fillMaxWidth()
            .clip(shape)
            .background(
                if (focused) color.copy(alpha = 0.14f) else Color.Transparent,
                shape
            )
            .clickable(
                interactionSource = interactionSource,
                indication = LocalIndication.current,
                onClick = onToggle
            )
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text, color = color, style = style)
    }
}

/** Busca la FragmentActivity que envuelve el contexto (para BiometricPrompt). */
private tailrec fun android.content.Context.findActivity(): androidx.fragment.app.FragmentActivity? = when (this) {
    is androidx.fragment.app.FragmentActivity -> this
    is android.content.ContextWrapper -> baseContext.findActivity()
    else -> null
}

/** Campo de texto de una línea que guarda al pulsar "Listo" en el teclado.
 * v1.2.4: opcionalmente informa del texto en vivo (onTextChanged) para que un
 * interruptor asociado pueda guardarlo aunque no se haya pulsado "Listo".
 * v1.4.1: con secretEye=true aparece un ojo a la derecha para mostrar/ocultar.
 * Para MOSTRAR pide la credencial del dispositivo si la hay (huella/PIN/patrón);
 * sin bloqueo de pantalla (o Android TV sin biometría) muestra directamente.
 * Ocultar nunca pide nada. */
@Composable
fun EditableField(
    label: String,
    initial: String,
    modifier: Modifier = Modifier,
    visualTransformation: androidx.compose.ui.text.input.VisualTransformation =
        androidx.compose.ui.text.input.VisualTransformation.None,
    secretEye: Boolean = false,
    onSaved: (String) -> Unit,
    onTextChanged: (String) -> Unit = {}
) {
    var text by remember(initial) { mutableStateOf(initial) }
    // v1.3.35: guardado fiable de la clave. Antes SOLO se guardaba al pulsar
    // "Listo" en el teclado: pegar la clave y pulsar atras (o apagar la app)
    // la perdia. Ahora tambien se guarda al PERDER EL FOCO y al SALIR de la
    // pantalla (onDispose), y solo si el texto cambio. Los callbacks onSaved
    // de los ajustes escriben en ServiceLocator.appScope (sobrevive a la
    // pantalla) para que el guardado al salir no se cancele con la vista.
    var lastSaved by remember(initial) { mutableStateOf(initial) }
    val currentText by androidx.compose.runtime.rememberUpdatedState(text)
    val currentSaved by androidx.compose.runtime.rememberUpdatedState(lastSaved)
    val currentOnSaved by androidx.compose.runtime.rememberUpdatedState(onSaved)
    fun saveIfChanged(): Boolean {
        val t = currentText.trim()
        if (t != currentSaved) {
            lastSaved = t
            currentOnSaved(t)
            return true
        }
        return false
    }
    // v1.3.37: al pulsar "Listo" se guarda, se oculta el teclado, se quita
    // el foco y sale un aviso pequeño "Cambios guardados" bajo el campo
    val keyboardController = androidx.compose.ui.platform.LocalSoftwareKeyboardController.current
    val focusManager = androidx.compose.ui.platform.LocalFocusManager.current
    var savedFlash by remember { mutableStateOf(false) }
    var hadFocus by remember { mutableStateOf(false) }
    androidx.compose.runtime.DisposableEffect(Unit) {
        onDispose { saveIfChanged() }
    }
    var revealed by remember { mutableStateOf(false) }
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    // API 29: BiometricPrompt no admite DEVICE_CREDENTIAL; intent del sistema
    val revealLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) revealed = true
    }
    OutlinedTextField(
        value = text,
        onValueChange = {
            text = it
            onTextChanged(it)
        },
        label = { Text(label) },
        singleLine = true,
        visualTransformation =
            if (secretEye && !revealed) visualTransformation
            else androidx.compose.ui.text.input.VisualTransformation.None,
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = {
            if (saveIfChanged()) savedFlash = true
            keyboardController?.hide()
            focusManager.clearFocus()
        }),
        trailingIcon = if (!secretEye) null else ({
            androidx.compose.material3.IconButton(onClick = {
                if (revealed) {
                    revealed = false // ocultar nunca pide nada
                } else scope.launch {
                // v1.4.1: solo pide credencial si el bloqueo de la app está
                // ACTIVADO AHORA (lectura fresca, sin caché). Apagado: nunca pide.
                val lockOn = com.antiv.app.ServiceLocator.settingsRepository
                    .settings.first().appLockEnabled
                if (!lockOn || !com.antiv.app.security.DeviceCredential.isDeviceSecure(context)) {
                    revealed = true // ajuste apagado o sin bloqueo de pantalla: mostrar directo
                } else if (android.os.Build.VERSION.SDK_INT >= 30) {
                    context.findActivity()?.let { act ->
                        com.antiv.app.security.DeviceCredential.authenticate(
                            act,
                            context.getString(com.antiv.app.R.string.reveal_key_title),
                            context.getString(com.antiv.app.R.string.reveal_key_desc),
                            onSuccess = { revealed = true },
                            onError = {}
                        )
                    } ?: run { revealed = true }
                } else {
                    val intent = com.antiv.app.security.DeviceCredential.createApi29Intent(
                        context,
                        context.getString(com.antiv.app.R.string.reveal_key_title),
                        context.getString(com.antiv.app.R.string.reveal_key_desc)
                    )
                    if (intent != null) revealLauncher.launch(intent) else revealed = true
                }
                }
            }) {
                Text(if (revealed) "🙈" else "👁️")
            }
        }),
        modifier = modifier.tvTextFieldEscape()
            .fillMaxWidth()
            .onFocusChanged { f ->
                if (f.isFocused) {
                    hadFocus = true
                    savedFlash = false
                } else if (hadFocus) {
                    hadFocus = false
                    saveIfChanged()
                }
            }
    )
    if (savedFlash) {
        Text(
            androidx.compose.ui.res.stringResource(com.antiv.app.R.string.field_saved_flash),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 4.dp, top = 2.dp)
        )
        LaunchedEffect(Unit) {
            kotlinx.coroutines.delay(2500)
            savedFlash = false
        }
    }
}

/**
 * v1.4.1: puerta de autenticación del sistema reutilizable. Devuelve una
 * función que ejecuta [onGranted] tras confirmar la credencial del dispositivo
 * (huella/PIN/patrón). Sin bloqueo de pantalla (o Android TV sin biometría)
 * ejecuta directamente sin pedir nada.
 */
@Composable
fun rememberCredentialGate(titleRes: Int, descRes: Int): (onGranted: () -> Unit) -> Unit {
    val context = androidx.compose.ui.platform.LocalContext.current
    var pending by remember { mutableStateOf<(() -> Unit)?>(null) }
    val launcher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) pending?.invoke()
        pending = null
    }
    val title = androidx.compose.ui.res.stringResource(titleRes)
    val desc = androidx.compose.ui.res.stringResource(descRes)
    val scope = rememberCoroutineScope()
    return { onGranted ->
        scope.launch {
        // v1.4.1: solo pide credencial si el bloqueo de la app está ACTIVADO
        // AHORA (lectura fresca del ajuste, sin caché). Apagado: nunca pide.
        val lockOn = com.antiv.app.ServiceLocator.settingsRepository
            .settings.first().appLockEnabled
        if (!lockOn || !com.antiv.app.security.DeviceCredential.isDeviceSecure(context)) {
            onGranted()
        } else if (android.os.Build.VERSION.SDK_INT >= 30) {
            context.findActivity()?.let { act ->
                com.antiv.app.security.DeviceCredential.authenticate(
                    act, title, desc,
                    onSuccess = onGranted, onError = { }
                )
            } ?: onGranted()
        } else {
            val intent = com.antiv.app.security.DeviceCredential.createApi29Intent(context, title, desc)
            if (intent != null) {
                pending = onGranted
                launcher.launch(intent)
            } else onGranted()
        }
        }
    }
}

/**
 * v1.4.1: contenido de un submenú desplegable, con sangría y una línea
 * vertical fina del color de acento a la izquierda, para que se vea que
 * cuelga del botón que lo despliega.
 */
@Composable
fun Submenu(content: @Composable ColumnScope.() -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(androidx.compose.foundation.layout.IntrinsicSize.Min)
            // v1.4.5 (TV): cada submenú es una unidad de revelado
            .tvRevealUnit()
    ) {
        androidx.compose.foundation.layout.Box(
            modifier = Modifier
                .width(3.dp)
                .fillMaxHeight()
                .clip(androidx.compose.foundation.shape.RoundedCornerShape(2.dp))
                .background(MaterialTheme.colorScheme.primary)
        )
        Spacer(Modifier.width(12.dp))
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) { content() }
    }
}

/**
 * v1.4.5 (TV): deja salir del campo de texto con el mando.
 *
 * En la tele, el campo que tiene el foco se queda las flechas para mover el
 * cursor, asi que el D-pad no puede salir y el usuario se queda atrapado
 * escribiendo. Este modificador mira Arriba y Abajo ANTES que el campo, cierra
 * el teclado y pasa el foco al elemento que hay en esa direccion. Si no hay
 * nada en esa direccion, suelta el foco igualmente para que el mando siga.
 * En movil y tablet no hace nada, para no romper la edicion con teclado fisico.
 */
fun Modifier.tvTextFieldEscape(): Modifier = composed {
    val context = LocalContext.current
    val isTv = remember {
        val um = context.getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        um?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
    }
    if (!isTv) {
        this
    } else {
        val focusManager = LocalFocusManager.current
        val keyboard = LocalSoftwareKeyboardController.current
        this.onPreviewKeyEvent { event ->
            if (event.type != KeyEventType.KeyDown) {
                false
            } else if (event.key == Key.DirectionUp || event.key == Key.DirectionDown) {
                val dir = if (event.key == Key.DirectionDown) FocusDirection.Down else FocusDirection.Up
                keyboard?.hide()
                if (!focusManager.moveFocus(dir)) focusManager.clearFocus()
                true
            } else {
                false
            }
        }
    }
}

/**
 * v1.4.5 (TV): buscador que no se traga el mando.
 *
 * En la tele, un OutlinedTextField con el foco se queda las flechas del mando
 * (las usa para mover el cursor), asi que el D-pad no puede salir del campo y
 * el usuario se queda atrapado dentro. Este campo separa "estar encima" de
 * "estar escribiendo":
 *  - Fuera del modo escritura el campo no toma el foco: el mando lo recorre
 *    como cualquier otro elemento y OK entra a escribir.
 *  - Escribiendo, Arriba/Abajo o Atras salen del campo, cierran el teclado y
 *    devuelven el foco al propio buscador, desde donde el mando sigue su
 *    recorrido normal.
 * En movil y tablet se comporta igual que el OutlinedTextField de siempre.
 */
@Composable
fun TvSearchField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    label: String? = null,
    imeAction: ImeAction = ImeAction.Done,
    onDone: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val isTv = remember {
        val um = context.getSystemService(Context.UI_MODE_SERVICE) as? UiModeManager
        um?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
    }
    val focusManager = LocalFocusManager.current
    val keyboard = LocalSoftwareKeyboardController.current
    val fieldRequester = remember { FocusRequester() }
    val browseRequester = remember { FocusRequester() }
    var editing by remember { mutableStateOf(false) }
    var hasEdited by remember { mutableStateOf(false) }
    var browseFocused by remember { mutableStateOf(false) }
    val shape = RoundedCornerShape(4.dp)

    fun stopEditing() {
        editing = false
        keyboard?.hide()
        focusManager.clearFocus()
    }

    Box(modifier) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            placeholder = placeholder?.let { { Text(it) } },
            label = label?.let { { Text(it) } },
            // en la tele solo se puede escribir cuando se ha entrado con OK
            readOnly = isTv && !editing,
            keyboardOptions = KeyboardOptions(imeAction = imeAction),
            keyboardActions = KeyboardActions(onDone = {
                if (isTv) stopEditing() else {
                    keyboard?.hide()
                    focusManager.clearFocus()
                }
                onDone?.invoke()
            }),
            modifier = Modifier
                .fillMaxWidth()
                .focusProperties { if (isTv) canFocus = editing }
                .focusRequester(fieldRequester)
                .onPreviewKeyEvent { event ->
                    if (isTv && editing && event.type == KeyEventType.KeyDown &&
                        (event.key == Key.DirectionUp || event.key == Key.DirectionDown)
                    ) {
                        stopEditing()
                        true
                    } else {
                        false
                    }
                }
        )
        if (isTv && !editing) {
            // Capa enfocable encima del campo: el mando la recorre, OK entra a escribir
            Box(
                Modifier
                    .matchParentSize()
                    .clip(shape)
                    .focusRequester(browseRequester)
                    .onFocusChanged { browseFocused = it.isFocused }
                    .focusable()
                    .onKeyEvent { event ->
                        if (event.type == KeyEventType.KeyDown &&
                            (event.key == Key.DirectionCenter || event.key == Key.Enter)
                        ) {
                            editing = true
                            true
                        } else {
                            false
                        }
                    }
                    .clickable { editing = true }
                    .then(
                        if (browseFocused) {
                            Modifier.border(2.dp, MaterialTheme.colorScheme.primary, shape)
                        } else {
                            Modifier
                        }
                    )
            )
        }
    }
    if (isTv) {
        BackHandler(enabled = editing) { stopEditing() }
        LaunchedEffect(editing) {
            if (editing) {
                hasEdited = true
                fieldRequester.requestFocus()
                keyboard?.show()
            } else if (hasEdited) {
                browseRequester.requestFocus()
            }
        }
    }
}
