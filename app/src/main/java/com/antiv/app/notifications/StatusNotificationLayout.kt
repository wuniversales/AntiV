package com.antiv.app.notifications

/** Qué se pinta en la notificación fija de estado. */
internal object StatusNotificationLayout {
    /**
     * Al actualizar bases sin un escaneo simultáneo solo se muestra la fila
     * inferior de progreso («🔄 Actualizando bases de datos... 97 %» + barra).
     * Sin esto, la vista desplegada repetía el mismo texto como título y
     * subtítulo y añadía la lista de protecciones encima de esa fila.
     */
    fun showOnlyUpdateLine(
        scanRunning: Boolean,
        updateRunning: Boolean,
        updatePaused: Boolean
    ): Boolean = !scanRunning && (updateRunning || updatePaused)
}
