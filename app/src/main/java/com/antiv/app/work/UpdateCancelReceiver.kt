package com.antiv.app.work

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Recibe la acción "Detener" de la notificación de descarga de bases y
 * cancela todo (bandera del descargador + trabajo de WorkManager).
 * FIX v1.1.21: la lógica vive en UpdateCancellation, compartida con los
 * botones "Detener" de las pantallas de Actualizaciones e Inicio.
 */
class UpdateCancelReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        UpdateCancellation.stopAll(context)
    }
}
