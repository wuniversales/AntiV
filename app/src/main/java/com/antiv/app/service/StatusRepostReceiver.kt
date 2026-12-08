package com.antiv.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * v1.4.2: si el usuario DESLIZA la notificación persistente (Android 13+ y
 * algunas capas permiten descartarla aunque sea ongoing/foreground), se
 * republica AL INSTANTE: rearranca StatusService, que vuelve a hacer
 * startForeground con una notificación nueva. Solo actúa si la opción de
 * notificación persistente sigue activa.
 */
class StatusRepostReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val enabled = runCatching {
            com.antiv.app.ServiceLocator.settingsRepository.settingsBlocking().persistentNotification
        }.getOrDefault(true)
        if (enabled) StatusService.start(context)
    }
}
