package com.antiv.app.work

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.antiv.app.service.ScanForegroundService

/**
 * v1.4.2: accion "Detener todo" de la notificacion fija cuando hay escaneo y
 * actualizacion de bases a la vez. Para cada una por separado estan sus
 * propias acciones.
 */
class StopAllReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        runCatching {
            context.startService(
                Intent(context, ScanForegroundService::class.java)
                    .setAction(ScanForegroundService.ACTION_STOP_SCAN)
            )
        }
        runCatching { UpdateCancellation.stopAll(context) }
    }
}
