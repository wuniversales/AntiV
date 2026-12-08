package com.antiv.app.util

import android.content.Context
import com.antiv.app.engine.AppTarget

/**
 * Inventario de apps instaladas para los escaneos de la interfaz
 * (delega en [com.antiv.app.engine.InstalledAppsProvider]).
 */
object AppInventory {

    fun installedApps(context: Context): List<AppTarget> =
        com.antiv.app.engine.InstalledAppsProvider.installedApps(context)
}
