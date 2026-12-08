package com.antiv.app.ui.icons

import androidx.compose.material.icons.Icons
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

/** Iconos propios (v1.4.0): sustituyen a material-icons-extended (30 MB de dex). */
private val cache = HashMap<String, ImageVector>()

private fun icon(name: String, path: String): ImageVector =
    ImageVector.Builder(name, 24.dp, 24.dp, 24f, 24f).addPath(
        PathParser().parsePathString(path).toNodes(), fill = SolidColor(Color.Black)
    ).build()

val Icons.Filled.Shield: ImageVector get() = cache.getOrPut("Shield") { icon("Shield", "M12,1L3,5v6c0,5.55 3.84,10.74 9,12 5.16,-1.26 9,-6.45 9,-12L21,5l-9,-4z") }

val Icons.Filled.Security: ImageVector get() = cache.getOrPut("Security") { icon("Security", "M12,1L3,5v6c0,5.55 3.84,10.74 9,12 5.16,-1.26 9,-6.45 9,-12L21,5l-9,-4zM12,11.99h7c-0.53,4.12 -3.28,7.79 -7,8.94V12H5V6.3l7,-3.11v8.8z") }

val Icons.Filled.Error: ImageVector get() = cache.getOrPut("Error") { icon("Error", "M12,2C6.48,2 2,6.48 2,12s4.48,10 10,10 10,-4.48 10,-10S17.52,2 12,2zM13,17h-2v-2h2v2zM13,13h-2L11,7h2v6z") }

val Icons.Filled.History: ImageVector get() = cache.getOrPut("History") { icon("History", "M13,3c-4.97,0 -9,4.03 -9,9L1,12l3.89,3.89 0.07,0.14L9,12L6,12c0,-3.87 3.13,-7 7,-7s7,3.13 7,7 -3.13,7 -7,7c-1.93,0 -3.68,-0.79 -4.94,-2.06l-1.42,1.42C8.27,19.99 10.51,21 13,21c4.97,0 9,-4.03 9,-9s-4.03,-9 -9,-9zM12,8v5l4.28,2.54 0.72,-1.21 -3.5,-2.08L13.5,8L12,8z") }

val Icons.Filled.FlashOn: ImageVector get() = cache.getOrPut("FlashOn") { icon("FlashOn", "M7,2v11h3v9l7,-12h-4l4,-8z") }

val Icons.Filled.Storage: ImageVector get() = cache.getOrPut("Storage") { icon("Storage", "M2,20h20v-4L2,16v4zM4,17h2v2L4,19v-2zM2,4v4h20L22,4L2,4zM6,7L4,7L4,5h2v2zM2,14h20v-4L2,10v4zM4,11h2v2L4,13v-2z") }

val Icons.Filled.CloudSync: ImageVector get() = cache.getOrPut("CloudSync") { icon("CloudSync", "M12,4C9.11,4 6.6,5.64 5.35,8.04 2.34,8.36 0,10.91 0,14c0,3.31 2.69,6 6,6h13c2.76,0 5,-2.24 5,-5 0,-2.64 -2.05,-4.78 -4.65,-4.96C18.67,6.59 15.64,4 12,4zM19,18H6c-2.21,0 -4,-1.79 -4,-4 0,-2.05 1.53,-3.76 3.56,-3.97l1.07,-0.11 0.5,-0.95C8.08,7.14 9.94,6 12,6c2.62,0 4.88,1.86 5.39,4.43l0.3,1.5 1.53,0.11c1.56,0.1 2.78,1.41 2.78,2.96 0,1.65 -1.35,3 -3,3z") }

val Icons.Filled.Cloud: ImageVector get() = cache.getOrPut("Cloud") { icon("Cloud", "M19.35,10.04C18.67,6.59 15.64,4 12,4 9.11,4 6.6,5.64 5.35,8.04 2.34,8.36 0,10.91 0,14c0,3.31 2.69,6 6,6h13c2.76,0 5,-2.24 5,-5 0,-2.79 -2.05,-5.1 -4.65,-4.96z") }

val Icons.Filled.CloudOff: ImageVector get() = cache.getOrPut("CloudOff") { icon("CloudOff", "M19.35,10.04C18.67,6.59 15.64,4 12,4c-1.48,0 -2.85,0.43 -4.01,1.17l1.46,1.46C10.21,6.23 11.08,6 12,6c3.04,0 5.5,2.46 5.5,5.5v0.5H19c1.66,0 3,1.34 3,3 0,1.13 -0.64,2.11 -1.56,2.62l1.45,1.45C23.16,18.16 24,16.68 24,15c0,-2.64 -2.05,-4.78 -4.65,-4.96zM3,5.27l2.75,2.74C2.56,8.15 0,10.77 0,14c0,3.31 2.69,6 6,6h11.73l2,2L21,20.73 4.27,4 3,5.27zM7.73,10l8,8H6c-2.21,0 -4,-1.79 -4,-4s1.79,-4 4,-4h1.73z") }

val Icons.Filled.FilterList: ImageVector get() = cache.getOrPut("FilterList") { icon("FilterList", "M10,18h4v-2h-4v2zM3,6v2h18L21,6L3,6zM6,13h12v-2L6,11v2z") }

/** v1.4.5: iconos reales de Wi-Fi y datos móviles para los botones del
 * cortafuegos (estado ACTIVO; el bloqueado sigue con el prohibido). */
val Icons.Filled.Wifi: ImageVector get() = cache.getOrPut("Wifi") { icon("Wifi", "M1,9l2,2c4.97,-4.97 13.03,-4.97 18,0l2,-2C16.93,2.93 7.07,2.93 1,9zM9,17l3,3 3,-3c-1.66,-1.66 -4.34,-1.66 -6,0zM5,13l2,2c2.76,-2.76 7.24,-2.76 10,0l2,-2C15.14,9.14 8.86,9.14 5,13z") }

val Icons.Filled.SignalCellular: ImageVector get() = cache.getOrPut("SignalCellular") { icon("SignalCellular", "M2,22h20L22,2z") }

/** v1.3.35: iconos reales de red local (casa) y servidor, mismo estilo. */
val Icons.Filled.Home: ImageVector get() = cache.getOrPut("Home") { icon("Home", "M10,20v-6h4v6h5v-8h3L12,3 2,12h3v8z") }

val Icons.Filled.Dns: ImageVector get() = cache.getOrPut("Dns") { icon("Dns", "M20,13H4c-0.55,0 -1,0.45 -1,1v6c0,0.55 0.45,1 1,1h16c0.55,0 1 -0.45,1 -1v-6C21,13.45 20.55,13 20,13zM7,19c-1.1,0 -2,-0.9 -2,-2s0.9,-2 2,-2 2,0.9 2,2 -0.9,2 -2,2zM20,3H4C3.45,3 3,3.45 3,4v6c0,0.55 0.45,1 1,1h16c0.55,0 1 -0.45,1 -1V4C21,3.45 20.55,3 20,3zM7,9C5.9,9 5,8.1 5,7s0.9,-2 2,-2 2,0.9 2,2 -0.9,2 -2,2z") }

/** v1.3.37: icono real de Bluetooth (la "B" runica) para el acceso por app. */
val Icons.Filled.Bluetooth: ImageVector get() = cache.getOrPut("Bluetooth") { icon("Bluetooth", "M17.71,7.71L12,2h-1v7.59L6.41,5 5,6.41 10.59,12 5,17.59 6.41,19 11,14.41L11,22h1l5.71,-5.71 -4.3,-4.29 4.3,-4.29zM13,5.83l1.88,1.88L13,9.59L13,5.83zM13,18.17v-3.76l1.88,1.88L13,18.17z") }

/** v1.3.37: icono real de ubicacion (chincheta) para el acceso GPS por app. */
val Icons.Filled.LocationOn: ImageVector get() = cache.getOrPut("LocationOn") { icon("LocationOn", "M12,2C8.13,2 5,5.13 5,9.5c0,5.25 7,13 7,13s7,-7.75 7,-13C19,5.13 15.87,2 12,2zM12,11.5c-1.1,0 -2,-0.9 -2,-2s0.9,-2 2,-2 2,0.9 2,2 -0.9,2 -2,2z") }

