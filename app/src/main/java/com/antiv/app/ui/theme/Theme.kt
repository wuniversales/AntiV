package com.antiv.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.runtime.Composable
import androidx.compose.foundation.isSystemInDarkTheme
import com.antiv.app.data.settings.ThemeMode

val AntiVTypography = Typography()

/**
 * Tema de AntiV con los tres modos pedidos: sistema (por defecto), claro y oscuro.
 */
@Composable
fun AntiVTheme(themeMode: ThemeMode, content: @Composable () -> Unit) {
    val darkTheme = when (themeMode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = AntiVTypography,
        content = content
    )
}
