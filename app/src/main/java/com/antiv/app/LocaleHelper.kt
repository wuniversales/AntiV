package com.antiv.app

import android.content.Context
import android.content.res.Configuration
import android.os.LocaleList
import java.util.Locale

/**
 * Aplica el idioma elegido en Ajustes sin depender de AppCompat:
 * envuelve el contexto de la Activity con una configuración propia.
 */
object LocaleHelper {

    fun wrap(context: Context, languageTag: String?): Context {
        if (languageTag.isNullOrBlank()) return context
        val locale = Locale.forLanguageTag(languageTag)
        Locale.setDefault(locale)
        val config = Configuration(context.resources.configuration)
        config.setLocale(locale)
        config.setLocales(LocaleList(locale))
        return context.createConfigurationContext(config)
    }
}
