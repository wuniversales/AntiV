package com.antiv.app.util

import java.text.NumberFormat
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

/** Utilidades de formato para fechas, horas y contadores grandes. */
object Formatters {

    private val dateTimeFormatter = DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM)
    private val timeFormatter = DateTimeFormatter.ofPattern("HH:mm")

    fun dateTime(epochMillis: Long, locale: Locale = Locale.getDefault()): String {
        val local = LocalDateTime.ofInstant(Instant.ofEpochMilli(epochMillis), ZoneId.systemDefault())
        return local.format(dateTimeFormatter.withLocale(locale))
    }

    fun time(hour: Int, minute: Int, locale: Locale = Locale.getDefault()): String =
        LocalDateTime.of(2024, 1, 1, hour.coerceIn(0, 23), minute.coerceIn(0, 59))
            .format(timeFormatter.withLocale(locale))

    /** 12_400 -> "12.4 k", 8_600_000 -> "8.6 M" (según el locale). */
    fun compactCount(count: Long, locale: Locale = Locale.getDefault()): String {
        val nf = NumberFormat.getNumberInstance(locale)
        nf.maximumFractionDigits = 1
        return when {
            count >= 1_000_000 -> "${nf.format(count / 1_000_000.0)} M"
            count >= 1_000 -> "${nf.format(count / 1_000.0)} k"
            else -> nf.format(count)
        }
    }

    fun bytes(bytes: Long, locale: Locale = Locale.getDefault()): String {
        val nf = NumberFormat.getNumberInstance(locale)
        nf.maximumFractionDigits = 1
        return when {
            bytes >= 1_000_000_000 -> "${nf.format(bytes / 1_000_000_000.0)} GB"
            bytes >= 1_000_000 -> "${nf.format(bytes / 1_000_000.0)} MB"
            bytes >= 1_000 -> "${nf.format(bytes / 1_000.0)} KB"
            else -> "$bytes B"
        }
    }
}
