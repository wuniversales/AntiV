package com.antiv.app

import android.content.Context
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Registro de errores y crashes (v1.0.1 "arranque blindado"):
 *  - captura las excepciones no gestionadas, escribe un informe y deja que el
 *    proceso muera con normalidad;
 *  - [log] guarda mensajes de diagnóstico en un log rotado;
 *  - [read] devuelve el último informe + cola del log para
 *    Ajustes → Diagnóstico.
 */
object CrashReporter {

    private const val MAX_LOG_BYTES = 256 * 1024
    private const val MAX_REPORTS = 5

    @Volatile
    private var appContext: Context? = null

    fun install(context: Context) {
        appContext = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching { writeReport(throwable) }
            previous?.uncaughtException(thread, throwable)
        }
    }

    private fun reportsDir(): File? = appContext?.let {
        File(it.filesDir, "crash-reports").apply { mkdirs() }
    }

    private fun logFile(): File? = appContext?.let { File(it.filesDir, "app.log") }

    private fun writeReport(throwable: Throwable) {
        val dir = reportsDir() ?: return
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        runCatching {
            File(dir, "crash-$stamp.txt").writeText(buildString {
                appendLine("AntiV crash $stamp")
                appendLine("thread: ${Thread.currentThread().name}")
                appendLine(throwable.stackTraceToString())
                throwable.cause?.let { appendLine("caused by: ${it.stackTraceToString()}") }
            })
            // Conserva solo los últimos informes
            dir.listFiles()?.sortedByDescending { it.name }?.drop(MAX_REPORTS)?.forEach { it.delete() }
        }
    }

    /** Añade una línea al log rotado de diagnóstico. */
    fun log(message: String) {
        val file = logFile() ?: return
        runCatching {
            synchronized(this) {
                if (file.exists() && file.length() > MAX_LOG_BYTES) file.delete()
                file.appendText(
                    SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(Date()) + "  " + message + "\n"
                )
            }
        }
    }

    /**
     * Informe de crash reciente (por fecha de modificación). Si la app murió en
     * los últimos [maxAgeMs] ms, MainActivity lo muestra en pantalla (puerta
     * anti-crash) en lugar de reiniciar en bucle sin ningún mensaje.
     */
    fun lastReportIfRecent(maxAgeMs: Long): String? {
        val dir = reportsDir() ?: return null
        val now = System.currentTimeMillis()
        val latest = dir.listFiles()?.maxByOrNull { it.lastModified() } ?: return null
        if (now - latest.lastModified() > maxAgeMs) return null
        return runCatching { latest.readText() }.getOrNull()
    }

    /** Elimina los informes de crash (al reintentar desde la puerta anti-crash). */
    fun clearRecentReports() {
        reportsDir()?.listFiles()?.forEach { it.delete() }
    }

    /** Borra el registro y los informes ("Limpiar diagnóstico" en Ajustes). */
    fun clear() {
        logFile()?.let { f -> runCatching { f.delete() } }
        reportsDir()?.listFiles()?.forEach { runCatching { it.delete() } }
    }

    /** v1.4.1: diagnóstico COMPLETO para exportar: dispositivo, app.log entero y todos los crashes guardados. */
    fun exportFull(): String = buildString {
        appendLine("AntiV diagnostic export")
        appendLine("date: " + SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date()))
        appendLine("device: ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}")
        appendLine("android: ${android.os.Build.VERSION.RELEASE} (SDK ${android.os.Build.VERSION.SDK_INT})")
        appContext?.let { c ->
            runCatching {
                val pi = c.packageManager.getPackageInfo(c.packageName, 0)
                appendLine("app: ${pi.versionName} (code ${pi.longVersionCode})")
            }
        }
        appendLine()
        val file = logFile()
        appendLine("== app.log ==")
        if (file != null && file.exists()) {
            appendLine(runCatching { file.readText() }.getOrDefault("(ilegible)"))
        } else appendLine("(vacío)")
        appendLine()
        val reports = reportsDir()?.listFiles()?.sortedByDescending { it.name }.orEmpty()
        appendLine("== crashes (${reports.size}) ==")
        reports.forEach { r ->
            appendLine("-- ${r.name} --")
            appendLine(runCatching { r.readText() }.getOrDefault("(ilegible)"))
        }
    }

    /** Cola del log + último informe de crash, para Ajustes → Diagnóstico. */
    fun read(): String = buildString {
        val file = logFile()
        if (file != null && file.exists()) {
            appendLine("== app.log (últimas líneas) ==")
            val lines = runCatching { file.readLines() }.getOrDefault(emptyList())
            lines.takeLast(60).forEach { appendLine(it) }
            appendLine()
        }
        val latest = reportsDir()?.listFiles()?.maxByOrNull { it.name }
        if (latest != null) {
            appendLine("== último crash (${latest.name}) ==")
            appendLine(runCatching { latest.readText() }.getOrDefault("(ilegible)"))
        }
        if (isEmpty()) appendLine("Sin errores registrados.")
    }.take(6000)
}
