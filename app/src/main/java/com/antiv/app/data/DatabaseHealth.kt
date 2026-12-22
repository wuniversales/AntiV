package com.antiv.app.data

import java.io.File
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Metadatos REALES de una base ClamAV y salud accionable (lógica pura, sin
 * Android: testeable con kotlinc+JUnit).
 *
 * Las bases oficiales llevan una cabecera de texto de 512 bytes:
 *   ClamAV-VDB:<buildtime>:<version>:<nsigs>:<fl>:<md5>:<dsig>:<builder>:<buildtime_sec>
 * p. ej. "ClamAV-VDB:16 Dec 2025 23-18 +0000:63:3287027:90:<md5>:...:1765927080"
 * (la hora usa '-' en vez de ':' para no romper el split por ':').
 * Hasta ahora la UI solo enseñaba la fecha de DESCARGA (lastUpdateAt), que
 * miente si el espejo sirve una base vieja o la descarga se reanudó de un
 * .part antiguo: la fecha que importa es la de build de la cabecera.
 */
data class CvdHeader(
    /** Versión de la base (campo 2), null si no es numérica. */
    val version: Int?,
    /** Firmas que declara la cabecera (campo 3), null si no es numérico. */
    val signatures: Long?,
    /** Fecha de build en epoch ms (campo 8 si viene; si no, campo 1). */
    val buildTimeMs: Long?
)

object CvdHeaderParser {

    // "16 Dec 2025 23-18 +0000" (mes abreviado en inglés siempre)
    private val buildTimeFormat =
        DateTimeFormatter.ofPattern("d MMM yyyy HH-mm Z", Locale.US)

    /** Parsea la línea de cabecera; null si no es una cabecera ClamAV-VDB. */
    fun parse(headerLine: String): CvdHeader? {
        // La cabecera va rellenada con espacios hasta 512 bytes y puede
        // llevar '\n' tras los campos: nos quedamos con la primera línea.
        val line = headerLine.substringBefore('\n').trim()
        if (!line.startsWith("ClamAV-VDB:")) return null
        val fields = line.split(':')
        val version = fields.getOrNull(2)?.trim()?.toIntOrNull()
        val signatures = fields.getOrNull(3)?.trim()?.toLongOrNull()
        // Campo 8 = buildtime en segundos epoch (el fiable); las cabeceras
        // antiguas pueden no traerlo: entonces se parsea el texto del campo 1.
        val epochSec = fields.getOrNull(8)?.trim()?.toLongOrNull()
        val buildTimeMs = when {
            epochSec != null && epochSec > 0 -> epochSec * 1000
            else -> parseBuildTimeText(fields.getOrNull(1)?.trim().orEmpty())
        }
        return CvdHeader(version, signatures, buildTimeMs)
    }

    private fun parseBuildTimeText(text: String): Long? = runCatching {
        // El desplazamiento "+0000" se separa para parsear fecha+hora y zona
        val zoneStart = text.lastIndexOf(' ')
        if (zoneStart <= 0) return null
        val zone = ZoneOffset.of(text.substring(zoneStart + 1))
        val local = LocalDateTime.parse(
            text.substring(0, zoneStart),
            DateTimeFormatter.ofPattern("d MMM yyyy HH-mm", Locale.US)
        )
        local.toInstant(zone).toEpochMilli()
    }.getOrNull() ?: runCatching {
        // Respaldo: formato completo de una vez
        java.time.ZonedDateTime.parse(text, buildTimeFormat).toInstant().toEpochMilli()
    }.getOrNull()

    /**
     * Lee los primeros 512 bytes de [file] y parsea su cabecera. Null si el
     * archivo no existe o no lleva cabecera (gzip puro .cvd.gz, firmas
     * planas .hdb/.hsb de una fuente personalizada…): en ese caso la UI
     * enseña la fecha del archivo y dice que no hay cabecera, sin inventar
     * versión ni fecha de build.
     */
    fun readHeader(file: File): CvdHeader? = runCatching {
        if (!file.isFile) return null
        val head = ByteArray(512)
        val read = file.inputStream().use { input ->
            var got = 0
            while (got < head.size) {
                val n = input.read(head, got, head.size - got)
                if (n <= 0) break
                got += n
            }
            got
        }
        if (read <= 0) return null
        parse(String(head, 0, read, Charsets.US_ASCII))
    }.getOrNull()
}

/** Una base en disco: presencia, cabecera real y fecha del archivo. */
data class DatabaseFileInfo(
    val name: String,
    val present: Boolean,
    val header: CvdHeader?,
    /** mtime del archivo (fecha de descarga/escritura), 0 si no existe. */
    val fileTimeMs: Long
) {
    /** Fecha que manda para caducidad: build de la cabecera si la hay. */
    val effectiveTimeMs: Long get() = header?.buildTimeMs ?: fileTimeMs
}

/**
 * Caducidad de las bases.
 *
 * Solo daily.cvd tiene veredicto de caducidad: ClamAV la republica a diario
 * (varias veces al día), así que una daily vieja significa que las
 * actualizaciones no están llegando. main.cvd se republica muy de tarde en
 * tarde (la versión 63 lleva años) y custom.cvd depende de la fuente del
 * usuario: avisar por su edad sería un aviso permanente que actualizar no
 * arregla. Su fecha y versión sí se enseñan.
 *
 * Umbral daily: 3 días, o el intervalo de actualización configurado + 24 h
 * de gracia si eso es mayor (quien actualiza cada 7 días a propósito no
 * debe ver el aviso a los 3). Intervalo 0 = solo manual: manda el suelo de
 * 3 días, porque la base sigue caducando aunque no haya agenda.
 */
object DatabaseStaleness {
    const val DAILY_BASE_THRESHOLD_MS = 3L * 24 * 60 * 60 * 1000
    private const val GRACE_MS = 24L * 60 * 60 * 1000

    fun dailyThresholdMs(updateIntervalHours: Int): Long =
        if (updateIntervalHours <= 0) DAILY_BASE_THRESHOLD_MS
        else maxOf(DAILY_BASE_THRESHOLD_MS, updateIntervalHours * 60L * 60 * 1000 + GRACE_MS)

    /** true si daily existe, tiene fecha conocida y supera el umbral. */
    fun isDailyStale(daily: DatabaseFileInfo, updateIntervalHours: Int, nowMs: Long): Boolean {
        if (!daily.present || daily.effectiveTimeMs <= 0) return false
        return nowMs - daily.effectiveTimeMs > dailyThresholdMs(updateIntervalHours)
    }

    /** Edad en días completos (para el texto del aviso), nunca negativa. */
    fun ageDays(effectiveTimeMs: Long, nowMs: Long): Long =
        if (effectiveTimeMs <= 0) 0 else maxOf(0L, (nowMs - effectiveTimeMs) / (24L * 60 * 60 * 1000))
}

/** Destino exacto al que lleva la acción de cada problema de salud. */
enum class HealthTarget {
    /** Pestaña Actualizaciones (descargar bases / listas). */
    UPDATES,
    /** Ajustes → Antivirus → sección Bases de datos de firmas. */
    SETTINGS_DATABASES,
    /** Ajustes → Antivirus → sección Motores en línea. */
    SETTINGS_ONLINE,
    /** Ajustes → Antivirus → sección Modo de escaneo. */
    SETTINGS_SCAN_MODE,
    /** Ajustes → Protección web → sección Protección de URLs. */
    SETTINGS_URL_FILTER,
    /** Pestaña Cortafuegos (interruptor maestro + rearranque). */
    FIREWALL
}

sealed class HealthIssue(val target: HealthTarget) {
    /** Falta main.cvd o daily.cvd en disco. */
    data class DatabaseMissing(val fileName: String) : HealthIssue(HealthTarget.UPDATES)

    /** daily.cvd supera el umbral de caducidad (edad en días). */
    data class DailyStale(val ageDays: Long) : HealthIssue(HealthTarget.UPDATES)

    /** Hay URL de base personalizada configurada pero custom.cvd no está. */
    object CustomDatabaseMissing : HealthIssue(HealthTarget.SETTINGS_DATABASES)

    /** Motor ClamAV local apagado sin ser modo solo-en-línea. */
    object ClamAvEngineOff : HealthIssue(HealthTarget.SETTINGS_DATABASES)

    /** Motores en línea activados que necesitan clave y no la tienen. */
    data class OnlineEnginesWithoutKey(val engineNames: List<String>) :
        HealthIssue(HealthTarget.SETTINGS_ONLINE)

    /** Modo solo-en-línea sin ningún motor en línea activado. */
    object OnlineModeWithoutEngines : HealthIssue(HealthTarget.SETTINGS_SCAN_MODE)

    /** Cortafuegos encendido en ajustes pero el servicio no corre. */
    object FirewallNotRunning : HealthIssue(HealthTarget.FIREWALL)

    /** Protección de URLs encendida pero el filtro no está activo. */
    object UrlFilterNotRunning : HealthIssue(HealthTarget.SETTINGS_URL_FILTER)

    /** Protección de URLs encendida con listas caducadas o sin descargar. */
    object UrlListsStale : HealthIssue(HealthTarget.UPDATES)
}

/** Estado de un motor en línea tal como lo conoce Ajustes. */
data class OnlineEngineState(
    val name: String,
    val enabled: Boolean,
    val needsKey: Boolean,
    val hasKey: Boolean
)

/**
 * Entradas de la salud: SOLO estado que la app conoce de verdad (archivos en
 * disco, ajustes guardados, estado en memoria de los servicios). Nada de
 * inferir "protección apagada a propósito" como problema: un interruptor
 * apagado ya se ve en Inicio; aquí van las inconsistencias (encendido pero
 * no corriendo, activado pero sin clave, base ausente o caducada…).
 */
data class HealthInput(
    val main: DatabaseFileInfo,
    val daily: DatabaseFileInfo,
    val custom: DatabaseFileInfo,
    val customDbConfigured: Boolean,
    val updateIntervalHours: Int,
    val clamavEnabled: Boolean,
    /** "both" | "offline" | "online" */
    val scanMode: String,
    val onlineEngines: List<OnlineEngineState>,
    val firewallEnabled: Boolean,
    val firewallRunning: Boolean,
    val urlFilterEnabled: Boolean,
    /** Modo activo del filtro según su diagnóstico ("" = no activo). */
    val urlFilterActiveMode: String,
    val urlFilterDomainsCount: Long,
    val urlFilterLastUpdateMs: Long,
    val nowMs: Long
)

object HealthCheck {

    /** Mismo umbral que UrlFilterRepository.isStale(): 7 días. */
    const val URL_LISTS_STALE_MS = 7L * 24 * 60 * 60 * 1000

    fun evaluate(input: HealthInput): List<HealthIssue> {
        val issues = mutableListOf<HealthIssue>()

        if (!input.main.present) issues += HealthIssue.DatabaseMissing(input.main.name)
        if (!input.daily.present) {
            issues += HealthIssue.DatabaseMissing(input.daily.name)
        } else if (DatabaseStaleness.isDailyStale(input.daily, input.updateIntervalHours, input.nowMs)) {
            issues += HealthIssue.DailyStale(
                DatabaseStaleness.ageDays(input.daily.effectiveTimeMs, input.nowMs)
            )
        }
        if (input.customDbConfigured && !input.custom.present) {
            issues += HealthIssue.CustomDatabaseMissing
        }

        // Motor local apagado: problema salvo en modo solo-en-línea, donde
        // es la elección coherente del usuario.
        if (!input.clamavEnabled && input.scanMode != "online") {
            issues += HealthIssue.ClamAvEngineOff
        }
        val withoutKey = input.onlineEngines
            .filter { it.enabled && it.needsKey && !it.hasKey }
            .map { it.name }
        if (withoutKey.isNotEmpty()) {
            issues += HealthIssue.OnlineEnginesWithoutKey(withoutKey)
        }
        if (input.scanMode == "online" && input.onlineEngines.none { it.enabled }) {
            issues += HealthIssue.OnlineModeWithoutEngines
        }

        // Encendido en ajustes pero el servicio no corre (lo mató el
        // sistema, falló el arranque, falta el consentimiento VPN…).
        if (input.firewallEnabled && !input.firewallRunning) {
            issues += HealthIssue.FirewallNotRunning
        }
        if (input.urlFilterEnabled) {
            if (input.urlFilterActiveMode.isBlank()) {
                issues += HealthIssue.UrlFilterNotRunning
            }
            if (input.urlFilterDomainsCount == 0L ||
                input.urlFilterLastUpdateMs <= 0 ||
                input.nowMs - input.urlFilterLastUpdateMs > URL_LISTS_STALE_MS
            ) {
                issues += HealthIssue.UrlListsStale
            }
        }
        return issues
    }
}
