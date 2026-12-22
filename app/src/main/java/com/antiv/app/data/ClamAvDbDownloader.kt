package com.antiv.app.data

import com.antiv.app.CrashReporter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.net.URI
import java.util.concurrent.TimeUnit

/**
 * Descarga las bases oficiales de ClamAV (main.cvd, daily.cvd) y una fuente
 * personalizada opcional, validando el formato y probando varios servidores
 * en cascada (espejos).
 *
 * FIX v1.1.10 (actualización de la base de datos):
 *  - Los .cvd oficiales NO son gzip puro: llevan una cabecera de texto
 *    "ClamAV-VDB:..." y después el gzip con el tar de bases. La validación
 *    antigua exigía gzip en el byte 0 y rechazaba TODA descarga correcta
 *    ("no es una base ClamAV válida"). Ahora se aceptan: CVD oficial, gzip
 *    (.cvd.gz), firmas planas (.hdb/.hsb) y se rechazan páginas HTML.
 *  - Espejos: si database.clamav.net limita la descarga (HTTP 429/403) o no
 *    responde, se prueba el siguiente servidor verificado automáticamente.
 *    Espejos verificados a mano en la v1.1.10 (mismo contenido byte a byte):
 *      - https://database.clamav.net        (oficial, CDN Cloudflare)
 *      - https://mirror.truenetwork.ru/clamav
 */
class ClamAvDbDownloader {

    data class Progress(val file: String, val downloadedBytes: Long, val totalBytes: Long)

    private val client = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(300, TimeUnit.SECONDS)
        // v1.4.1: tope TOTAL por intento (10 min): un servidor lento que manda
        // un byte cada poco ya no puede dejar la actualización colgada para
        // siempre; al saltar el tope el error llega al informe de la descarga
        .callTimeout(600, TimeUnit.SECONDS)
        .dns(FallbackDns)
        .build()

    companion object {
        /** Llamada HTTP en curso: "Detener" la cancela en caliente (v1.4.2). */
        @Volatile private var activeCall: okhttp3.Call? = null

        /** Cancela la descarga AHORA: cierra el socket y execute()/read() salen
         *  con IOException al instante (antes solo se comprobaba una bandera
         *  cada 64 KB, y un read bloqueado podía tardar hasta 5 min en salir). */
        fun cancelActiveDownload() {
            activeCall?.cancel()
        }

        /** URL https válida con host (para validar la URL alternativa antes
         *  de guardarla y antes de usarla). Solo https: downloadOne ya lo
         *  exigía, pero la validación aceptaba http y el error salía tarde. */
        fun isValidHttpUrl(u: String): Boolean = runCatching {
            val uri = java.net.URI(u.trim())
            uri.scheme == "https" && !uri.host.isNullOrBlank()
        }.getOrDefault(false)

        /**
         * Servidores que sirven las bases de ClamAV, en orden de preferencia.
         * El oficial primero; los espejos se prueban en cascada si falla.
         */
        val DB_MIRRORS = listOf(
            "https://database.clamav.net",
            "https://mirror.truenetwork.ru/clamav"
        )

        private const val MAIN_PATH = "/main.cvd"
        private const val DAILY_PATH = "/daily.cvd"

        private const val MAGIC_GZIP_0 = 0x1f
        private const val MAGIC_GZIP_1 = 0x8b

        /**
         * FIX del error 403: database.clamav.net (Cloudflare) rechaza peticiones
         * con User-Agent genérico y solo acepta clientes ClamAV identificados.
         * Verificado: "ClamAV/1.4.2/27000" → 200/206; UA por defecto → 403.
         */
        const val USER_AGENT = "ClamAV/1.4.2/27000"

        /** Retry-After (s) del último fallo del CDN, para el reintento programado. */
        @Volatile
        var lastRetryAfterSec: Long = 0

        /** Resumen legible de la última descarga (para Diagnóstico). */
        @Volatile
        var lastSummary: String = ""

        /**
         * v1.3.2: nº de archivos que CAMBIARON de verdad en la última
         * descarga (304 e idénticos no cuentan). 0 → las bases del servidor
         * eran iguales a las instaladas y NO hay que recargar el motor.
         */
        @Volatile
        var lastChangedCount: Int = 0

        /** Espera máxima dentro de la misma sesión por el Retry-After. */
        private const val MAX_SESSION_WAIT_MS = 90_000L

        private val BACKOFF_MS = longArrayOf(2_000, 8_000, 20_000)
    }

    /**
     * Descarga main.cvd y daily.cvd (y [customUrl] si no es nula) a [targetDir].
     * Para cada archivo prueba los espejos de [DB_MIRRORS] en cascada. Devuelve
     * el número de archivos descargados correctamente o error si no bajó ninguno.
     */
    suspend fun downloadAll(
        targetDir: File,
        customUrl: String? = null,
        onProgress: suspend (Progress) -> Unit = {},
        isCancelled: (() -> Boolean)? = null
    ): Result<Int> = withContext(Dispatchers.IO) {
        val cancelledOrThrow = {
            if (isCancelled?.invoke() == true) throw DownloadCancelledException()
        }
        cancelledOrThrow()
        val requests = buildList {
            add("main.cvd" to MAIN_PATH)
            add("daily.cvd" to DAILY_PATH)
        }
        var downloaded = 0
        val errors = ArrayList<String>()

        // v1.3.2: archivos reescritos de verdad (idénticos y 304 no cuentan)
        var changed = 0

        // Comprobación de espacio libre: cada .cvd ocupa ~300 MB en disco
        runCatching {
            val stat = android.os.StatFs(targetDir.absolutePath)
            val existing = requests.sumOf { (name, _) ->
                File(targetDir, name).takeIf { it.exists() }?.length() ?: 0L
            }
            val needed = 320L * 1024 * 1024 * requests.size - existing
            val available = stat.availableBytes
            if (available < needed + 64L * 1024 * 1024) {
                return@withContext Result.failure(
                    Exception(
                        "espacio insuficiente en el dispositivo: se necesitan ~" +
                            "${needed / (1024 * 1024)} MB libres y hay ${available / (1024 * 1024)} MB"
                    )
                )
            }
        }

        lastRetryAfterSec = 0
        lastChangedCount = 0
        val notes = ArrayList<String>()
        for ((name, path) in requests) {
            val target = File(targetDir, name)
            val sources = DB_MIRRORS.map { it.trimEnd('/') + path }
            val fileErrors = ArrayList<String>()
            var ok = false
            var noChange = false
            var identical = false
            for (source in sources) {
                var retryAfterSec = 0L
                for (attempt in 0..2) {
                    if (attempt > 0) {
                        val serverWaitMs = retryAfterSec * 1000
                        retryAfterSec = 0
                        if (serverWaitMs in 1..MAX_SESSION_WAIT_MS) {
                            delay(serverWaitMs)
                        } else {
                            delay(BACKOFF_MS[attempt - 1])
                        }
                    }
                    val attemptResult = downloadOne(source, target, name, onProgress, cancelledOrThrow)
                    if (isCancelled?.invoke() == true) throw DownloadCancelledException()
                    if (attemptResult.result.isSuccess) {
                        ok = true
                        noChange = attemptResult.noChange
                        identical = attemptResult.identical
                    } else {
                        val failure = attemptResult.result.exceptionOrNull()
                        retryAfterSec = attemptResult.retryAfterSec
                        fileErrors.add("${hostOf(source)}: ${failure?.message}")
                        // No reintentar errores deterministas (archivo inválido)
                        if ((failure?.message ?: "").contains("no es una base ClamAV")) {
                            break
                        }
                    }
                    if (ok) break
                }
                if (ok) break
                if (source != sources.last()) delay(1_000) // salta al espejo siguiente
            }
            if (ok) {
                downloaded++
                if (!noChange) changed++
                notes.add(
                    "$name: " + when {
                        identical -> "sin cambios (idéntico)"
                        noChange -> "sin cambios (304)"
                        else -> "descargado (${String.format(java.util.Locale.US, "%.1f MB", target.length() / 1048576.0)})"
                    }
                )
            } else {
                errors.add("$name: " + (fileErrors.lastOrNull() ?: "sin intentos"))
            }
        }

        // Fuente personalizada (única URL, sin espejos)
        var customResult: String? = null
        // v1.4.1: no lanzar la descarga si la URL no es http(s) válida con host
        if (!customUrl.isNullOrBlank() && !isValidHttpUrl(customUrl)) {
            errors.add("custom.cvd: la URL personalizada no es válida " +
                "(debe empezar por https:// y tener un servidor)")
        } else if (!customUrl.isNullOrBlank()) {
            val target = File(targetDir, "custom.cvd")
            var retryAfterSec = 0L
            var ok = false
            var noChange = false
            var identical = false
            for (attempt in 0..2) {
                if (attempt > 0) {
                    val serverWaitMs = retryAfterSec * 1000
                    retryAfterSec = 0
                    if (serverWaitMs in 1..MAX_SESSION_WAIT_MS) {
                        delay(serverWaitMs)
                    } else {
                        delay(BACKOFF_MS[attempt - 1])
                    }
                }
                val attemptResult = downloadOne(customUrl.trim(), target, "custom.cvd", onProgress, cancelledOrThrow)
                if (isCancelled?.invoke() == true) throw DownloadCancelledException()
                if (attemptResult.result.isSuccess) {
                    ok = true
                    noChange = attemptResult.noChange
                    identical = attemptResult.identical
                } else {
                    val failure = attemptResult.result.exceptionOrNull()
                    retryAfterSec = attemptResult.retryAfterSec
                    customResult = failure?.message
                    if ((failure?.message ?: "").contains("no es una base ClamAV")) {
                        break
                    }
                }
                if (ok) break
            }
            if (ok) {
                downloaded++
                if (!noChange) changed++
                notes.add(
                    "custom.cvd: " + when {
                        identical -> "sin cambios (idéntico)"
                        noChange -> "sin cambios (304)"
                        else -> "descargado (${String.format(java.util.Locale.US, "%.1f MB", target.length() / 1048576.0)})"
                    }
                )
            } else {
                errors.add("custom.cvd: ${customResult ?: "sin intentos"}")
            }
        }

        lastSummary = (notes + errors).joinToString("; ")
        lastChangedCount = changed
        CrashReporter.log("descarga ClamAV: ${lastSummary.ifBlank { "sin detalles" }}")
        if (downloaded > 0) Result.success(downloaded)
        else Result.failure(Exception(errors.joinToString("; ").ifBlank { "sin descargas" }))
    }

    private fun hostOf(url: String): String = runCatching { URI(url).host }.getOrNull() ?: url

    /** [identical] v1.3.2: el servidor devolvió el mismo contenido ya descargado. */
    private class Attempt(
        val result: Result<Unit>,
        val retryAfterSec: Long,
        val noChange: Boolean = false,
        val identical: Boolean = false
    )

    /** Descarga un archivo: UA ClamAV, reanudación con Range, 304-skip y validación de formato. */
    private fun downloadOne(
        url: String,
        target: File,
        name: String,
        onProgress: suspend (Progress) -> Unit,
        isCancelled: () -> Unit
    ): Attempt {
        isCancelled()
        // v1.3.14: solo HTTPS (evita que un intermediario sirva firmas manipuladas)
        if (!url.trim().startsWith("https://", ignoreCase = true)) {
            return Attempt(Result.failure(Exception("solo se permiten URLs https")), 0)
        }
        var callRef: okhttp3.Call? = null
        val outcome = runCatching {
            val partFile = File(target.parentFile, "$name.part")
            val resumeFrom = partFile.takeIf { it.exists() && it.length() > 0 }?.length() ?: 0L
            val request = Request.Builder()
                .url(url)
                .header("User-Agent", USER_AGENT)
                .apply {
                    // Si ya tenemos el archivo, el servidor puede responder 304
                    if (target.exists()) {
                        val since = java.text.SimpleDateFormat(
                            "EEE, dd MMM yyyy HH:mm:ss 'GMT'", java.util.Locale.US
                        ).apply { timeZone = java.util.TimeZone.getTimeZone("GMT") }
                            .format(java.util.Date(target.lastModified()))
                        header("If-Modified-Since", since)
                    }
                    // Reanudación: continúa un .part a medias en vez de repetir
                    if (resumeFrom > 0) header("Range", "bytes=$resumeFrom-")
                }
                .build()
            val call = client.newCall(request)
            callRef = call
            activeCall = call
            val response = try {
                call.execute()
            } catch (e: java.net.UnknownHostException) {
                throw Exception(
                    "no se pudo resolver el servidor (DNS). " +
                        "AntiV ya probó el DNS del sistema y el alternativo " +
                        "(1.1.1.1/8.8.8.8): revisa si usas VPN, filtrado o " +
                        "prueba con otra red",
                    e
                )
            }
            response.use { response ->
                if (response.code == 304 && target.exists()) {
                    return Attempt(Result.success(Unit), 0, noChange = true) // sin cambios: reutilizar
                }
                if (response.code == 416 && resumeFrom > 0) {
                    // .part fuera de rango: se descarta y el reintento empieza de cero
                    partFile.delete()
                    return Attempt(Result.failure(Exception("reanudación no válida (HTTP 416)")), 0)
                }
                if (!response.isSuccessful) {
                    val retryAfter = response.header("Retry-After")?.toLongOrNull()
                    val friendly = when (response.code) {
                        429 -> {
                            val waitTxt = if ((retryAfter ?: 0) >= 60) {
                                "el servidor pide esperar ~${(retryAfter ?: 0) / 60} min"
                            } else {
                                "el servidor pide esperar un rato"
                            }
                            "el servidor limitó temporalmente la descarga " +
                                "(HTTP 429); $waitTxt. AntiV probará el siguiente espejo " +
                                "y lo reintentará automáticamente"
                        }
                        403 -> "el servidor rechazó la petición (HTTP 403)"
                        in 500..599 -> "el servidor no responde (HTTP ${response.code})"
                        else -> "HTTP ${response.code}"
                    }
                    return Attempt(Result.failure(Exception(friendly)), retryAfter ?: 0)
                }
                val body = response.body ?: error("respuesta sin cuerpo")
                val appending = response.code == 206 && resumeFrom > 0
                val total = body.contentLength().let { len ->
                    if (len > 0) len + if (appending) resumeFrom else 0 else -1
                }
                val temp = partFile
                var written = if (appending) resumeFrom else 0L
                var lastNotify = 0L
                body.byteStream().use { input ->
                    java.io.FileOutputStream(temp, appending).use { output ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            val read = input.read(buffer)
                            if (read < 0) break
                            // FIX v1.1.13: cancelación en caliente (cada 64 KB)
                            isCancelled()
                            output.write(buffer, 0, read)
                            written += read
                            val now = System.currentTimeMillis()
                            if (now - lastNotify > 400) {
                                lastNotify = now
                                kotlinx.coroutines.runBlocking {
                                    onProgress(Progress(name, written, total))
                                }
                            }
                        }
                    }
                }
                validateDatabaseFile(temp, appending, partFile)
                // v1.3.2: si el archivo del servidor es IDÉNTICO al ya
                // descargado, no se reemplaza: se conserva el original y se
                // marca como "sin cambios" para no recargar el motor
                if (target.exists() && filesIdentical(target, temp)) {
                    temp.delete()
                    return Attempt(Result.success(Unit), 0, noChange = true, identical = true)
                }
                if (!temp.renameTo(target)) {
                    temp.copyTo(target, overwrite = true)
                    temp.delete()
                }
                Unit
            }
        }
        if (activeCall === callRef) activeCall = null
        return Attempt(outcome, 0)
    }

    /**
     * v1.3.2: compara dos archivos byte a byte. Solo se llama con tamaños ya
     * comprobados iguales, así el caso habitual (misma base, ~300 MB) cuesta
     * una lectura secuencial de ambos archivos y evita reescribirlos.
     */
    private fun filesIdentical(a: File, b: File): Boolean {
        if (a.length() != b.length()) return false
        val bufA = ByteArray(64 * 1024)
        val bufB = ByteArray(64 * 1024)
        var identical = true
        a.inputStream().use { ia ->
            b.inputStream().use { ib ->
                while (identical) {
                    val na = ia.read(bufA)
                    val nb = ib.read(bufB)
                    if (na != nb) {
                        identical = false
                        break
                    }
                    if (na <= 0) break // EOF en ambos: idénticos
                    for (i in 0 until na) {
                        if (bufA[i] != bufB[i]) {
                            identical = false
                            break
                        }
                    }
                }
            }
        }
        return identical
    }

    /**
     * FIX v1.1.10: valida el formato de la base descargada. Se acepta si
     * empieza por la cabecera de texto del CVD oficial ("ClamAV-VDB:"), por el
     * magic gzip (variantes .cvd.gz) o si parece firmas planas (.hdb/.hsb). Se
     * rechaza si está vacío o si es una página HTML de error del servidor.
     */
    private fun verifyCvdMd5(temp: File, partFile: File, appending: Boolean) {
        val header = ByteArray(512)
        val md = java.security.MessageDigest.getInstance("MD5")
        val expected: String
        temp.inputStream().use { input ->
            var got = 0
            while (got < 512) {
                val n = input.read(header, got, 512 - got)
                if (n <= 0) break
                got += n
            }
            if (got < 512) {
                if (appending) partFile.delete() else temp.delete()
                error("cabecera CVD incompleta")
            }
            val fields = String(header, Charsets.US_ASCII).trim().split(":")
            expected = fields.getOrNull(5)?.trim()?.lowercase().orEmpty()
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        // Cabecera sin MD5 válido (no es un CVD estándar): no se puede comprobar
        if (expected.length != 32) return
        val actual = md.digest().joinToString("") { "%02x".format(it) }
        if (actual != expected) {
            if (appending) {
                partFile.delete()
                error("MD5 del CVD no coincide al reanudar; se reinicia la descarga")
            }
            temp.delete()
            error("el MD5 de la base no coincide con su cabecera (descarga corrupta o alterada)")
        }
    }

    private fun validateDatabaseFile(temp: File, appending: Boolean, partFile: File) {
        val head = temp.inputStream().use { stream ->
            val headBytes = ByteArray(10)
            val read = stream.read(headBytes)
            if (read < 0) ByteArray(0) else headBytes.copyOf(read)
        }
        val ascii = head.toString(Charsets.US_ASCII)
        val ok = when {
            head.size < 2 -> false
            head[0] == MAGIC_GZIP_0.toByte() && head[1] == MAGIC_GZIP_1.toByte() -> true
            head.size >= 10 && ascii.startsWith("ClamAV-VDB") -> {
                // v1.3.14: integridad del CVD: el MD5 del cuerpo (tras los 512
                // bytes de cabecera) debe coincidir con el de la cabecera.
                // Detecta descargas corruptas o alteradas; no sustituye a la
                // firma digital (dsig) de ClamAV, que requiere su clave pública.
                verifyCvdMd5(temp, partFile, appending)
                true
            }
            ascii.startsWith("<html") || ascii.startsWith("<!doctype") || ascii.startsWith("<") -> false
            // Firmas planas (.hdb/.hsb/.ndb): texto ASCII sin NUL ni binario
            else -> head.all {
                it.toInt() in 0x20..0x7e || it == '\t'.code.toByte() || it == '\r'.code.toByte()
            }
        }
        if (!ok) {
            if (appending) {
                // El .part reanudado quedó corrupto: transitorio, se borra
                // y el reintento descarga desde cero
                partFile.delete()
                error("archivo incompleto al reanudar; se reinicia la descarga")
            }
            temp.delete()
            error("el archivo descargado no es una base ClamAV válida")
        }
    }
}


/** El usuario pulsó "Detener" en la notificación o en la pantalla. */
class DownloadCancelledException : Exception("actualización cancelada por el usuario")
