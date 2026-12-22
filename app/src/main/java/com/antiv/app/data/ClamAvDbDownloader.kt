package com.antiv.app.data

import com.antiv.app.CrashReporter
import com.antiv.app.engine.CvdDsig
import com.antiv.app.engine.CvdParser
import com.antiv.app.engine.SignatureIndex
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
 * en cascada (espejos). Si ya hay una base oficial instalada, primero se
 * intenta la actualización incremental .cdiff como freshclam (ver
 * [tryIncremental] y [Cdiff]); ante cualquier duda se baja la base completa
 * como siempre. La fuente personalizada nunca va por cdiff.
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

        /**
         * Validación completa de una base oficial en staging recibida por
         * LAN: exactamente la misma que una descargada de internet (MD5
         * de cabecera contra el cuerpo, dsig de ClamAV obligatorio y
         * parseo completo con mínimo de firmas). El emisor LAN no es de
         * confianza; si algo falla, lanza y el staging se descarta.
         */
        fun validateStagedOfficial(staged: File, name: String) {
            val downloader = ClamAvDbDownloader()
            downloader.validateDatabaseFile(
                staged, appending = false, partFile = staged, name = name, requireDsig = true
            )
            downloader.validateParsedSignatures(
                staged, name, appending = false, partFile = staged,
                metaFile = File(staged.parentFile, "$name.lan-meta")
            )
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
        // CDIFF: temporales de un intento incremental interrumpido por un
        // cierre del proceso (pueden ser cientos de MB desempaquetados)
        for (name in listOf("main.cvd", "daily.cvd")) {
            File(targetDir, ".cdiff-$name.tmp").deleteRecursively()
            File(targetDir, "$name.new.body.tmp").delete()
            File(targetDir, "$name.new.pack.tmp").delete()
        }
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
            // RONDA 3: staging (.new) convive con la base actual hasta el commit
            val needed = 320L * 1024 * 1024 * requests.size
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
        val staged = ArrayList<String>()
        var officialOk = 0
        for ((name, path) in requests) {
            val target = DatabaseFiles.stagingFile(targetDir, name)
            val existing = File(targetDir, name)
            // CDIFF: primero el incremental como freshclam (cabecera remota
            // para saber la última versión, cdiffs versión a versión sobre
            // un temporal, reempaquetado a staging y validación de parseo).
            // Ante cualquier duda devuelve Fallback y se sigue con la
            // descarga completa de siempre; el commit de la pareja oficial
            // no cambia (staging .new + .bak + rollback).
            when (val incremental = tryIncremental(
                targetDir, name, path, target, existing, onProgress,
                isCancelled = { isCancelled?.invoke() == true }
            )) {
                is IncrementalOutcome.NoChange -> {
                    downloaded++
                    officialOk++
                    notes.add("$name: ${incremental.note}")
                    continue
                }
                is IncrementalOutcome.Staged -> {
                    downloaded++
                    officialOk++
                    changed++
                    staged += name
                    notes.add("$name: ${incremental.note}")
                    continue
                }
                is IncrementalOutcome.Fallback -> {
                    if (incremental.noteworthy) {
                        notes.add(
                            "$name: incremental no aplicado (${incremental.reason}); " +
                                "descarga completa"
                        )
                    }
                }
            }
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
                    val attemptResult = downloadOne(source, target, existing, name, onProgress, cancelledOrThrow)
                    if (isCancelled?.invoke() == true) throw DownloadCancelledException()
                    if (attemptResult.result.isSuccess) {
                        ok = true
                        noChange = attemptResult.noChange
                        identical = attemptResult.identical
                    } else {
                        val failure = attemptResult.result.exceptionOrNull()
                        retryAfterSec = attemptResult.retryAfterSec
                        if (retryAfterSec > lastRetryAfterSec) lastRetryAfterSec = retryAfterSec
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
                officialOk++
                if (!noChange) {
                    changed++
                    staged += name
                }
                notes.add(
                    "$name: " + when {
                        identical -> "sin cambios (idéntico)"
                        noChange -> "sin cambios (304)"
                        else -> "descargado (${String.format(java.util.Locale.US, "%.1f MB", target.length() / 1048576.0)})"
                    }
                )
            } else {
                target.delete()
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
            val target = DatabaseFiles.stagingFile(targetDir, "custom.cvd")
            val existingCustom = File(targetDir, "custom.cvd")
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
                val attemptResult = downloadOne(customUrl.trim(), target, existingCustom, "custom.cvd", onProgress, cancelledOrThrow)
                if (isCancelled?.invoke() == true) throw DownloadCancelledException()
                if (attemptResult.result.isSuccess) {
                    ok = true
                    noChange = attemptResult.noChange
                    identical = attemptResult.identical
                } else {
                    val failure = attemptResult.result.exceptionOrNull()
                    retryAfterSec = attemptResult.retryAfterSec
                    if (retryAfterSec > lastRetryAfterSec) lastRetryAfterSec = retryAfterSec
                    customResult = failure?.message
                    if ((failure?.message ?: "").contains("no es una base ClamAV")) {
                        break
                    }
                }
                if (ok) break
            }
            if (ok) {
                downloaded++
                if (!noChange) {
                    changed++
                    staged += "custom.cvd"
                }
                notes.add(
                    "custom.cvd: " + when {
                        identical -> "sin cambios (idéntico)"
                        noChange -> "sin cambios (304)"
                        else -> "descargado (${String.format(java.util.Locale.US, "%.1f MB", target.length() / 1048576.0)})"
                    }
                )
            } else {
                target.delete()
                errors.add("custom.cvd: ${customResult ?: "sin intentos"}")
            }
        }

        // RONDA 3: commit atómico de la pareja oficial. Si una base
        // oficial falló, no se confirma nada: las anteriores quedan
        // intactas (antes una corrupta sustituía a la buena y la fecha
        // se movía igual). La personalizada es opcional: su fallo se
        // informa pero no invalida las oficiales.
        val officialComplete = officialOk == requests.size
        if (officialComplete && staged.isNotEmpty() &&
            !DatabaseFiles.commitStaged(targetDir, staged)
        ) {
            errors.add("no se pudieron confirmar las bases descargadas (rollback aplicado)")
            lastSummary = (notes + errors).joinToString("; ")
            lastChangedCount = 0
            CrashReporter.log("descarga ClamAV: $lastSummary")
            return@withContext Result.failure(Exception(errors.joinToString("; ")))
        }
        if (!officialComplete) {
            staged.forEach { DatabaseFiles.stagingFile(targetDir, it).delete() }
            changed = 0
        }
        lastSummary = (notes + errors).joinToString("; ")
        lastChangedCount = changed
        CrashReporter.log("descarga ClamAV: ${lastSummary.ifBlank { "sin detalles" }}")
        if (officialComplete) Result.success(downloaded)
        else Result.failure(Exception(errors.joinToString("; ").ifBlank { "sin descargas" }))
    }

    private fun hostOf(url: String): String = runCatching { URI(url).host }.getOrNull() ?: url

    /** Resultado del intento incremental de una base oficial. */
    private sealed interface IncrementalOutcome {
        /** La cabecera remota anuncia la misma versión que la instalada. */
        data class NoChange(val note: String) : IncrementalOutcome

        /** Base nueva reempaquetada y validada en staging (.new). */
        data class Staged(val note: String) : IncrementalOutcome

        /** No se pudo o no convenía: a descarga completa. */
        data class Fallback(val reason: String, val noteworthy: Boolean) :
            IncrementalOutcome
    }

    /** Cliente para cabeceras/cdiffs: son pequeños, no merecen 10 min. */
    private val shortClient: OkHttpClient by lazy {
        client.newBuilder().callTimeout(180, TimeUnit.SECONDS).build()
    }

    /**
     * Intento incremental de [name] (main.cvd/daily.cvd) como freshclam:
     *
     * 1. Versión local de la cabecera del CVD instalado.
     * 2. Última versión: cabecera remota con `Range: bytes=0-511` sobre el
     *    .cvd del espejo (512 bytes; si el espejo ignora el Range y manda
     *    el archivo entero, se leen solo esos 512 y se cierra). No se
     *    adivina con un 404 de cdiff, que también podría ser un espejo
     *    incompleto y dejaría la base sin actualizar para siempre.
     * 3. Si hay salto de 1..[Cdiff.MAX_STEPS] versiones, se bajan los
     *    `<db>-<versión>.cdiff` exactos (espejo que dio la cabecera primero,
     *    el otro si uno falla), se desempaqueta la base local en un
     *    temporal, se aplican en orden, se reempaqueta a staging con la
     *    cabecera remota y se valida igual que una descarga completa
     *    (formato/MD5 + parseo countOnly de la ronda 3).
     *
     * Cualquier fallo (sin versión, 404, cdiff vacío/corrupto, prefijos que
     * no casan, espacio justo, parseo que no valida) devuelve
     * [IncrementalOutcome.Fallback] y el llamante baja la base completa.
     * El temporal se borra siempre; la base instalada no se toca hasta el
     * commit transaccional de la pareja.
     */
    private suspend fun tryIncremental(
        targetDir: File,
        name: String,
        path: String,
        staging: File,
        existing: File,
        onProgress: suspend (Progress) -> Unit,
        isCancelled: () -> Boolean
    ): IncrementalOutcome {
        if (!existing.isFile) {
            return IncrementalOutcome.Fallback("sin base local", noteworthy = false)
        }
        val localHeader = CvdArchive.readHeader(existing)
            ?: return IncrementalOutcome.Fallback(
                "la base local no es un CVD oficial con versión", noteworthy = true
            )
        var remoteHeader: CvdArchive.Header? = null
        var remoteMirror: String? = null
        var headerError: String? = null
        for (mirror in DB_MIRRORS) {
            if (isCancelled()) throw DownloadCancelledException()
            try {
                remoteHeader = fetchRemoteHeader(mirror.trimEnd('/') + path)
                remoteMirror = mirror
                break
            } catch (e: DownloadCancelledException) {
                throw e
            } catch (e: Exception) {
                // Pausar/detener corta la llamada activa sin marcar
                // isCancelled (la pausa lo hace así): no caer a descarga
                // completa, abortar y que el worker lo trate como pausa
                if (isCancelled() || isCallCancelled(e)) {
                    throw DownloadCancelledException()
                }
                headerError = "${hostOf(mirror)}: ${e.message}"
            }
        }
        val remote = remoteHeader ?: return IncrementalOutcome.Fallback(
            "no se pudo leer la cabecera remota ($headerError)", noteworthy = true
        )
        val versions = when (val plan = Cdiff.plan(localHeader.version, remote.version)) {
            is Cdiff.Plan.UpToDate -> return IncrementalOutcome.NoChange(
                "sin cambios (v${remote.version}, comprobado por cabecera)"
            )
            is Cdiff.Plan.Full ->
                return IncrementalOutcome.Fallback(plan.reason, noteworthy = true)
            is Cdiff.Plan.Incremental -> plan.versions
        }
        // Espacio: desempaquetado (~3-4x el .cvd) + cuerpo reempaquetado +
        // staging conviven un rato. Si no cabe con margen, la descarga
        // completa necesita mucho menos: se cae a ella en vez de fallar.
        val spaceOk = runCatching {
            val available = android.os.StatFs(targetDir.absolutePath).availableBytes
            val estimated = existing.length() * 6 + 128L * 1024 * 1024
            available >= estimated
        }.getOrDefault(false)
        if (!spaceOk) {
            return IncrementalOutcome.Fallback(
                "espacio justo para desempaquetar la base", noteworthy = true
            )
        }

        val base = name.removeSuffix(".cvd")
        val mirrors = listOfNotNull(remoteMirror) +
            DB_MIRRORS.filter { it != remoteMirror }
        val tmpRoot = File(targetDir, ".cdiff-$name.tmp")
        try {
            tmpRoot.deleteRecursively()
            val workDir = File(tmpRoot, "db").apply { mkdirs() }
            val diffDir = File(tmpRoot, "diffs").apply { mkdirs() }
            var downloadedBytes = 0L
            for (version in versions) {
                if (isCancelled()) throw DownloadCancelledException()
                val dest = File(diffDir, "$base-$version.cdiff")
                downloadedBytes += downloadCdiff(
                    mirrors, "/$base-$version.cdiff", dest, name,
                    existing.length(), downloadedBytes, onProgress, isCancelled
                )
                if (downloadedBytes > 64L * 1024 * 1024) {
                    throw CdiffException("los cdiffs suman demasiado")
                }
            }
            if (isCancelled()) throw DownloadCancelledException()
            CvdArchive.unpack(existing, workDir, isCancelled)
            for (version in versions) {
                Cdiff.applyContainer(
                    File(diffDir, "$base-$version.cdiff"), workDir, version, isCancelled
                )
            }
            if (isCancelled()) throw DownloadCancelledException()
            CvdArchive.pack(workDir, staging, remote, remote.version, isCancelled)
            // Misma validación que una descarga completa antes del commit
            // El CVD reempaquetado localmente tras cdiff no lleva dsig de
            // ClamAV (no se finge): se valida formato+MD5+parseo, sin dsig.
            // La autenticidad viene de la base instalada (verificada al
            // descargarse) y de la consistencia de prefijos del cdiff.
            validateDatabaseFile(staging, appending = false, partFile = staging, name = name, requireDsig = false)
            validateParsedSignatures(
                staging, name, appending = false, partFile = staging,
                metaFile = File(tmpRoot, "meta.dummy")
            )
            onProgress(Progress(name, existing.length(), existing.length()))
            val kb = downloadedBytes / 1024
            return IncrementalOutcome.Staged(
                "actualizado por cdiff v${localHeader.version}→v${remote.version} " +
                    "(${versions.size} cdiff, $kb KB descargados)"
            )
        } catch (e: DownloadCancelledException) {
            staging.delete()
            throw e
        } catch (e: Exception) {
            staging.delete()
            if (isCancelled() || isCallCancelled(e)) {
                throw DownloadCancelledException()
            }
            return IncrementalOutcome.Fallback(
                e.message ?: e.javaClass.simpleName, noteworthy = true
            )
        } finally {
            tmpRoot.deleteRecursively()
        }
    }

    /**
     * Cabecera remota de un .cvd: pide solo los primeros 512 bytes con
     * Range y lee como mucho eso aunque el espejo responda 200 con el
     * archivo entero (se cierra la respuesta sin bajarlo).
     */
    private fun fetchRemoteHeader(url: String): CvdArchive.Header {
        val request = Request.Builder()
            .url(url)
            .header("User-Agent", USER_AGENT)
            .header("Range", "bytes=0-${CvdArchive.HEADER_BYTES - 1}")
            .build()
        val call = shortClient.newCall(request)
        activeCall = call
        try {
            call.execute().use { response ->
                if (!response.isSuccessful) {
                    noteRetryAfter(response)
                    throw Exception("HTTP ${response.code}")
                }
                val body = response.body ?: throw Exception("respuesta sin cuerpo")
                val head = ByteArray(CvdArchive.HEADER_BYTES)
                var got = 0
                body.byteStream().use { input ->
                    while (got < head.size) {
                        val n = input.read(head, got, head.size - got)
                        if (n <= 0) break
                        got += n
                    }
                }
                if (got < head.size) throw Exception("cabecera remota incompleta")
                return CvdArchive.parseHeader(head)
                    ?: throw Exception("cabecera remota no válida")
            }
        } finally {
            if (activeCall === call) activeCall = null
        }
    }

    /**
     * Baja un .cdiff probando los espejos en orden (un 404 o un cdiff vacío
     * en uno no descarta el otro). Devuelve los bytes bajados; si ningún
     * espejo lo sirve bien, lanza y el incremental cae a descarga completa.
     */
    private suspend fun downloadCdiff(
        mirrors: List<String>,
        path: String,
        dest: File,
        name: String,
        expectedTotal: Long,
        alreadyDownloaded: Long,
        onProgress: suspend (Progress) -> Unit,
        isCancelled: () -> Boolean
    ): Long {
        var lastError: String? = null
        for (mirror in mirrors) {
            if (isCancelled()) throw DownloadCancelledException()
            val url = mirror.trimEnd('/') + path
            val request = Request.Builder()
                .url(url)
                .header("User-Agent", USER_AGENT)
                .build()
            val call = shortClient.newCall(request)
            activeCall = call
            try {
                call.execute().use { response ->
                    if (!response.isSuccessful) {
                        noteRetryAfter(response)
                        lastError = "${hostOf(url)}: HTTP ${response.code}"
                        return@use
                    }
                    val body = response.body
                    if (body == null) {
                        lastError = "${hostOf(url)}: respuesta sin cuerpo"
                        return@use
                    }
                    if (body.contentLength() > Cdiff.MAX_CDIFF_BYTES) {
                        lastError = "${hostOf(url)}: cdiff demasiado grande"
                        return@use
                    }
                    var written = 0L
                    var lastNotify = 0L
                    body.byteStream().use { input ->
                        java.io.FileOutputStream(dest).use { output ->
                            val buffer = ByteArray(64 * 1024)
                            while (true) {
                                val read = input.read(buffer)
                                if (read < 0) break
                                if (isCancelled()) throw DownloadCancelledException()
                                written += read
                                if (written > Cdiff.MAX_CDIFF_BYTES) {
                                    throw CdiffException("cdiff demasiado grande")
                                }
                                output.write(buffer, 0, read)
                                val now = System.currentTimeMillis()
                                if (now - lastNotify > 400) {
                                    lastNotify = now
                                    onProgress(
                                        Progress(
                                            name,
                                            alreadyDownloaded + written,
                                            expectedTotal
                                        )
                                    )
                                }
                            }
                        }
                    }
                    if (written == 0L) {
                        // Cero bytes = el espejo pide bajar el CVD completo
                        lastError = "${hostOf(url)}: cdiff vacío"
                        dest.delete()
                        return@use
                    }
                    return written
                }
            } catch (e: DownloadCancelledException) {
                dest.delete()
                throw e
            } catch (e: CdiffException) {
                dest.delete()
                throw e
            } catch (e: Exception) {
                dest.delete()
                if (isCancelled() || isCallCancelled(e)) {
                    throw DownloadCancelledException()
                }
                lastError = "${hostOf(url)}: ${e.message}"
            } finally {
                if (activeCall === call) activeCall = null
            }
        }
        throw CdiffException("no se pudo bajar ${path.trimStart('/')} ($lastError)")
    }

    /** OkHttp aborta la llamada cancelada con IOException("Canceled"). */
    private fun isCallCancelled(e: Exception): Boolean =
        e is java.io.IOException && e.message == "Canceled"

    private fun noteRetryAfter(response: okhttp3.Response) {
        val retryAfter = response.header("Retry-After")?.toLongOrNull() ?: 0
        if (retryAfter > lastRetryAfterSec) lastRetryAfterSec = retryAfter
    }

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
        existing: File,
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
            val metaFile = File(target.parentFile, "$name.part.meta")
            val partMeta = metaFile.takeIf { it.exists() }
                ?.let { DatabaseFiles.PartMetadata.decode(runCatching { it.readText() }.getOrDefault("")) }
            // RONDA 3: solo se reanuda un .part de ESTA URL (antes se
            // cosía con cualquier espejo/versión)
            if (partFile.exists() &&
                !DatabaseFiles.canResume(partMeta, url, partFile.length())
            ) {
                partFile.delete()
                metaFile.delete()
            }
            val resumeFrom = partFile.takeIf { it.exists() && it.length() > 0 }?.length() ?: 0L
            val request = Request.Builder()
                .url(url)
                .header("User-Agent", USER_AGENT)
                .apply {
                    if (resumeFrom > 0) {
                        // Reanudación con If-Range: si la versión cambió,
                        // el servidor manda el archivo entero (200)
                        header("Range", "bytes=$resumeFrom-")
                        DatabaseFiles.ifRangeValue(partMeta)?.let { header("If-Range", it) }
                    } else if (existing.exists()) {
                        // 304-skip solo con mtime no futuro (reloj TV)
                        DatabaseFiles.ifModifiedSince(
                            existing.lastModified(), System.currentTimeMillis()
                        )?.let { header("If-Modified-Since", it) }
                    }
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
                if (response.code == 304 && existing.exists() && resumeFrom == 0L) {
                    return Attempt(Result.success(Unit), 0, noChange = true) // sin cambios: reutilizar
                }
                if (response.code == 416 && resumeFrom > 0) {
                    // .part fuera de rango: se descarta y el reintento empieza de cero
                    partFile.delete()
                    metaFile.delete()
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
                if (response.code == 206 && resumeFrom > 0) {
                    val range = response.header("Content-Range").orEmpty()
                    val start = range.substringAfter("bytes ", "")
                        .substringBefore('-').toLongOrNull()
                    if (start != resumeFrom) {
                        partFile.delete()
                        metaFile.delete()
                        return Attempt(
                            Result.failure(Exception("rango de reanudación no válido")), 0
                        )
                    }
                }
                val appending = response.code == 206 && resumeFrom > 0
                val total = body.contentLength().let { len ->
                    if (len > 0) len + if (appending) resumeFrom else 0 else -1
                }
                val temp = partFile
                runCatching {
                    metaFile.writeText(
                        DatabaseFiles.PartMetadata(
                            url = url,
                            etag = response.header("ETag"),
                            lastModified = response.header("Last-Modified"),
                            totalBytes = total
                        ).encode()
                    )
                }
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
                // RONDA 3: tope y longitud exacta (un servidor sin fin
                // llenaba el disco; un cuerpo corto se aceptaba como base)
                if (written > 1024L * 1024 * 1024) {
                    temp.delete(); metaFile.delete()
                    error("la base supera el tamaño máximo (1 GB)")
                }
                if (total > 0 && written != total) {
                    error("descarga incompleta: $written de $total bytes")
                }
                validateDatabaseFile(temp, appending, partFile, name)
                validateParsedSignatures(temp, name, appending, partFile, metaFile)
                // v1.3.2: si el archivo del servidor es IDÉNTICO al ya
                // descargado, no se reemplaza: se conserva el original y se
                // marca como "sin cambios" para no recargar el motor
                if (existing.exists() && filesIdentical(existing, temp)) {
                    temp.delete()
                    metaFile.delete()
                    return Attempt(Result.success(Unit), 0, noChange = true, identical = true)
                }
                // A staging (.new): el commit sobre el definitivo lo hace
                // downloadAll cuando todas las oficiales están validadas
                if (target.exists()) target.delete()
                if (!temp.renameTo(target)) {
                    temp.copyTo(target, overwrite = true)
                    temp.delete()
                }
                metaFile.delete()
                Unit
            }
        }
        if (activeCall === callRef) activeCall = null
        return Attempt(outcome, 0)
    }

    /**
     * RONDA 3: parseo de validación en staging antes del commit. Una
     * base que no parsea (gzip truncado, tar roto, texto basura con
     * cabecera válida) o con firmas ridículas se rechaza y la anterior
     * queda intacta. countOnly: no carga firmas en memoria.
     */
    private fun validateParsedSignatures(
        temp: File, name: String, appending: Boolean, partFile: File, metaFile: File
    ) {
        val builder = SignatureIndex.Builder(SignatureIndex.LoadLimits(0, 0, 0, 0))
        builder.countOnly = true
        val info = CvdParser.parse(temp, name, builder)
        val minimum = DatabaseFiles.minimumSignatures(name)
        if (info == null || info.signatures < minimum) {
            if (appending) partFile.delete() else temp.delete()
            metaFile.delete()
            error(
                "validación de parseo fallida en $name " +
                    "(${info?.signatures ?: 0} firmas, mínimo $minimum)"
            )
        }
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
        a.inputStream().use { ia ->
            b.inputStream().use { ib ->
                while (true) {
                    val na = readFully(ia, bufA)
                    val nb = readFully(ib, bufB)
                    if (na != nb) return false
                    if (na == 0) return true
                    for (i in 0 until na) if (bufA[i] != bufB[i]) return false
                }
            }
        }
    }

    private fun readFully(input: java.io.InputStream, buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read <= 0) break
            offset += read
        }
        return offset
    }

    /**
     * FIX v1.1.10: valida el formato de la base descargada. Se acepta si
     * empieza por la cabecera de texto del CVD oficial ("ClamAV-VDB:"), por el
     * magic gzip (variantes .cvd.gz) o si parece firmas planas (.hdb/.hsb). Se
     * rechaza si está vacío o si es una página HTML de error del servidor.
     */
    private fun verifyCvdMd5(temp: File, partFile: File, appending: Boolean, name: String, requireDsig: Boolean = true) {
        val header = ByteArray(512)
        val md = java.security.MessageDigest.getInstance("MD5")
        val expected: String
        val dsig: String?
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
            dsig = fields.getOrNull(6)?.trim()
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        // RONDA 3: MD5 obligatorio en CVD oficial; antes, mutilar ese
        // campo en la cabecera desactivaba la comprobación en silencio
        if (expected.length != 32 || expected.any { Character.digit(it, 16) < 0 }) {
            if (appending) partFile.delete() else temp.delete()
            error("cabecera CVD sin MD5 válido")
        }
        val actual = md.digest().joinToString("") { "%02x".format(it) }
        if (actual != expected) {
            if (appending) {
                partFile.delete()
                error("MD5 del CVD no coincide al reanudar; se reinicia la descarga")
            }
            temp.delete()
            error("el MD5 de la base no coincide con su cabecera (descarga corrupta o alterada)")
        }
        // Firma dsig de ClamAV obligatoria en las bases oficiales
        // (main.cvd/daily.cvd, también si vienen de un espejo): el MD5
        // solo detecta corrupción, porque quien altera la base puede
        // recalcularlo; el dsig autentica ese MD5 con la clave pública
        // de ClamAV. custom.cvd queda exento a propósito: es una fuente
        // de terceros configurada por el usuario y puede no venir
        // firmada por ClamAV (ver CvdDsig.isOfficialDatabase).
        if (requireDsig && CvdDsig.isOfficialDatabase(name) && !CvdDsig.verify(expected, dsig)) {
            if (appending) {
                partFile.delete()
                error("firma dsig del CVD no válida al reanudar; se reinicia la descarga")
            }
            temp.delete()
            // "no es una base ClamAV" corta los reintentos contra este
            // espejo y pasa al siguiente, como con un formato inválido
            error(
                "la firma dsig de la base no es válida: no es una base ClamAV " +
                    "oficial auténtica (descarga corrupta o alterada)"
            )
        }
    }

    private fun validateDatabaseFile(temp: File, appending: Boolean, partFile: File, name: String, requireDsig: Boolean = true) {
        val head = temp.inputStream().use { stream ->
            val headBytes = ByteArray(10)
            val read = stream.read(headBytes)
            if (read < 0) ByteArray(0) else headBytes.copyOf(read)
        }
        val ascii = head.toString(Charsets.US_ASCII)
        val ok = when {
            head.size < 2 -> false
            head.size >= 10 && ascii.startsWith("ClamAV-VDB") -> {
                // v1.3.14: integridad del CVD: el MD5 del cuerpo (tras los 512
                // bytes de cabecera) debe coincidir con el de la cabecera.
                // En las bases oficiales verifyCvdMd5 exige además la firma
                // dsig de ClamAV sobre ese MD5.
                verifyCvdMd5(temp, partFile, appending, name, requireDsig)
                true
            }
            // Una base oficial sin cabecera CVD (gzip puro, firmas planas)
            // no trae MD5 ni dsig que verificar: se rechaza, o el dsig se
            // podría esquivar sirviendo el mismo contenido sin cabecera.
            // Esas variantes solo se aceptan en la fuente personalizada.
            CvdDsig.isOfficialDatabase(name) -> false
            head[0] == MAGIC_GZIP_0.toByte() && head[1] == MAGIC_GZIP_1.toByte() -> true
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
