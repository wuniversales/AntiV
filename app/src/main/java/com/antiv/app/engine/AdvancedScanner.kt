package com.antiv.app.engine

import android.os.Build
import android.os.Environment
import com.antiv.app.engine.SignatureIndex
import java.io.File

/**
 * Escaneo avanzado del sistema de archivos:
 *  - [scanPlainDirs]: recorre directorios legibles sin privilegios
 *    (/system, /vendor, /product, /apex, /data/app y almacenamiento compartido).
 *  - [scanPrivileged]: recorre TODO el sistema vía shell privilegiada
 *    (Root / Shizuku / Dhizuku) y lee cada archivo por el protocolo base64.
 */
class AdvancedScanner(private val indexProvider: () -> SignatureIndex?) {

    /**
     * Escanea directorios legibles sin privilegios. Devuelve el número de
     * archivos analizados; cada amenaza llega por [onDetections].
     */
    suspend fun scanPlainDirs(
        dirs: List<File>,
        onProgress: suspend (scanned: Int, total: Int, name: String) -> Unit,
        isCancelled: () -> Boolean,
        onDetections: suspend (path: String, sha256: String, signatures: List<String>) -> Unit
    ): Int {
        val files = collectFiles(dirs, isCancelled)
        return scanFiles(files, onProgress, isCancelled, onDetections)
    }

    /**
     * v1.3.4: recorre los directorios y devuelve la LISTA de archivos (sin
     * analizarlos). El escaneo completo la usa antes de empezar para que la
     * barra de progreso muestre el total real (apps + archivos) desde el
     * primer momento.
     */
    suspend fun collectFiles(
        dirs: List<File>,
        isCancelled: () -> Boolean
    ): List<File> {
        val files = ArrayList<File>()
        for (dir in dirs) {
            if (isCancelled()) break
            collectPlain(dir, files, isCancelled)
        }
        return files
    }

    /** Analiza una lista de archivos ya recolectada por [collectFiles]. */
    suspend fun scanFiles(
        files: List<File>,
        onProgress: suspend (scanned: Int, total: Int, name: String) -> Unit,
        isCancelled: () -> Boolean,
        onDetections: suspend (path: String, sha256: String, signatures: List<String>) -> Unit,
        // v1.4.2: solo la cancelación REAL corta la fase; el aborto por Pausar
        // aparca y rehace el archivo en curso desde cero
        isHardCancelled: () -> Boolean = isCancelled,
        onPausePark: (() -> Unit)? = null
    ): Int {
        val index = indexProvider() ?: return 0
        if (index.isEmpty) return 0

        var scanned = 0
        var i = 0
        while (i < files.size) {
            if (isHardCancelled()) break
            if (onPausePark != null && isCancelled()) onPausePark()
            if (isHardCancelled()) break
            val file = files[i]
            if (!file.canRead() || file.length() > MAX_PLAIN_FILE_BYTES) { scanned++; i++; continue }
            val outcome = try {
                FileScanner.scan(file, index, isCancelled)
            } catch (e: FileScanAbortedException) {
                if (isHardCancelled() || onPausePark == null) break
                onPausePark() // abortado por Pausar: espera y rehace ESTE archivo
                continue
            }
            scanned++
            if (outcome.signatures.isNotEmpty()) {
                onDetections(file.absolutePath, outcome.sha256, outcome.signatures)
            }
            onProgress(scanned, files.size, file.name)
            i++
        }
        return scanned
    }

    /**
     * Escaneo completo del dispositivo vía shell privilegiada: lista TODOS los
     * ficheros con `find`, los lee en base64 en lotes y analiza cada uno.
     *
     * v1.3.3: el inventario es IDÉNTICO para los tres modos (root, Shizuku y
     * Dhizuku): mismos directorios (/system /vendor /product /apex /data/app)
     * y mismo tope. Antes se listaba /data entero, que solo root puede leer
     * por completo (/data/data…), así que cada modo anunciaba un total
     * distinto (31675 vs 60000 vs 3620) para el MISMO dispositivo.
     */
    suspend fun scanPrivileged(
        runner: PrivilegedRunner,
        onApps: (Int) -> Unit = {},
        onProgress: suspend (scanned: Int, total: Int, name: String) -> Unit,
        isCancelled: () -> Boolean,
        onDetections: suspend (path: String, sha256: String, signatures: List<String>) -> Unit,
        // v1.4.2: solo la cancelación REAL corta; el aborto por Pausar destruye
        // el lote en curso y lo rehace desde el primer archivo no contado
        isHardCancelled: () -> Boolean = isCancelled,
        onPausePark: (() -> Unit)? = null
    ): PrivilegedScanResult {
        val index = indexProvider() ?: return PrivilegedScanResult()
        if (index.isEmpty) return PrivilegedScanResult()

        // Inventario: mismos directorios y mismo tope para root/Shizuku/Dhizuku
        val listing = runner.runCommand(
            "find /system /vendor /product /apex /data/app -xdev -type f 2>/dev/null | head -n $MAX_PRIVILEGED_FILES"
        ) ?: return PrivilegedScanResult()
        val paths = listing.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("@") }
            .toList()
        if (paths.isEmpty() || isCancelled()) return PrivilegedScanResult()

        // FIX v1.1.19: cancelación POR ARCHIVO — antes solo se comprobaba
        // entre lotes, así que Detener (sobre todo tras Pausar) esperaba a
        // que el lote entero de 150 archivos terminase de llegar por `su`.
        // Ahora cada archivo levanta la bandera, el runner destruye el
        // proceso y el escaneo para al instante.
        var scanned = 0
        var apps = 0
        var offset = 0
        while (offset < paths.size) {
            if (isHardCancelled()) break
            if (onPausePark != null && isCancelled()) onPausePark()
            if (isHardCancelled()) break
            val batch = paths.subList(offset, minOf(offset + BATCH_SIZE, paths.size))
            var batchDone = 0
            try {
                runner.streamFiles(batch) { path, bytes ->
                    if (isCancelled()) throw PrivilegedCancelledException()
                    scanned++
                    batchDone++
                    // v1.3.3: los APK de las apps instaladas (bajo /data/app)
                    // se cuentan como "apps analizadas" en el informe; el resto
                    // son archivos del sistema
                    if (path.startsWith("/data/app/")) { apps++; onApps(apps) }
                    if (bytes != null) {
                        val outcome = FileScanner.scanBytes(path, bytes, index)
                        if (outcome.signatures.isNotEmpty()) {
                            kotlinx.coroutines.runBlocking {
                                onDetections(path, outcome.sha256, outcome.signatures)
                            }
                        }
                    }
                    // FIX v1.1.13: progreso POR ARCHIVO, no por lote. Antes el
                    // contador saltaba en bloques de BATCH_SIZE (100 → 250 de
                    // golpe) en Shizuku/Dhizuku y root.
                    kotlinx.coroutines.runBlocking {
                        onProgress(minOf(scanned, paths.size), paths.size, path.substringAfterLast('/'))
                    }
                }
            } catch (e: PrivilegedCancelledException) {
                runner.cancel()
            }
            if (isHardCancelled()) break
            if (batchDone < batch.size && onPausePark != null && isCancelled()) {
                // v1.4.2: aborto por Pausar (la excepción puede quedar tragada
                // por el runCatching interno del runner; se distingue por las
                // banderas y por los archivos contados). El lote se rehace
                // DESDE el primer archivo no contado: el archivo en curso se
                // reescanea desde cero al Continuar.
                runner.cancel()
                offset += batchDone
                onPausePark()
            } else {
                offset += batch.size
            }
        }
        return PrivilegedScanResult(files = scanned, apps = apps)
    }

    /** Marcador de cancelación dentro del flujo privilegiado (v1.1.19). */
class PrivilegedCancelledException : RuntimeException()

/**
 * v1.3.3: resultado del escaneo privilegiado — archivos analizados en total
 * y cuántos de ellos eran APK de apps instaladas (para el "N apps
 * analizadas" del informe; antes salía SIEMPRE 0 con root/Shizuku/Dhizuku,
 * también al Detener o Pausar+Detener).
 */
data class PrivilegedScanResult(
    val files: Int = 0,
    val apps: Int = 0
)

/** Recolecta recursivamente archivos legibles de un directorio, con tope. */
    private fun collectPlain(dir: File, out: ArrayList<File>, isCancelled: () -> Boolean) {
        if (isCancelled() || out.size >= MAX_PLAIN_FILES) return
        val children = runCatching { dir.listFiles() }.getOrNull() ?: return
        for (child in children) {
            if (isCancelled() || out.size >= MAX_PLAIN_FILES) return
            if (child.isDirectory) {
                collectPlain(child, out, isCancelled)
            } else if (child.isFile && child.length() in 1..MAX_PLAIN_FILE_BYTES) {
                out.add(child)
            }
        }
    }

    companion object {
        /** Directorios del sistema escaneados sin privilegios. */
        val SYSTEM_DIRS = listOf(File("/system"), File("/vendor"), File("/product"), File("/apex"), File("/data/app"))

        /** Almacenamiento compartido (requiere "todos los archivos" en Android 11+). */
        fun sharedStorageDir(): File = Environment.getExternalStorageDirectory()

        /** ¿Tiene la app el permiso especial de "todos los archivos"? */
        fun hasAllFilesAccess(sdkInt: Int): Boolean =
            sdkInt < 30 || runCatching { Environment.isExternalStorageManager() }.getOrDefault(false)

        /** Tope de archivos por tirada sin privilegios (protege batería/tiempo). */
        const val MAX_PLAIN_FILES = 20_000

        /** Tamaño máximo de archivo a analizar sin privilegios. */
        const val MAX_PLAIN_FILE_BYTES = 256L * 1024 * 1024

        /** Tope de archivos en el escaneo privilegiado. */
        const val MAX_PRIVILEGED_FILES = 60_000

        /** Archivos por lote en el protocolo base64 privilegiado. */
        const val BATCH_SIZE = 150
    }
}
