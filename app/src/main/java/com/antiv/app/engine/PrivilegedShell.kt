package com.antiv.app.engine

import android.content.Context
import android.content.pm.PackageManager
import android.os.ParcelFileDescriptor
import android.util.Log
import com.rosan.dhizuku.api.Dhizuku
import com.rosan.dhizuku.api.DhizukuRequestPermissionListener
import moe.shizuku.server.IRemoteProcess
import moe.shizuku.server.IShizukuService
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shell privilegiada para el escaneo avanzado.
 *
 * Protocolo de lectura de archivos: por cada ruta recibida por stdin se imprime
 * `@PATH=<ruta>`, el contenido en base64 (vacío + `@SKIP` si es ilegible) y
 * `@END`. Así un solo proceso sirve muchos archivos y el binario nunca rompe
 * el protocolo (base64 es texto puro).
 */
interface PrivilegedRunner {
    val label: String

    /** Ejecuta un comando y devuelve su stdout (o null si falla). */
    fun runCommand(command: String): String?

    /** Entrega el contenido de cada archivo vía [onFile] (null = ilegible). */
    fun streamFiles(paths: List<String>, onFile: (path: String, bytes: ByteArray?) -> Unit)

    fun cancel()
}

/** Espera máxima del probe de root para que el usuario conteste a Magisk. */
private const val ROOT_CONFIRM_TIMEOUT_MS = 120_000L

/** Tope de tamaño por archivo en el flujo privilegiado (256 MB, como el
 *  escaneo sin privilegios): base64 en memoria de archivos enormes de /data
 *  tumbaría la app por OOM (v1.3.3: con root desaparecía el informe por esto). */
private const val STREAM_MAX_FILE_BYTES = 256L * 1024 * 1024

/** Marcadores del protocolo con un nonce aleatorio por ejecución: ni el
 *  nombre de un archivo ni su contenido pueden falsificarlos (v1.3.14). */
private fun newNonce(): String = java.util.UUID.randomUUID().toString().replace("-", "")

/** Rutas que no se pueden enviar de forma segura por el protocolo de líneas. */
private fun safePaths(paths: List<String>): List<String> =
    paths.filter { it.isNotEmpty() && '\n' !in it && '\r' !in it && '\u0000' !in it }

/** Script que lee rutas por stdin y vuelca su contenido en base64.
 *  v1.3.3: los archivos más grandes que [STREAM_MAX_FILE_BYTES] se marcan
 *  @SKIP en vez de volcarlos (stat existe en toybox desde Android 6).
 *  v1.3.14: los marcadores llevan el nonce de la ejecución. */
private fun streamScript(nonce: String): String =
    "while IFS= read -r p; do printf '@$nonce:PATH=%s\\n' \"\$p\"; " +
        "s=\$(stat -c %s \"\$p\" 2>/dev/null || echo 0); " +
        "if [ \"\$s\" -gt $STREAM_MAX_FILE_BYTES ] 2>/dev/null; then printf '@$nonce:SKIP\\n'; " +
        "else base64 \"\$p\" 2>/dev/null || printf '@$nonce:SKIP\\n'; fi; " +
        "printf '@$nonce:END\\n'; done"

/** Parser compartido de la salida del protocolo base64. */
private object StreamParser {
    fun consume(reader: BufferedReader, nonce: String, onFile: (String, ByteArray?) -> Unit): Int {
        val pathTag = "@$nonce:PATH="
        val skipTag = "@$nonce:SKIP"
        val endTag = "@$nonce:END"
        var current: String? = null
        val buffer = StringBuilder()
        var delivered = 0
        while (true) {
            val line = reader.readLine() ?: break
            when {
                line.startsWith(pathTag) -> {
                    current = line.substring(pathTag.length)
                    buffer.setLength(0)
                }
                line == skipTag -> {
                    current?.let { onFile(it, null) }
                    current = null
                    buffer.setLength(0)
                }
                line == endTag -> {
                    val path = current
                    if (path != null) {
                        onFile(path, decode(buffer))
                        delivered++
                    }
                    current = null
                    buffer.setLength(0)
                }
                current != null -> buffer.append(line)
            }
        }
        return delivered
    }

    private fun decode(buffer: StringBuilder): ByteArray? {
        val text = buffer.toString()
        if (text.isBlank()) return null
        return runCatching { Base64.getMimeDecoder().decode(text) }.getOrNull()
    }
}

/** Runner con root: usa `su -c`. */
class RootRunner : PrivilegedRunner {

    override val label get() = "root"

    private val active = AtomicBoolean(false)
    @Volatile private var process: Process? = null

    private fun spawn(command: String): Process =
        // FIX v1.1.13/1.1.14: ruta absoluta + variante ("-c" / "0 -c") que
        // funcionó en el probe, para que la execución llegue de verdad a
        // Magisk y muestre el diálogo de permiso
        ProcessBuilder(SuLocator.argvFor(command)).start()

    override fun runCommand(command: String): String? = runCatching {
        val proc = spawn(command)
        process = proc
        val output = proc.inputStream.bufferedReader().readText()
        proc.waitFor()
        output
    }.onFailure { Log.w("AntiV", "su falló: ${it.message}") }.getOrNull()
        .also { process = null; active.set(false) }

    override fun streamFiles(paths: List<String>, onFile: (String, ByteArray?) -> Unit) {
        active.set(true)
        runCatching {
            val nonce = newNonce()
            val proc = spawn(streamScript(nonce))
            process = proc
            proc.outputStream.use { stdin ->
                safePaths(paths).forEach { stdin.write((it + "\n").toByteArray()) }
                stdin.flush()
            }
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                StreamParser.consume(reader, nonce, onFile)
            }
        }.onFailure { Log.w("AntiV", "streamFiles(root) falló: ${it.message}") }
        proc_cleanup()
    }

    private fun proc_cleanup() {
        runCatching { process?.destroy() }
        process = null
        active.set(false)
    }

    override fun cancel() {
        active.set(false)
        runCatching { process?.destroy() }
    }
}

/** Runner con Shizuku (ADB inalámbrico o root gestionado por Shizuku). */
class ShizukuRunner : PrivilegedRunner {

    override val label get() = "shizuku"

    @Volatile private var process: IRemoteProcess? = null

    private fun service(): IShizukuService = IShizukuService.Stub.asInterface(Shizuku.getBinder())

    override fun runCommand(command: String): String? = runCatching {
        val proc = service().newProcess(arrayOf("sh", "-c", command), null, null)
        process = proc
        val output = ParcelFileDescriptor.AutoCloseInputStream(proc.inputStream)
            .bufferedReader().readText()
        proc.waitFor()
        output
    }.onFailure { Log.w("AntiV", "Shizuku falló: ${it.message}") }.getOrNull()
        .also { process = null }

    override fun streamFiles(paths: List<String>, onFile: (String, ByteArray?) -> Unit) {
        runCatching {
            val nonce = newNonce()
            val proc = service().newProcess(arrayOf("sh", "-c", streamScript(nonce)), null, null)
            process = proc
            ParcelFileDescriptor.AutoCloseOutputStream(proc.outputStream).use { stdin ->
                safePaths(paths).forEach { stdin.write((it + "\n").toByteArray()) }
                stdin.flush()
            }
            BufferedReader(
                InputStreamReader(ParcelFileDescriptor.AutoCloseInputStream(proc.inputStream))
            ).use { reader ->
                StreamParser.consume(reader, nonce, onFile)
            }
        }.onFailure { Log.w("AntiV", "streamFiles(shizuku) falló: ${it.message}") }
        runCatching { process?.destroy() }
        process = null
    }

    override fun cancel() {
        runCatching { process?.destroy() }
    }
}

/** Runner con Dhizuku (propietario del dispositivo; DhizukuRemoteProcess es un Process estándar). */
class DhizukuRunner : PrivilegedRunner {

    override val label get() = "dhizuku"

    @Volatile private var process: Process? = null

    override fun runCommand(command: String): String? = runCatching {
        val proc = Dhizuku.newProcess(arrayOf("sh", "-c", command), null, null)
        process = proc
        val output = proc.inputStream.bufferedReader().readText()
        proc.waitFor()
        output
    }.onFailure { Log.w("AntiV", "Dhizuku falló: ${it.message}") }.getOrNull()
        .also { process = null }

    override fun streamFiles(paths: List<String>, onFile: (String, ByteArray?) -> Unit) {
        runCatching {
            val nonce = newNonce()
            val proc = Dhizuku.newProcess(arrayOf("sh", "-c", streamScript(nonce)), null, null)
            process = proc
            proc.outputStream.use { stdin ->
                safePaths(paths).forEach { stdin.write((it + "\n").toByteArray()) }
                stdin.flush()
            }
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                StreamParser.consume(reader, nonce, onFile)
            }
        }.onFailure { Log.w("AntiV", "streamFiles(dhizuku) falló: ${it.message}") }
        runCatching { process?.destroy() }
        process = null
    }

    override fun cancel() {
        runCatching { process?.destroy() }
    }
}

/** Resultado del probe de root (disponibilidad + motivo del fallo). */
data class RootProbe(val available: Boolean, val detail: String)

/** Modo privilegiado seleccionable por el usuario en el escaneo avanzado. */
enum class PrivMode { ROOT, SHIZUKU, DHIZUKU }

/** Comprobaciones de disponibilidad de los modos privilegiados. */
object PrivilegedAvailability {

    fun rootAvailable(): Boolean = rootProbe().available

    /**
     * FIX v1.1.15: probe de root MULTI-RUTA y MULTI-FORMA con reporte.
     * Prueba cada binario su existente (y "su" por PATH como último caso)
     * con las dos formas de invocación (`-c` y `0 -c`, la segunda cubre
     * KernelSU). El primer intento espera hasta 120 s el diálogo de Magisk;
     * los siguientes 45 s. Devuelve el detalle de CADA intento para que la
     * pantalla (botón "Comprobar root") muestre qué falló exactamente.
     */
    fun rootProbe(): RootProbe {
        SuLocator.reset()
        val paths = buildList {
            addAll(SuLocator.candidates().filter {
                runCatching { java.io.File(it).exists() }.getOrDefault(false)
            })
            add("su") // último caso: exec por PATH
        }
        if (paths.size == 1) {
            Log.w("AntiV", "ninguna ruta de su existe; solo queda el intento por PATH")
        }
        val notes = ArrayList<String>()
        for (su in paths) {
            for (form in listOf(listOf("-c"), listOf("0", "-c"))) {
                val timeout = if (notes.isEmpty()) ROOT_CONFIRM_TIMEOUT_MS else 45_000L
                try {
                    val proc = ProcessBuilder(buildList { add(su); addAll(form); add("id") }).start()
                    val uid0 = java.util.concurrent.atomic.AtomicBoolean(false)
                    // FIX v1.1.16: captura stderr — el mensaje propio de Magisk
                    // ("permission denied", policy...) aclara el porqué
                    val errText = StringBuilder()
                    val errReader = Thread {
                        runCatching {
                            val chunk = proc.errorStream.bufferedReader().readText()
                            synchronized(errText) { errText.append(chunk.take(200)) }
                        }
                    }
                    errReader.isDaemon = true
                    errReader.start()
                    val reader = Thread {
                        runCatching {
                            uid0.set(
                                proc.inputStream.bufferedReader().readText().contains("uid=0")
                            )
                        }
                    }
                    reader.start()
                    reader.join(timeout)
                    if (reader.isAlive) {
                        proc.destroy()
                        notes.add("$su ${form.joinToString(" ")}: sin respuesta en " +
                            "${timeout / 1000} s (¿diálogo de Magisk sin contestar?)")
                        continue
                    }
                    proc.waitFor()
                    if (uid0.get()) {
                        SuLocator.variant = form
                        SuLocator.lastError = null
                        SuLocator.cachePath(su)
                        Log.i("AntiV", "probe de root OK con $su")
                        return RootProbe(true, "uid=0 vía $su")
                    }
                    val err = synchronized(errText) { errText.toString().trim() }
                    notes.add(
                        "$su ${form.joinToString(" ")}: respuesta sin uid=0 " +
                            "(permiso denegado en el gestor)" +
                            if (err.isBlank()) "" else " — stderr: $err"
                    )
                } catch (e: Exception) {
                    notes.add("$su ${form.joinToString(" ")}: " +
                        "${e.javaClass.simpleName}: ${e.message ?: ""}")
                }
            }
        }
        val detail = if (notes.isEmpty()) "sin intentos posibles" else notes.joinToString(" · ")
        SuLocator.lastError = detail
        Log.w("AntiV", "probe de root falló: $detail")
        return RootProbe(false, detail)
    }

    fun shizukuBinderPresent(): Boolean = runCatching { Shizuku.pingBinder() }.getOrDefault(false)

    fun shizukuGranted(): Boolean = runCatching {
        Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)

    fun shizukuNeedsPermission(): Boolean = runCatching {
        Shizuku.pingBinder() && Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)

    fun requestShizukuPermission(requestCode: Int) {
        runCatching { Shizuku.requestPermission(requestCode) }
    }

    /** true si la app Dhizuku está instalada, activa y el binder responde. */
    fun dhizukuPresent(context: Context): Boolean = runCatching {
        Dhizuku.init(context)
    }.getOrDefault(false)

    /** true si además ya se concedió el permiso de Dhizuku a esta app. */
    fun dhizukuGranted(context: Context): Boolean = runCatching {
        Dhizuku.init(context) && Dhizuku.isPermissionGranted()
    }.getOrDefault(false)

    /** Pide el permiso a Dhizuku (abre su diálogo); resultado por callback. */
    fun requestDhizukuPermission(onResult: (Boolean) -> Unit) {
        runCatching {
            Dhizuku.requestPermission(object : DhizukuRequestPermissionListener() {
                override fun onRequestPermission(grantResult: Int) {
                    onResult(grantResult == PackageManager.PERMISSION_GRANTED)
                }
            })
        }.onFailure {
            Log.w("AntiV", "Dhizuku.requestPermission falló: ${it.message}")
            onResult(false)
        }
    }
}


/**
 * Localiza el binario `su` en las rutas habituales de Magisk/SuperSU.
 *
 * FIX v1.1.13: antes se lanzaba `su` a secas con ProcessBuilder y, si el PATH
 * de la app no lo contenía, la execución fallaba en IOException SIN llegar a
 * abrirse el diálogo de Magisk (el usuario nunca veía el permiso). Ahora se
 * prueba primero la existencia real del binario en /system/bin, /system/xbin,
 * /sbin, /vendor/bin y /su/bin (sin prompt) y se memoriza la ruta válida.
 */
object SuLocator {
    private val CANDIDATES = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/sd/xbin/su",
        "/vendor/bin/su",
        "/su/bin/su"
    )

    @Volatile private var searched = false
    @Volatile private var cached: String? = null

    /** FIX v1.1.14: forma de invocación que funcionó en el probe ("-c" o "0 -c"). */
    @Volatile var variant: List<String>? = null

    /** FIX v1.1.14: último error de la execución de su, para diagnosticar en la UI. */
    @Volatile var lastError: String? = null

    /** argv completo para ejecutar un comando con la variante probada. */
    fun argvFor(command: String): List<String> = buildList {
        add(findSu())
        addAll(variant ?: listOf("-c"))
        add(command)
    }

    /** FIX v1.1.15: re-busca su desde cero (Magisk puede montarse después). */
    fun reset() {
        searched = false
        cached = null
        variant = null
        lastError = null
    }

    /** Fija la ruta que funcionó en el probe (evita re-búsquedas). */
    fun cachePath(path: String) {
        searched = true
        cached = path
    }

    /** FIX v1.1.15: rutas candidatas para el diagnóstico del probe. */
    fun candidates(): List<String> = CANDIDATES

    /** Ruta absoluta del binario su (o "su" si solo queda el PATH). */
    fun findSu(): String {
        if (searched) return cached ?: "su"
        val found = CANDIDATES.firstOrNull { runCatching { java.io.File(it).exists() }.getOrDefault(false) }
        cached = found
        searched = true
        if (found == null) {
            Log.w("AntiV", "binario su no encontrado en rutas habituales; se probará por PATH")
        }
        return found ?: "su"
    }
}
