package com.antiv.app.data

import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.util.zip.CRC32
import java.util.zip.Inflater

/** Cualquier inconsistencia de un .cdiff: el llamante cae a descarga completa. */
class CdiffException(message: String) : Exception(message)

/**
 * Actualizaciones incrementales CDIFF de ClamAV (como freshclam), en lógica
 * pura (sin Android) para poder testearlas.
 *
 * Formato real de un `<db>-<versión>.cdiff` servido por los espejos (no es
 * texto plano): cabecera `ClamAV-Diff:<versión>:<longitud-script>:` seguida
 * del script comprimido con gzip y, tras el miembro gzip, `:<firma digital>`.
 * El script es texto con comandos por línea:
 *
 *   OPEN <db>                                  abre un archivo de firmas
 *   ADD <firma>                                añade al final (al cerrar)
 *   DEL <línea> <prefijo>                      borra la línea (1-based)
 *   XCHG <línea> <prefijo-viejo> <línea-nueva> sustituye la línea
 *   CLOSE                                      aplica DEL/XCHG y luego ADD
 *   MOVE <src> <dst> <ini> <pref-ini> <fin> <pref-fin>
 *                                              mueve el rango ini..fin de
 *                                              src al final de dst
 *   UNLINK <db>                                borra el archivo
 *
 * Semántica (la del cdiff.c de ClamAV): los números de línea se refieren al
 * archivo ANTES de aplicar el bloque OPEN..CLOSE; DEL/XCHG se comprueban por
 * prefijo contra la línea original; los ADD se añaden al final, tras los
 * borrados/cambios. Aquí además se es estricto donde el original era laxo:
 * DEL/XCHG duplicados o sobre la misma línea, líneas fuera de rango,
 * comandos fuera de sitio, nombres con rutas y prefijos que no casan son
 * error ([CdiffException]) y el llamante descarta todo el intento y baja la
 * base completa. La firma digital del cdiff NO se verifica (la app tampoco
 * verifica la del CVD, solo su MD5): la confianza viene de HTTPS + la
 * consistencia de prefijos + la validación de parseo posterior.
 *
 * OJO: aplicar un script no es atómico entre comandos (un OPEN..CLOSE ya
 * aplicado no se deshace si un comando posterior falla). Por eso solo debe
 * aplicarse sobre un directorio temporal desechable, nunca sobre la base
 * instalada.
 */
object Cdiff {

    /** Tope de saltos de versión por intento incremental. */
    const val MAX_STEPS = 30

    /** Topes defensivos: un cdiff diario real pesa KB o pocos MB. */
    const val MAX_CDIFF_BYTES = 32L * 1024 * 1024
    const val MAX_SCRIPT_BYTES = 32 * 1024 * 1024
    private const val MAX_COMMANDS = 2_000_000
    private const val MAX_LINE_CHARS = 1_000_000

    private val DB_NAME = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,99}")

    /** Decisión pura: ¿incremental, ya al día o descarga completa? */
    sealed interface Plan {
        data object UpToDate : Plan
        data class Incremental(val versions: List<Int>) : Plan
        data class Full(val reason: String) : Plan
    }

    /**
     * [localVersion] sale de la cabecera del .cvd instalado y
     * [remoteVersion] de la cabecera remota (Range de 512 bytes): así se
     * sabe la última versión sin adivinarla con un 404, que también podría
     * significar «espejo incompleto». Ante cualquier duda, [Plan.Full].
     */
    fun plan(localVersion: Int?, remoteVersion: Int?, maxSteps: Int = MAX_STEPS): Plan {
        if (localVersion == null || localVersion <= 0) {
            return Plan.Full("sin versión local conocida")
        }
        if (remoteVersion == null || remoteVersion <= 0) {
            return Plan.Full("sin versión remota conocida")
        }
        if (remoteVersion == localVersion) return Plan.UpToDate
        if (remoteVersion < localVersion) {
            return Plan.Full("el espejo anuncia una versión anterior (v$remoteVersion < v$localVersion)")
        }
        val steps = remoteVersion - localVersion
        if (steps > maxSteps) {
            return Plan.Full("demasiadas versiones de salto ($steps > $maxSteps)")
        }
        return Plan.Incremental((localVersion + 1..remoteVersion).toList())
    }

    /**
     * Aplica el .cdiff [file] (contenedor real con cabecera y gzip) sobre
     * los archivos de firmas de [dir]. Exige que la versión declarada en la
     * cabecera sea [expectedVersion], que el script descomprimido mida
     * exactamente lo declarado y que el CRC del gzip coincida.
     */
    fun applyContainer(
        file: File,
        dir: File,
        expectedVersion: Int,
        isCancelled: () -> Boolean = { false }
    ) {
        if (!file.exists() || file.length() == 0L) {
            // Un cdiff de cero bytes es la señal de freshclam para bajar
            // el CVD completo.
            throw CdiffException("cdiff vacío (el espejo pide descarga completa)")
        }
        if (file.length() > MAX_CDIFF_BYTES) {
            throw CdiffException("cdiff demasiado grande (${file.length()} bytes)")
        }
        val bytes = file.readBytes()
        val script = decodeContainer(bytes, expectedVersion)
        applyScript(script, dir, isCancelled)
    }

    /** Desempaqueta y valida el contenedor; devuelve el script en texto. */
    internal fun decodeContainer(bytes: ByteArray, expectedVersion: Int): String {
        val headerPrefix = "ClamAV-Diff:"
        val head = String(bytes, 0, minOf(bytes.size, 64), Charsets.US_ASCII)
        if (!head.startsWith(headerPrefix)) {
            throw CdiffException("el cdiff no empieza por ClamAV-Diff:")
        }
        // Cabecera: ClamAV-Diff:<versión>:<longitud>:<gzip...>
        var colons = 0
        var headerEnd = -1
        for (i in bytes.indices) {
            if (i > 64) break
            if (bytes[i] == ':'.code.toByte() && ++colons == 3) {
                headerEnd = i + 1
                break
            }
        }
        if (headerEnd < 0) throw CdiffException("cabecera cdiff incompleta")
        val fields = String(bytes, 0, headerEnd, Charsets.US_ASCII).split(":")
        val version = fields.getOrNull(1)?.toIntOrNull()
            ?: throw CdiffException("versión cdiff no numérica")
        val scriptLength = fields.getOrNull(2)?.toIntOrNull()
            ?: throw CdiffException("longitud cdiff no numérica")
        if (version != expectedVersion) {
            throw CdiffException("cdiff de la versión $version, se esperaba $expectedVersion")
        }
        if (scriptLength <= 0 || scriptLength > MAX_SCRIPT_BYTES) {
            throw CdiffException("longitud de script cdiff fuera de rango ($scriptLength)")
        }
        val script = gunzipMember(bytes, headerEnd, scriptLength)
        return String(script, Charsets.ISO_8859_1)
    }

    /**
     * Infla UN miembro gzip desde [offset] exigiendo exactamente
     * [expectedLength] bytes de salida, CRC32 e ISIZE correctos, y el
     * remolque `:<firma>` tras el miembro. Se hace a mano con [Inflater]
     * porque GZIPInputStream no deja comprobar qué sobra tras el miembro
     * (la firma) de forma portable.
     */
    private fun gunzipMember(bytes: ByteArray, offset: Int, expectedLength: Int): ByteArray {
        if (bytes.size - offset < 18) throw CdiffException("gzip del cdiff truncado")
        if (bytes[offset] != 0x1f.toByte() || bytes[offset + 1] != 0x8b.toByte()) {
            throw CdiffException("el cuerpo del cdiff no es gzip")
        }
        if (bytes[offset + 2] != 8.toByte()) throw CdiffException("método gzip no soportado")
        val flags = bytes[offset + 3].toInt() and 0xFF
        if (flags and 0xE0 != 0) throw CdiffException("flags gzip reservados en el cdiff")
        var p = offset + 10 // magic, método, flags, mtime(4), xfl, os
        fun need(n: Int) {
            if (p + n > bytes.size) throw CdiffException("cabecera gzip del cdiff truncada")
        }
        if (flags and 0x04 != 0) { // FEXTRA
            need(2)
            val xlen = (bytes[p].toInt() and 0xFF) or ((bytes[p + 1].toInt() and 0xFF) shl 8)
            p += 2
            need(xlen)
            p += xlen
        }
        if (flags and 0x08 != 0) { // FNAME
            while (p < bytes.size && bytes[p] != 0.toByte()) p++
            p++
        }
        if (flags and 0x10 != 0) { // FCOMMENT
            while (p < bytes.size && bytes[p] != 0.toByte()) p++
            p++
        }
        if (flags and 0x02 != 0) { // FHCRC
            need(2)
            p += 2
        }
        if (p >= bytes.size) throw CdiffException("gzip del cdiff sin datos")

        val inflater = Inflater(true)
        try {
            inflater.setInput(bytes, p, bytes.size - p)
            // Un byte extra para detectar scripts más largos de lo declarado
            val out = ByteArray(expectedLength + 1)
            var produced = 0
            while (!inflater.finished()) {
                if (produced >= out.size) {
                    throw CdiffException("el script cdiff supera la longitud declarada")
                }
                val n = try {
                    inflater.inflate(out, produced, out.size - produced)
                } catch (e: java.util.zip.DataFormatException) {
                    throw CdiffException("gzip del cdiff corrupto: ${e.message}")
                }
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) {
                        throw CdiffException("gzip del cdiff truncado")
                    }
                    break
                }
                produced += n
            }
            if (!inflater.finished()) throw CdiffException("gzip del cdiff sin terminar")
            if (produced != expectedLength) {
                throw CdiffException(
                    "el script cdiff mide $produced bytes, la cabecera declara $expectedLength"
                )
            }
            val consumed = (bytes.size - p) - inflater.remaining
            val trailer = p + consumed
            if (trailer + 8 > bytes.size) throw CdiffException("gzip del cdiff sin CRC")
            fun le32(at: Int): Long =
                (bytes[at].toLong() and 0xFF) or
                    ((bytes[at + 1].toLong() and 0xFF) shl 8) or
                    ((bytes[at + 2].toLong() and 0xFF) shl 16) or
                    ((bytes[at + 3].toLong() and 0xFF) shl 24)
            val crc = CRC32().apply { update(out, 0, produced) }.value
            if (le32(trailer) != crc) throw CdiffException("CRC del gzip del cdiff no coincide")
            if (le32(trailer + 4) != expectedLength.toLong()) {
                throw CdiffException("ISIZE del gzip del cdiff no coincide")
            }
            // Tras el miembro debe venir :<firma digital> y nada más
            val rest = String(
                bytes, trailer + 8, bytes.size - (trailer + 8), Charsets.US_ASCII
            ).trimEnd('\n', '\r', ' ')
            if (rest.length < 2 || rest[0] != ':' ||
                rest.substring(1).any { it !in 'A'..'Z' && it !in 'a'..'z' && it !in '0'..'9' &&
                    it != '+' && it != '/' && it != '=' && it != '-' && it != '_' }
            ) {
                throw CdiffException("el cdiff no trae la firma tras el gzip")
            }
            return out.copyOf(produced)
        } finally {
            inflater.end()
        }
    }

    private data class Del(val lineno: Int, val prefix: String)
    private data class Xchg(val lineno: Int, val prefix: String, val newLine: String)

    /**
     * Aplica el script (texto ISO-8859-1, un comando por línea) sobre [dir].
     * Los ADD se vuelcan a un temporal para no cargar un cdiff grande en RAM;
     * DEL/XCHG se procesan en streaming al cerrar cada bloque.
     */
    fun applyScript(script: String, dir: File, isCancelled: () -> Boolean = { false }) {
        if (!dir.isDirectory) throw CdiffException("directorio de firmas inexistente")
        var openDb: String? = null
        var addsFile: File? = null
        var addsWriter: java.io.BufferedWriter? = null
        var addCount = 0
        val dels = ArrayList<Del>()
        val xchgs = ArrayList<Xchg>()
        var commands = 0

        fun closeAddsWriter() {
            runCatching { addsWriter?.close() }
            addsWriter = null
        }
        fun discardAdds() {
            closeAddsWriter()
            addsFile?.delete()
            addsFile = null
            addCount = 0
        }
        fun requireOpen(cmd: String): String =
            openDb ?: throw CdiffException("$cmd sin OPEN previo")
        fun validName(name: String): String {
            if (!DB_NAME.matches(name) || name.contains("..")) {
                throw CdiffException("nombre de base no permitido en cdiff: $name")
            }
            return name
        }
        fun parseLineno(token: String, cmd: String): Int {
            val n = token.toIntOrNull()
            if (n == null || n < 1) throw CdiffException("$cmd con línea no válida: $token")
            return n
        }

        try {
            for (rawLine in script.lineSequence()) {
                val line = rawLine.trimEnd('\r')
                if (line.isEmpty() || line.startsWith("#")) continue
                if (line.length > MAX_LINE_CHARS) {
                    throw CdiffException("línea de cdiff demasiado larga")
                }
                if (line.contains('\u0000')) throw CdiffException("NUL en el script cdiff")
                if (++commands > MAX_COMMANDS) throw CdiffException("demasiados comandos cdiff")
                if (commands % 4096 == 0 && isCancelled()) {
                    throw CdiffException("cancelado")
                }
                val cmd = line.substringBefore(' ')
                val rest = line.substringAfter(' ', "")
                when (cmd) {
                    "OPEN" -> {
                        if (openDb != null) {
                            throw CdiffException("OPEN $rest sin cerrar $openDb")
                        }
                        if (rest.isEmpty() || rest.contains(' ')) {
                            throw CdiffException("OPEN mal formado: $line")
                        }
                        openDb = validName(rest)
                        dels.clear(); xchgs.clear(); discardAdds()
                    }
                    "ADD" -> {
                        requireOpen(cmd)
                        if (rest.isEmpty()) throw CdiffException("ADD sin firma")
                        if (addsWriter == null) {
                            addsFile = File.createTempFile(".cdiff-add-", ".tmp", dir)
                            addsWriter = addsFile!!.bufferedWriter(Charsets.ISO_8859_1)
                        }
                        addsWriter!!.write(rest)
                        addsWriter!!.write("\n")
                        addCount++
                    }
                    "DEL" -> {
                        requireOpen(cmd)
                        val lineno = parseLineno(rest.substringBefore(' '), cmd)
                        val prefix = rest.substringAfter(' ', "")
                        if (prefix.isEmpty()) throw CdiffException("DEL sin prefijo")
                        dels += Del(lineno, prefix)
                    }
                    "XCHG" -> {
                        requireOpen(cmd)
                        val parts = rest.split(' ', limit = 3)
                        if (parts.size < 3 || parts[1].isEmpty() || parts[2].isEmpty()) {
                            throw CdiffException("XCHG mal formado: $line")
                        }
                        xchgs += Xchg(parseLineno(parts[0], cmd), parts[1], parts[2])
                    }
                    "CLOSE" -> {
                        val db = requireOpen(cmd)
                        if (rest.isNotEmpty()) throw CdiffException("CLOSE con argumentos")
                        closeAddsWriter()
                        applyClose(dir, db, dels, xchgs, addsFile, addCount, isCancelled)
                        openDb = null
                        dels.clear(); xchgs.clear(); discardAdds()
                    }
                    "MOVE" -> {
                        if (openDb != null) throw CdiffException("MOVE con $openDb abierto")
                        val parts = rest.split(' ')
                        if (parts.size != 6) throw CdiffException("MOVE mal formado: $line")
                        applyMove(
                            dir,
                            validName(parts[0]), validName(parts[1]),
                            parseLineno(parts[2], cmd), parts[3],
                            parseLineno(parts[4], cmd), parts[5],
                            isCancelled
                        )
                    }
                    "UNLINK" -> {
                        if (openDb != null) throw CdiffException("UNLINK con $openDb abierto")
                        if (rest.isEmpty() || rest.contains(' ')) {
                            throw CdiffException("UNLINK mal formado: $line")
                        }
                        val target = File(dir, validName(rest))
                        if (!target.isFile || !target.delete()) {
                            throw CdiffException("UNLINK de un archivo inexistente: $rest")
                        }
                    }
                    else -> throw CdiffException("comando cdiff desconocido: $cmd")
                }
            }
            if (openDb != null) throw CdiffException("cdiff termina con $openDb sin cerrar")
        } finally {
            discardAdds()
        }
    }

    /** Aplica un bloque OPEN..CLOSE: primero DEL/XCHG, después los ADD. */
    private fun applyClose(
        dir: File,
        db: String,
        dels: List<Del>,
        xchgs: List<Xchg>,
        addsFile: File?,
        addCount: Int,
        isCancelled: () -> Boolean
    ) {
        val target = File(dir, db)
        if (dels.isNotEmpty() || xchgs.isNotEmpty()) {
            if (!target.isFile) {
                throw CdiffException("DEL/XCHG sobre $db, que no existe")
            }
            val sortedDels = dels.sortedBy { it.lineno }
            val sortedXchgs = xchgs.sortedBy { it.lineno }
            // Duplicados o DEL+XCHG sobre la misma línea: ambiguo, error
            val seen = HashSet<Int>()
            for (d in sortedDels) {
                if (!seen.add(d.lineno)) {
                    throw CdiffException("DEL duplicado en $db línea ${d.lineno}")
                }
            }
            for (x in sortedXchgs) {
                if (!seen.add(x.lineno)) {
                    throw CdiffException("DEL/XCHG duplicado en $db línea ${x.lineno}")
                }
            }
            val tmp = File.createTempFile(".cdiff-close-", ".tmp", dir)
            try {
                var delIdx = 0
                var xchgIdx = 0
                var lineno = 0
                BufferedReader(
                    InputStreamReader(FileInputStream(target), Charsets.ISO_8859_1), 64 * 1024
                ).use { reader ->
                    tmp.bufferedWriter(Charsets.ISO_8859_1).use { writer ->
                        while (true) {
                            val line = reader.readLine() ?: break
                            lineno++
                            if (lineno % 65536 == 0 && isCancelled()) {
                                throw CdiffException("cancelado")
                            }
                            val del = sortedDels.getOrNull(delIdx)
                            val xchg = sortedXchgs.getOrNull(xchgIdx)
                            when {
                                del != null && del.lineno == lineno -> {
                                    if (!line.startsWith(del.prefix)) {
                                        throw CdiffException(
                                            "DEL no casa en $db línea $lineno"
                                        )
                                    }
                                    delIdx++
                                }
                                xchg != null && xchg.lineno == lineno -> {
                                    if (!line.startsWith(xchg.prefix)) {
                                        throw CdiffException(
                                            "XCHG no casa en $db línea $lineno"
                                        )
                                    }
                                    writer.write(xchg.newLine)
                                    writer.write("\n")
                                    xchgIdx++
                                }
                                else -> {
                                    writer.write(line)
                                    writer.write("\n")
                                }
                            }
                        }
                    }
                }
                if (delIdx < sortedDels.size || xchgIdx < sortedXchgs.size) {
                    val missing = listOfNotNull(
                        sortedDels.getOrNull(delIdx)?.lineno,
                        sortedXchgs.getOrNull(xchgIdx)?.lineno
                    ).min()
                    throw CdiffException(
                        "DEL/XCHG fuera de rango en $db (línea $missing, el archivo tiene $lineno)"
                    )
                }
                replaceFile(tmp, target)
            } finally {
                tmp.delete()
            }
        }
        if (addCount > 0 && addsFile != null) {
            appendFile(addsFile, target, isCancelled)
        }
    }

    /**
     * MOVE: mueve las líneas [start]..[end] de [src] al final de [dst]
     * (creándolo si no existe), comprobando los prefijos de la primera y la
     * última. A diferencia del cdiff.c original, si el prefijo final no
     * casa, [dst] queda intacto (se valida sobre temporales).
     */
    private fun applyMove(
        dir: File,
        src: String,
        dst: String,
        start: Int,
        startPrefix: String,
        end: Int,
        endPrefix: String,
        isCancelled: () -> Boolean
    ) {
        if (src == dst) throw CdiffException("MOVE sobre el mismo archivo ($src)")
        if (end < start) throw CdiffException("MOVE con fin < inicio ($end < $start)")
        if (startPrefix.isEmpty() || endPrefix.isEmpty()) {
            throw CdiffException("MOVE sin prefijos")
        }
        val srcFile = File(dir, src)
        val dstFile = File(dir, dst)
        if (!srcFile.isFile) throw CdiffException("MOVE desde $src, que no existe")
        val tmpSrc = File.createTempFile(".cdiff-move-src-", ".tmp", dir)
        val tmpMoved = File.createTempFile(".cdiff-move-dst-", ".tmp", dir)
        try {
            var lineno = 0
            var moved = 0
            BufferedReader(
                InputStreamReader(FileInputStream(srcFile), Charsets.ISO_8859_1), 64 * 1024
            ).use { reader ->
                tmpSrc.bufferedWriter(Charsets.ISO_8859_1).use { keep ->
                    tmpMoved.bufferedWriter(Charsets.ISO_8859_1).use { move ->
                        while (true) {
                            val line = reader.readLine() ?: break
                            lineno++
                            if (lineno % 65536 == 0 && isCancelled()) {
                                throw CdiffException("cancelado")
                            }
                            when {
                                lineno == start -> {
                                    if (!line.startsWith(startPrefix)) {
                                        throw CdiffException(
                                            "MOVE no casa al inicio en $src línea $lineno"
                                        )
                                    }
                                    move.write(line); move.write("\n"); moved++
                                }
                                lineno in (start + 1)..end -> {
                                    if (lineno == end && !line.startsWith(endPrefix)) {
                                        throw CdiffException(
                                            "MOVE no casa al final en $src línea $lineno"
                                        )
                                    }
                                    move.write(line); move.write("\n"); moved++
                                }
                                else -> {
                                    keep.write(line); keep.write("\n")
                                }
                            }
                        }
                    }
                }
            }
            if (lineno < end) {
                throw CdiffException(
                    "MOVE fuera de rango en $src (fin $end, el archivo tiene $lineno líneas)"
                )
            }
            if (start == end) {
                // El prefijo final es el de la misma línea: también debe casar
                // (ya se comprobó el inicial; se exige el final sobre el movido)
                val only = tmpMoved.bufferedReader(Charsets.ISO_8859_1).use { it.readLine() }
                if (only == null || !only.startsWith(endPrefix)) {
                    throw CdiffException("MOVE no casa al final en $src línea $end")
                }
            }
            if (moved != end - start + 1) {
                throw CdiffException("MOVE movió $moved líneas, se esperaban ${end - start + 1}")
            }
            appendFile(tmpMoved, dstFile, isCancelled)
            replaceFile(tmpSrc, srcFile)
        } finally {
            tmpSrc.delete()
            tmpMoved.delete()
        }
    }

    /** Añade [source] al final de [target], separando líneas si hace falta. */
    private fun appendFile(source: File, target: File, isCancelled: () -> Boolean) {
        val needsNewline = target.isFile && target.length() > 0 && run {
            java.io.RandomAccessFile(target, "r").use { raf ->
                raf.seek(raf.length() - 1)
                raf.read() != '\n'.code
            }
        }
        FileOutputStream(target, true).use { out ->
            if (needsNewline) out.write('\n'.code)
            FileInputStream(source).use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    if (isCancelled()) throw CdiffException("cancelado")
                    val n = input.read(buffer)
                    if (n < 0) break
                    out.write(buffer, 0, n)
                }
            }
        }
    }

    private fun replaceFile(tmp: File, target: File) {
        if (target.exists() && !target.delete()) {
            throw CdiffException("no se pudo sustituir ${target.name}")
        }
        if (!tmp.renameTo(target)) {
            tmp.copyTo(target, overwrite = true)
            tmp.delete()
        }
    }
}
