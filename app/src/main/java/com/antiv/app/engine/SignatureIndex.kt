package com.antiv.app.engine

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.io.SequenceInputStream
import java.util.zip.GZIPInputStream

/** Una base procesada: [signatures] = firmas válidas leídas; [loaded] = las que
 *  quedaron realmente en el índice tras los topes (neto atribuido a esta base). */
data class DatabaseInfo(val name: String, val signatures: Int, val loaded: Int = 0)

/**
 * Índice de firmas ClamAV en memoria:
 *  - mapas de hash (md5/sha1/sha256, en minúsculas) para firmas .hdb/.hsb;
 *  - patrones hexadecimales para firmas .ndb/.db, buscados con un pre-filtro
 *    de 3 bytes (rápido y con poca memoria) sobre los bytes de cada fichero del APK.
 *
 * Los límites (LoadLimits) priorizan daily.cvd (amenazas recientes) y recortan
 * main.cvd para no superar el heap de los móviles; se documentan en el README.
 */
class SignatureIndex private constructor(
    val md5: Map<String, String>,
    val sha1: Map<String, String>,
    val sha256: Map<String, String>,
    val patterns: List<HexPattern>,
    val infos: List<DatabaseInfo>,
    /** v1.3.14: firmas lógicas y con comodines de Android. */
    val logical: LogicalIndex = LogicalIndex.EMPTY,
    /** Índice en disco con TODAS las firmas hash de main.cvd (híbrido:
     *  daily/custom en memoria, main consultable en disco sin RAM). */
    val diskHashes: DiskHashIndex? = null,
    /** Indicadores extra por paquete/certificado/dominio (Echap, Amnesty,
     *  iRepair, ESET), con procedencia en el nombre de firma. */
    val extraPackages: Map<String, String> = emptyMap(),
    val extraCerts: Map<String, String> = emptyMap(),
    val extraDomains: Map<String, String> = emptyMap()
) {
    val size: Int get() = md5.size + sha1.size + sha256.size + patterns.size +
        logical.size + (diskHashes?.totalHashes ?: 0) +
        extraPackages.size + extraCerts.size + extraDomains.size

    fun lookupPackage(packageName: String): String? = extraPackages[packageName]
    fun lookupDomain(domain: String): String? =
        extraDomains[domain.lowercase().trimEnd('.')]

    /** Busca un hash hex en memoria y, si no está, en el índice en disco. */
    fun lookupHash(hashHex: String): String? {
        val inMemory = when (hashHex.length) {
            32 -> md5[hashHex]; 40 -> sha1[hashHex]; 64 -> sha256[hashHex]
            else -> null
        }
        return inMemory ?: diskHashes?.lookup(hashHex)
    }
    val isEmpty: Boolean get() = size == 0

    data class HexPattern(val name: String, val bytes: ByteArray)

    /** Límites de carga por categoría (protege la memoria del dispositivo).
     *  v1.3.1: ahora el parser SÍ extrae las firmas (antes quedaban vacías),
     *  así que estos límites se alcanzan de verdad; se dimensionan para un
     *  índice de ~185k firmas (~45 MB de heap) priorizando daily.cvd, que
     *  llega completa. */
    data class LoadLimits(
        val maxMd5: Int = 80_000,
        val maxSha1: Int = 60_000,
        val maxSha256: Int = 30_000,
        val maxPatterns: Int = 15_000,
        val maxPatternBytes: Int = 64
    )

    class Builder(private val limits: LoadLimits = LoadLimits()) {
        /** Si no es null, los hashes van a este sumidero (índice en disco de
         *  main.cvd) en vez de a los mapas en memoria con topes. Se activa
         *  solo durante el parseo de main.cvd; patrones y lógicas siguen
         *  en memoria como siempre. */
        var hashSink: ((name: String, hash: String) -> Unit)? = null

        /** RONDA 3: validación de una base recién descargada sin cargarla:
         *  cuenta firmas válidas y descarta todo (memoria ~0). Sin esto,
         *  validar con topes 0 seguía admitiendo el margen extra Android. */
        var countOnly: Boolean = false
        val md5 = LinkedHashMap<String, String>()
        val sha1 = LinkedHashMap<String, String>()
        val sha256 = LinkedHashMap<String, String>()
        val patterns = ArrayList<SignatureIndex.HexPattern>()
        val infos = ArrayList<DatabaseInfo>()
        val logical = ArrayList<LogicalSig>()
        val extraPackages = LinkedHashMap<String, String>()
        val extraCerts = LinkedHashMap<String, String>()
        val extraDomains = LinkedHashMap<String, String>()

        /** Indicador extra deduplicado: la primera procedencia gana. */
        fun addExtra(kind: String, value: String, signatureName: String) {
            if (countOnly) return
            val map = when (kind) {
                "PACKAGE" -> extraPackages
                "CERT_SHA1" -> extraCerts
                "DOMAIN" -> extraDomains
                else -> return
            }
            if (map.size < MAX_EXTRA_INDICATORS) map.putIfAbsent(value, signatureName)
        }

        /** Firmas válidas presentadas al builder (antes de topes/duplicados). */
        var seenSignatures: Int = 0
            private set

        /** Firmas actualmente en el índice en construcción. */
        val currentSize: Int
            get() = md5.size + sha1.size + sha256.size + patterns.size + logical.size +
                extraPackages.size + extraCerts.size + extraDomains.size

        /** v1.3.14: firmas de Android (nombres "Andr…"/"Android…"/"PUA.Andr…")
         *  tienen prioridad: se admiten aunque se haya alcanzado el tope
         *  normal, hasta un margen extra, para que las de otros sistemas
         *  (Win/Linux, que son la mayoría) no desplacen a las útiles. */
        private fun isAndroid(name: String): Boolean = isAndroidSig(name)

        /** Firmas lógicas/con comodines de Android (pocas: ~300 en las bases reales). */
        fun addLogical(sig: LogicalSig) {
            if (sig.name in ignored) return
            seenSignatures++
            if (countOnly) return
            if (logical.size < MAX_LOGICAL) logical.add(sig)
        }

        /** v1.4.1: firmas que ClamAV marca como ignoradas (daily.ign2 / .ign) */
        val ignored = HashSet<String>()

        // Colas FIFO de claves/posiciones de prioridad baja (Win/PE y otros SO)
        // ya admitidas: cuando el tope está lleno y llega una firma útil para
        // Android (o genérica), expulsa a la más antigua de estas en vez de
        // perderse. Sin esto, daily.cvd llenaba los topes con firmas Win.*
        // en orden de archivo y las Android de main.cvd solo entraban por el
        // margen extra. La expulsión mantiene el mismo techo de memoria.
        private val lowMd5 = ArrayDeque<String>()
        private val lowSha1 = ArrayDeque<String>()
        private val lowSha256 = ArrayDeque<String>()
        private val lowPatterns = ArrayDeque<Int>()
        private val patternIndexByHex = HashMap<String, Int>()

        /** ¿Cabe [name] en una categoría con [size] firmas y tope [limit],
         *  expulsando una de prioridad baja si hace falta? Devuelve la clave
         *  a expulsar (hashes) o null si cabe sin expulsar; lanza no: usa
         *  [Admission] para distinguir "no cabe". */
        private sealed interface Admission {
            data object Fits : Admission
            data class EvictHash(val key: String) : Admission
            data object Rejected : Admission
        }

        private fun admissionHash(
            size: Int, limit: Int, name: String,
            map: Map<String, String>, lowQueue: ArrayDeque<String>
        ): Admission {
            if (size < limit) return Admission.Fits
            if (relevance(name) > 0) {
                while (lowQueue.isNotEmpty()) {
                    val victim = lowQueue.removeFirst()
                    val victimName = map[victim] ?: continue
                    if (relevance(victimName) == 0) return Admission.EvictHash(victim)
                }
            }
            // Margen extra solo para Android y solo si no quedaba nada
            // expulsable (todo lo cargado ya es útil): techo de memoria acotado.
            if (isAndroid(name) && size < limit + ANDROID_EXTRA) return Admission.Fits
            return Admission.Rejected
        }

        fun addHash(name: String, hash: String) {
            // FIX v1.4.1: el hash de un contenido VACÍO (md5 d41d8cd9…, etc.)
            // casaba con cualquier entrada vacía de cualquier APK (ClamAV lo
            // evita comprobando también el tamaño, que aquí no se guarda):
            // «Andr.Malware.Android_0294-3» saltaba en casi todas las apps
            if (hash in EMPTY_HASHES) return
            val (map, limit, lowQueue) = when (hash.length) {
                32 -> Triple(md5, limits.maxMd5, lowMd5)
                40 -> Triple(sha1, limits.maxSha1, lowSha1)
                64 -> Triple(sha256, limits.maxSha256, lowSha256)
                else -> return
            }
            if (name in ignored) return
            seenSignatures++
            if (countOnly) return
            hashSink?.let { it(name, hash); return }
            val existing = map[hash]
            if (existing != null) {
                // Mismo hash con nombre más relevante (p. ej. Android frente
                // a Win): se conserva el nombre útil sin gastar memoria.
                if (relevance(name) > relevance(existing)) map[hash] = name
                return
            }
            when (val admission = admissionHash(map.size, limit, name, map, lowQueue)) {
                is Admission.EvictHash -> map.remove(admission.key)
                Admission.Fits -> Unit
                else -> return
            }
            map[hash] = name
            if (relevance(name) == 0) lowQueue.addLast(hash)
        }

        fun addPattern(name: String, hex: String) {
            if (hex.length % 2 != 0 || hex.isEmpty()) return
            // v1.3.1: mínimo de 8 BYTES (16 caracteres hex) por firma, como
            // el ClamAV real: patrones más cortos coinciden casualmente en
            // cualquier archivo grande (un APK de 20 MB tiene 20 millones de
            // posiciones) y producen falsos positivos masivos
            if (hex.length < 16) return
            val bytes = ByteArray(hex.length / 2)
            var ok = true
            for (i in bytes.indices) {
                val high = Character.digit(hex[i * 2], 16)
                val low = Character.digit(hex[i * 2 + 1], 16)
                if (high < 0 || low < 0) { ok = false; break }
                bytes[i] = ((high shl 4) or low).toByte()
            }
            if (!ok || bytes.size > limits.maxPatternBytes || bytes.isEmpty()) return
            if (name in ignored) return
            seenSignatures++
            if (countOnly) return
            val pattern = SignatureIndex.HexPattern(name, bytes)
            // RONDA 2: deduplicar patrones por bytes (daily y main comparten
            // muchos; ocupaban huecos de los 15.000 y duplicaban detecciones)
            val hexKey = hex.lowercase()
            val dupIdx = patternIndexByHex[hexKey]
            if (dupIdx != null && dupIdx in patterns.indices) {
                if (relevance(name) > relevance(patterns[dupIdx].name)) {
                    patterns[dupIdx] = pattern
                }
                return
            }
            if (patterns.size < limits.maxPatterns) {
                if (relevance(name) == 0) lowPatterns.addLast(patterns.size)
                patternIndexByHex[hexKey] = patterns.size
                patterns.add(pattern)
                return
            }
            if (relevance(name) > 0) {
                while (lowPatterns.isNotEmpty()) {
                    val victim = lowPatterns.removeFirst()
                    if (victim in patterns.indices && relevance(patterns[victim].name) == 0) {
                        patternIndexByHex.remove(
                            patterns[victim].bytes.joinToString("") { "%02x".format(it) }
                        )
                        patterns[victim] = pattern // sustitución en el sitio: mismo tamaño
                        patternIndexByHex[hexKey] = victim
                        return
                    }
                }
            }
            if (isAndroid(name) && patterns.size < limits.maxPatterns + ANDROID_EXTRA) {
                patternIndexByHex[hexKey] = patterns.size
                patterns.add(pattern)
            }
        }

        fun addInfo(info: DatabaseInfo) { infos.add(info) }

        fun build(diskHashes: DiskHashIndex? = null): SignatureIndex {
            if (ignored.isNotEmpty()) {
                md5.values.removeAll(ignored)
                sha1.values.removeAll(ignored)
                sha256.values.removeAll(ignored)
                patterns.removeAll { it.name in ignored }
                logical.removeAll { it.name in ignored }
            }
            // copias: seguir usando el builder no debe mutar el índice vivo
            return SignatureIndex(
                HashMap(md5), HashMap(sha1), HashMap(sha256),
                patterns.toList(), infos.toList(),
                if (logical.isEmpty()) LogicalIndex.EMPTY else LogicalIndex(logical.toList()),
                diskHashes,
                HashMap(extraPackages), HashMap(extraCerts), HashMap(extraDomains)
            )
        }
    }

    companion object {
        /** Margen extra por categoría reservado a firmas de Android (v1.3.14). */
        internal const val ANDROID_EXTRA = 50_000
        internal const val MAX_LOGICAL = 5_000
        internal const val MAX_EXTRA_INDICATORS = 100_000

        /** MD5 / SHA-1 / SHA-256 del contenido vacío: nunca son firmas útiles. */
        internal val EMPTY_HASHES = setOf(
            "d41d8cd98f00b204e9800998ecf8427e",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )

        /** ¿El nombre de firma es de Android (Andr.*, PUA.Andr.*, *.Android.*)? */
        fun isAndroidSig(name: String): Boolean {
            val n = name.lowercase()
            // RONDA 2: por tokens; «Andromeda.*» ya no es Android y
            // «Trojan.AndroidOS.*» sí
            return n.startsWith("andr.") || n.startsWith("andr_") ||
                n.startsWith("pua.andr.") || n.contains(".android.") ||
                n.contains(".androidos.") || n.startsWith("android.") ||
                n.startsWith("androidos.")
        }

        /**
         * Relevancia de una firma para Android, para decidir qué se pierde
         * cuando los topes de memoria recortan las bases:
         *  3 = Android; 2 = multiplataforma que puede aparecer en un APK o
         *  archivo del teléfono (Java, JS, HTML, documentos, Unix/Linux,
         *  genéricas Trojan/Worm/PUA sin SO); 0 = de otro sistema operativo
         *  (Win/PE, macOS, etc.): nunca casará con una app Android y es lo
         *  primero que se expulsa. Todo lo demás queda en 1 (desconocida,
         *  se conserva antes que una Win pero no expulsa a nadie salvo a 0).
         */
        fun relevance(name: String): Int {
            if (isAndroidSig(name)) return 3
            val n = name.lowercase()
            val otherOs = listOf(
                "win.", "win32", "win64", "w32.", "w64.", "msil", "pe.", "osx.",
                "macos", "mac.", "dos.", "os2", "freebsd", "solaris", "aix.",
                "hpux", "irix", "sunos", "beos", "amiga", "atarist", "symbian",
                "blackberry", "ios.", "iphone", "wince", "windows"
            )
            if (otherOs.any { n.startsWith(it) || n.contains(".$it") || n.contains(it) && it.length > 4 }) return 0
            val crossPlatform = listOf(
                "java.", "js.", "javascript", "html", "doc.", "pdf.", "rtf.",
                "unix.", "linux.", "elf.", "script", "php.", "perl", "python",
                "trojan.", "worm.", "pua.", "adware", "riskware", "exploit",
                "phishing", "eicar"
            )
            if (crossPlatform.any { n.startsWith(it) || n.contains(it) }) return 2
            // «test»/«script» solo como token (Latest.*, *.Description* no)
            val tokens = n.split('.', '_', '-')
            if ("test" in tokens || "script" in tokens) return 2
            return 1
        }

        fun empty(): SignatureIndex =
            SignatureIndex(emptyMap(), emptyMap(), emptyMap(), emptyList(), emptyList())
    }
}

/**
 * Parser de bases ClamAV: acepta .cvd (gzip + tar con .hdb/.hsb/.ndb/.db dentro)
 * y archivos sueltos .hdb/.hsb/.ndb/.db (planos o gzip).
 *
 * FIX v1.1.1: el parseo es COMPLETAMENTE streaming (antes `file.readBytes()`
 * cargaba el .cvd entero en RAM, ~1 GB descomprimido para daily.cvd, y el
 * dispositivo se quedaba sin memoria al actualizar). La memoria pico ahora es
 * el buffer de lectura + el índice de firmas.
 */
object CvdParser {

    private val RELEVANT_EXTENSIONS = listOf(
        // v1.3.1: extensiones reales de las bases ClamAV (verificado contra
        // database.clamav.net): hash-dbs y byte-dbs (con variantes "u")
        "ign", "ign2",
        "hdb", "hsb", "hdu", "hsu",
        "mdb", "msb", "mdu", "msu",
        "ndb", "ndu",
        // v1.3.14: firmas lógicas (solo se conservan las de Android)
        "ldb", "ldu"
    )
    private val HASH_LENGTHS = listOf(32, 40, 64)
    private const val TAR_BLOCK = 512

    fun parse(file: File, name: String, builder: SignatureIndex.Builder): DatabaseInfo? = runCatching {
        var count = 0
        val raw = BufferedInputStream(file.inputStream(), 64 * 1024)
        raw.mark(16)
        val head = ByteArray(16)
        val headRead = raw.read(head)
        raw.reset()
        val isGzip = headRead >= 2 && head[0] == 0x1f.toByte() && head[1] == 0x8b.toByte()
        // FIX v1.1.10: los .cvd oficiales (database.clamav.net y espejos) van
        // precedidos de una cabecera de texto "ClamAV-VDB:..." de una línea y
        // después llevan el gzip con el tar de bases. Antes solo se aceptaba
        // gzip puro y toda descarga del servidor oficial se rechazaba o se
        // parseaba como texto binario.
        val isCvdHeader = headRead >= 10 &&
            String(head, 0, 10, Charsets.US_ASCII) == "ClamAV-VDB"
        if (isGzip) {
            GZIPInputStream(raw, 64 * 1024).use { decompressed ->
                count += parseTarOrLooseStream(decompressed, name, builder)
                val drain = ByteArray(64 * 1024)
                while (decompressed.read(drain) > 0) { /* CRC */ }
            }
        } else if (isCvdHeader) {
            // FIX v1.1.11: la cabecera del CVD oficial es SIEMPRE un bloque de
            // 512 bytes (línea "ClamAV-VDB:..." + relleno de espacios) y el
            // gzip empieza exactamente en el offset 512 (verificado byte a
            // byte contra database.clamav.net: od -A d | 1f 8b en 512). Antes
            // se saltaba hasta el salto de línea y el relleno de espacios que
            // sigue al '\n' rompía el gzip ("Not in GZIP format") → índice
            // vacío → "las bases descargadas no contienen firmas".
            var skipped = 0L
            while (skipped < 512) {
                val s = raw.skip(512 - skipped)
                if (s <= 0) break
                skipped += s
            }
            // Tolerancia: localiza el magic gzip en los siguientes bytes por
            // si un espejo rellena la cabecera de forma distinta
            var gzipStart = -1
            raw.mark(1026)
            val probe = ByteArray(1024)
            val probeRead = raw.read(probe, 0, probe.size)
            raw.reset()
            var p = 0
            while (p + 1 < probeRead) {
                if (probe[p] == 0x1f.toByte() && probe[p + 1] == 0x8b.toByte()) {
                    gzipStart = p
                    break
                }
                p++
            }
            // RONDA 3: cabecera CVD sin gzip detrás es base corrupta,
            // no una base con 0 firmas
            check(gzipStart >= 0) { "CVD sin cuerpo gzip" }
            var toGzip = gzipStart.toLong()
            while (toGzip > 0) {
                val s = raw.skip(toGzip)
                if (s <= 0) break
                toGzip -= s
            }
            GZIPInputStream(raw, 64 * 1024).use { decompressed ->
                count += parseTarOrLooseStream(decompressed, name, builder)
                // Drenar hasta EOF: verifica CRC/ISIZE del gzip (antes el
                // bloque cero del tar cortaba antes y nunca se comprobaba)
                val drain = ByteArray(64 * 1024)
                while (decompressed.read(drain) > 0) { /* CRC */ }
            }
        } else {
            BufferedReader(InputStreamReader(raw, Charsets.ISO_8859_1), 64 * 1024).use { reader ->
                count += parseTextLines(name, reader.lineSequence(), builder)
            }
        }
        DatabaseInfo(name, count)
    }.getOrNull()

    /** Procesa el stream descomprimido: tar de bases o un archivo de firmas suelto. */
    private fun parseTarOrLooseStream(
        input: InputStream,
        fallbackName: String,
        builder: SignatureIndex.Builder
    ): Int {
        val header = ByteArray(TAR_BLOCK)
        val first = readFully(input, header)
        if (first == 0) return 0
        val firstName = if (first >= TAR_BLOCK) readString(header, 0, 100) else null
        val firstSize = if (first >= TAR_BLOCK) readOctal(header, 124, 12) else -1

        // ¿Parece un tar? (nombre válido + tamaño octal válido en la cabecera)
        if (first >= TAR_BLOCK && !firstName.isNullOrEmpty() && firstSize >= 0) {
            var count = processEntry(input, firstName, firstSize, builder)
            while (true) {
                val read = readFully(input, header)
                if (read == 0) break
                // RONDA 3: tar truncado = error, no fin silencioso
                check(read >= TAR_BLOCK) { "tar truncado" }
                val entryName = readString(header, 0, 100)
                if (entryName.isNullOrEmpty()) break // bloque cero → fin del tar
                val size = readOctal(header, 124, 12)
                check(size >= 0) { "tar con tamaño inválido" }
                count += processEntry(input, entryName, size, builder)
            }
            return count
        }

        // No es un tar: archivo de firmas suelto (cabecera leída + resto del stream)
        SequenceInputStream(
            ByteArrayInputStream(header, 0, first),
            input
        ).use { combined ->
            BufferedReader(InputStreamReader(combined, Charsets.ISO_8859_1), 64 * 1024).use { reader ->
                return parseTextLines(fallbackName, reader.lineSequence(), builder)
            }
        }
    }

    /** Lee una entrada del tar (o la salta si no es relevante) y sigue alineado a 512. */
    private fun processEntry(
        input: InputStream,
        entryName: String,
        size: Int,
        builder: SignatureIndex.Builder
    ): Int {
        if (size <= 0) {
            skipFully(input, paddingOf(size))
            return 0
        }
        if (!isRelevant(entryName)) {
            skipFully(input, size.toLong() + paddingOf(size))
            return 0
        }
        var count = 0
        LimitInputStream(input, size.toLong()).use { limited ->
            BufferedReader(InputStreamReader(limited, Charsets.ISO_8859_1), 64 * 1024).use { reader ->
                count = parseTextLines(entryName, reader.lineSequence(), builder)
            }
        }
        skipFully(input, paddingOf(size))
        return count
    }

    private fun paddingOf(size: Int): Long = ((TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK).toLong()

    private fun readFully(input: InputStream, buffer: ByteArray): Int {
        var offset = 0
        while (offset < buffer.size) {
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read <= 0) break
            offset += read
        }
        return offset
    }

    private fun skipFully(input: InputStream, total: Long) {
        var remaining = total
        while (remaining > 0) {
            val skipped = input.skip(remaining)
            if (skipped > 0) {
                remaining -= skipped
                continue
            }
            // skip() devolvió 0: leer y descartar manualmente
            val chunk = input.read(ByteArray(minOf(64 * 1024, remaining).toInt()))
            if (chunk <= 0) break
            remaining -= chunk
        }
    }

    /** Envuelve un InputStream cortando el flujo exactamente tras [limit] bytes (no cierra el origen). */
    private class LimitInputStream(
        private val source: InputStream,
        private val limit: Long
    ) : InputStream() {

        private var remaining = limit

        override fun read(): Int {
            if (remaining <= 0) return -1
            val value = source.read()
            if (value >= 0) remaining--
            return value
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (remaining <= 0) return -1
            val read = source.read(buffer, offset, minOf(length.toLong(), remaining).toInt())
            if (read > 0) remaining -= read
            return read
        }

        override fun skip(total: Long): Long {
            val skipped = source.skip(minOf(total, remaining))
            if (skipped > 0) remaining -= skipped
            return skipped
        }

        override fun available(): Int = minOf(source.available().toLong(), remaining).toInt()

        // Importante: no propagar close() al stream del tar (el flujo continúa)
        override fun close() { /* no-op */ }
    }

    /** Mantenido para compatibilidad y pruebas: gzip en memoria. */
    fun gunzipIfCompressed(data: ByteArray): ByteArray {
        if (data.size > 2 && data[0] == 0x1f.toByte() && data[1] == 0x8b.toByte()) {
            return runCatching {
                GZIPInputStream(data.inputStream()).use { input -> input.readBytes() }
            }.getOrElse { data }
        }
        return data
    }

    /** Lee las entradas de un tar estándar (cabeceras de 512 bytes). */
    fun tarEntries(data: ByteArray): List<Pair<String, ByteArray>> {
        val entries = ArrayList<Pair<String, ByteArray>>()
        var offset = 0
        while (offset + 512 <= data.size) {
            val name = readString(data, offset, 100)
            if (name.isNullOrEmpty()) break
            val size = readOctal(data, offset + 124, 12)
            val bodyStart = offset + 512
            if (size < 0 || bodyStart + size > data.size) break
            if (isRelevant(name)) {
                entries.add(name to data.copyOfRange(bodyStart, bodyStart + size))
            }
            offset = bodyStart + ((size + 511) / 512) * 512
        }
        return entries
    }

    /**
     * Parsea un archivo de firmas por líneas según su extensión.
     *
     * v1.3.1: el formato REAL de las bases ClamAV se verificó descargando
     * main.cvd y daily.cvd de database.clamav.net. Antes se asumía
     * "nombre:...:hash" y en .ndb se tomaba el campo OFFSET como firma
     * hexadecimal: quedaban "patrones" de 1-3 bytes que coincidían en
     * cualquier archivo → falsos positivos masivos ("20 amenazas Win.*
     * repetidas" en apps de sistema). Formatos reales:
     *  - .hdb/.hsb (y .hdu/.hsu):  hash : size : nombre [: mínimo]
     *  - .mdb/.msb (y .mdu/.msu):  size : hash : nombre
     *  - .ndb/.ndu:                nombre : tipo : offset : hex...
     */
    fun parseText(entryName: String, content: String, builder: SignatureIndex.Builder): Int =
        parseTextLines(entryName, content.lineSequence(), builder)

    private fun parseTextLines(
        entryName: String,
        lines: Sequence<String>,
        builder: SignatureIndex.Builder
    ): Int {
        val extension = entryName.substringAfterLast('.', "").lowercase()
        if (extension !in RELEVANT_EXTENSIONS) return 0
        var count = 0
        for (line in lines) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            if (extension == "ign" || extension == "ign2") {
                // lista de firmas ignoradas de ClamAV: «nombre» (o «db:línea:nombre»)
                val nm = trimmed.split(':').let { if (extension == "ign") it.getOrNull(2) else it.getOrNull(0) }
                    ?.trim().orEmpty()
                if (nm.isNotEmpty() && nm != "fake_dont_remove_this_line") builder.ignored.add(nm)
                continue
            }
            // v1.3.14: las líneas .ldb son enormes y se separan por ';'
            val fields = if (extension == "ldb" || extension == "ldu") emptyList() else trimmed.split(':')
            when (extension) {
                "ldb", "ldu" -> {
                    val sigName = trimmed.substringBefore(';')
                    if (SignatureIndex.isAndroidSig(sigName)) {
                        LogicalSigParser.parseLdb(trimmed)?.let { builder.addLogical(it); count++ }
                    }
                }
                // El hash va PRIMERO: hash:size:name (antes se invertía el
                // orden y el índice no matcheaba nada real)
                "hdb", "hsb", "hdu", "hsu" -> {
                    if (fields.size < 3) continue
                    val hash = fields[0]
                    if (hash.length !in HASH_LENGTHS || !hash.isHexString()) continue
                    val name = fields[2].trim()
                    if (name.isEmpty()) continue
                    builder.addHash(name, hash.lowercase())
                    count++
                }
                // El size va primero: size:hash:name
                "mdb", "msb", "mdu", "msu" -> {
                    if (fields.size < 3) continue
                    val hash = fields[1]
                    if (hash.length !in HASH_LENGTHS || !hash.isHexString()) continue
                    val name = fields[2].trim()
                    if (name.isEmpty()) continue
                    builder.addHash(name, hash.lowercase())
                    count++
                }
                "ndb", "ndu" -> {
                    // nombre:tipo:offset:hex... — el HEX es el primer campo
                    // desde el tipo que sea hexadecimal puro de 8+ bytes; el
                    // offset ("*", "EP+0", un número) nunca llega a 16
                    // caracteres. El tipo de archivo distinto de 0 (1=PE,
                    // 12=Java, …) NO se carga: esas firmas solo aplican a su
                    // tipo concreto en el ClamAV real y los APK/archivos que
                    // analiza AntiV nunca son binarios Windows.
                    if (fields.size < 4) continue
                    val name = fields[0]
                    if (name.isEmpty()) continue
                    if (fields[1].trim() != "0") continue
                    // RONDA 2: offset concreto (número, EP+n, EOF-n…) no se
                    // carga como «en cualquier posición»: eso daba falsos
                    // positivos donde ClamAV no detectaría. Solo "*".
                    if (fields[2].trim() != "*") continue
                    val hex = fields.drop(2).firstOrNull {
                        it.length in 16..128 && it.isHexString()
                    }?.lowercase()
                    if (hex == null) {
                        // v1.3.14: firmas Android con comodines (offset "*")
                        if (SignatureIndex.isAndroidSig(name) && fields.size >= 4 && fields[2].trim() == "*") {
                            LogicalSigParser.fromWildcardHex(name, fields[3].trim())
                                ?.let { builder.addLogical(it); count++ }
                        }
                        continue
                    }
                    // Cuenta como leída aunque el tope la rechace/expulse a
                    // otra: la UI muestra cargadas frente a leídas (X de Y).
                    builder.addPattern(name, hex)
                    count++
                }
            }
        }
        return count
    }

    /** Solo dígitos hexadecimales (valida el campo antes de convertirlo). */
    private fun String.isHexString(): Boolean =
        isNotEmpty() && all { c -> Character.digit(c, 16) >= 0 }

    private fun isRelevant(name: String): Boolean {
        val extension = name.substringAfterLast('.', "").lowercase()
        return extension in RELEVANT_EXTENSIONS
    }

    private fun readString(data: ByteArray, offset: Int, length: Int): String? {
        var end = offset
        val max = offset + length
        while (end < max && data[end] != 0.toByte()) end++
        if (end == offset) return null
        return String(data, offset, end - offset, Charsets.ISO_8859_1).trim()
    }

    private fun readOctal(data: ByteArray, offset: Int, length: Int): Int {
        var value = 0
        for (i in 0 until length) {
            val b = data[offset + i].toInt() and 0xFF
            if (b == 0.toByte().toInt() || b == ' '.code) break
            if (b < '0'.code || b > '7'.code) return -1
            value = value * 8 + (b - '0'.code)
        }
        return value
    }
}
