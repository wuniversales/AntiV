package com.antiv.app.data.extra

import android.content.Context
import android.util.Base64
import com.antiv.app.data.DatabaseFiles
import com.antiv.app.data.settings.AppSettings
import com.antiv.app.data.settings.ExtraDbSettings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.zip.ZipInputStream

/** Ajustes de la fuente extra pedida. */
fun AppSettings.extraDb(source: ExtraSources.Source): ExtraDbSettings = when (source) {
    ExtraSources.Source.ECHAP -> echapDb
    ExtraSources.Source.AMNESTY -> amnestyDb
    ExtraSources.Source.IREPAIR -> irepairDb
    ExtraSources.Source.ESET -> esetDb
}

/**
 * Descarga, validación y almacenamiento de las bases offline extra.
 *
 * URLs fijas HTTPS de cada fuente (verificadas vivas 2026-12-22):
 *  - Echap: raw.githubusercontent.com/AssoEchap/stalkerware-indicators
 *  - Amnesty: índice mvt-indicators -> STIX2 de GitHub
 *  - iRepair: raw.githubusercontent.com/IREPAIRRN/irepair-shield-db,
 *    JSON firmados Ed25519 verificados con la clave fijada en la app
 *  - ESET: zipball de eset/malware-ioc, solo samples.md5/sha1/sha256
 *
 * Transaccional como las bases ClamAV: se descarga a staging, se parsea
 * y valida (conteo mínimo, topes de tamaño) y solo entonces se confirma
 * guardando la anterior como .bak hasta que la recarga confirma. Los
 * archivos ORIGINALES se conservan en `extra/<fuente>/` para poder
 * compartirlos por LAN cuando son verificables (iRepair firmado; el
 * resto no se comparte porque no lleva firma que el receptor pueda
 * comprobar sin confiar en el emisor).
 */
class ExtraDatabaseRepository(private val context: Context) {

    data class Meta(
        val version: String = "",
        val updatedAt: Long = 0,
        val indicators: Int = 0,
        val hashes: Int = 0,
        val packages: Int = 0,
        val domains: Int = 0,
        val lastError: String = ""
    )

    private val client = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(120, TimeUnit.SECONDS)
        .callTimeout(300, TimeUnit.SECONDS)
        .build()

    fun sourceDir(source: ExtraSources.Source): File =
        File(context.filesDir, "databases/extra/${source.id}").apply { mkdirs() }

    private fun indicatorsFile(source: ExtraSources.Source): File =
        File(sourceDir(source), "indicators.txt")

    fun meta(source: ExtraSources.Source): Meta {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val prefix = source.id + "_"
        return Meta(
            version = prefs.getString(prefix + "version", "") ?: "",
            updatedAt = prefs.getLong(prefix + "updated_at", 0),
            indicators = prefs.getInt(prefix + "indicators", 0),
            hashes = prefs.getInt(prefix + "hashes", 0),
            packages = prefs.getInt(prefix + "packages", 0),
            domains = prefs.getInt(prefix + "domains", 0),
            lastError = prefs.getString(prefix + "error", "") ?: ""
        )
    }

    private fun saveMeta(source: ExtraSources.Source, meta: Meta) {
        val prefix = source.id + "_"
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(prefix + "version", meta.version)
            .putLong(prefix + "updated_at", meta.updatedAt)
            .putInt(prefix + "indicators", meta.indicators)
            .putInt(prefix + "hashes", meta.hashes)
            .putInt(prefix + "packages", meta.packages)
            .putInt(prefix + "domains", meta.domains)
            .putString(prefix + "error", meta.lastError)
            .apply()
    }

    /** Indicadores guardados de una fuente (vacío si nunca se descargó). */
    fun loadIndicators(source: ExtraSources.Source): List<ExtraSources.Indicator> {
        val file = indicatorsFile(source)
        if (!file.isFile) return emptyList()
        return runCatching {
            ExtraSources.decode(file.readText(Charsets.UTF_8), source)
        }.getOrDefault(emptyList())
    }

    /** Archivos originales verificables para compartir por LAN. */
    fun shareableOriginals(source: ExtraSources.Source): List<File> =
        if (source == ExtraSources.Source.IREPAIR) {
            IREPAIR_FILES.map { File(sourceDir(source), it) }.filter { it.isFile }
        } else {
            emptyList()
        }

    /**
     * Descarga y aplica una fuente. Devuelve el nº de indicadores.
     * Si algo falla, la versión anterior queda intacta y el error se
     * guarda en los metadatos para mostrarlo en Actualizaciones.
     */
    suspend fun update(source: ExtraSources.Source): Result<Int> =
        withContext(Dispatchers.IO) {
            runCatching {
                val (indicators, version) = when (source) {
                    ExtraSources.Source.ECHAP -> downloadEchap()
                    ExtraSources.Source.AMNESTY -> downloadAmnesty()
                    ExtraSources.Source.IREPAIR -> downloadIrepair()
                    ExtraSources.Source.ESET -> downloadEset()
                }
                val merged = ExtraSources.merge(listOf(indicators))
                check(merged.size >= MIN_INDICATORS) {
                    "solo ${merged.size} indicadores válidos (mínimo $MIN_INDICATORS)"
                }
                commitIndicators(source, merged)
                val meta = Meta(
                    version = version,
                    updatedAt = System.currentTimeMillis(),
                    indicators = merged.size,
                    hashes = merged.count {
                        it.kind in setOf(
                            ExtraSources.Kind.MD5, ExtraSources.Kind.SHA1,
                            ExtraSources.Kind.SHA256
                        )
                    },
                    packages = merged.count { it.kind == ExtraSources.Kind.PACKAGE },
                    domains = merged.count { it.kind == ExtraSources.Kind.DOMAIN }
                )
                saveMeta(source, meta)
                merged.size
            }.onFailure { error ->
                val previous = meta(source)
                saveMeta(source, previous.copy(lastError = error.message ?: "error"))
            }
        }

    /** indicators.txt transaccional: staging + .bak + confirmación. */
    private fun commitIndicators(
        source: ExtraSources.Source,
        indicators: List<ExtraSources.Indicator>
    ) {
        val dir = sourceDir(source)
        val staged = DatabaseFiles.stagingFile(dir, "indicators.txt")
        staged.writeText(ExtraSources.encode(indicators), Charsets.UTF_8)
        check(DatabaseFiles.commitStaged(dir, listOf("indicators.txt"))) {
            "no se pudo confirmar la base extra"
        }
        DatabaseFiles.deleteBackups(dir, listOf("indicators.txt"))
    }

    /** Descarga HTTPS con tope de tamaño; solo hosts oficiales fijos. */
    private fun downloadText(url: String, maxBytes: Long = MAX_DOWNLOAD_BYTES): String {
        require(url.startsWith("https://")) { "solo HTTPS" }
        val request = Request.Builder().url(url)
            .header("User-Agent", "AntiV/1.4 (Android)")
            .build()
        client.newCall(request).execute().use { response ->
            check(response.isSuccessful) { "HTTP ${response.code} en $url" }
            val body = response.body ?: error("respuesta vacía")
            val bytes = body.bytes()
            check(bytes.size <= maxBytes) { "descarga demasiado grande" }
            return bytes.toString(Charsets.UTF_8)
        }
    }

    private fun downloadBytes(url: String, maxBytes: Long = MAX_DOWNLOAD_BYTES): ByteArray {
        require(url.startsWith("https://")) { "solo HTTPS" }
        val request = Request.Builder().url(url)
            .header("User-Agent", "AntiV/1.4 (Android)")
            .build()
        client.newCall(request).execute().use { response ->
            check(response.isSuccessful) { "HTTP ${response.code} en $url" }
            val bytes = response.body?.bytes() ?: error("respuesta vacía")
            check(bytes.size <= maxBytes) { "descarga demasiado grande" }
            return bytes
        }
    }

    private fun saveOriginal(source: ExtraSources.Source, name: String, bytes: ByteArray) {
        val dir = sourceDir(source)
        val staged = DatabaseFiles.stagingFile(dir, name)
        staged.writeBytes(bytes)
        check(DatabaseFiles.commitStaged(dir, listOf(name))) {
            "no se pudo guardar el archivo original $name"
        }
        DatabaseFiles.deleteBackups(dir, listOf(name))
    }

    private fun downloadEchap(): Pair<List<ExtraSources.Indicator>, String> {
        val base = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master"
        val yaml = downloadText("$base/ioc.yaml")
        val csv = downloadText("$base/samples.csv")
        saveOriginal(ExtraSources.Source.ECHAP, "ioc.yaml", yaml.toByteArray(Charsets.UTF_8))
        saveOriginal(ExtraSources.Source.ECHAP, "samples.csv", csv.toByteArray(Charsets.UTF_8))
        val indicators = ExtraSources.parseEchapYaml(yaml) +
            ExtraSources.parseEchapSamplesCsv(csv)
        return indicators to "master"
    }

    private fun downloadAmnesty(): Pair<List<ExtraSources.Indicator>, String> {
        val index = downloadText(
            "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
        )
        val refs = ExtraSources.parseAmnestyIndex(index).take(MAX_STIX_FILES)
        check(refs.isNotEmpty()) { "índice MVT sin archivos STIX" }
        val indicators = ArrayList<ExtraSources.Indicator>()
        var downloaded = 0
        for (ref in refs) {
            // Solo GitHub raw y rutas .stix2 del índice oficial
            check(ref.rawUrl.startsWith("https://raw.githubusercontent.com/")) {
                "URL STIX no permitida"
            }
            val text = runCatching { downloadText(ref.rawUrl, MAX_STIX_BYTES) }
                .getOrNull() ?: continue
            downloaded++
            val family = ref.path.substringBefore('/').substringAfter('_')
                .replace('_', ' ').ifBlank { "MVT" }
            indicators += ExtraSources.parseAmnestyStix(text, family)
        }
        check(downloaded > 0) { "ningún STIX descargado" }
        return indicators to "$downloaded STIX"
    }

    private fun downloadIrepair(): Pair<List<ExtraSources.Indicator>, String> {
        val base = "https://raw.githubusercontent.com/IREPAIRRN/irepair-shield-db/main"
        val publicKey = Base64.decode(ExtraSources.IREPAIR_PUBLIC_KEY_B64, Base64.DEFAULT)
        val texts = HashMap<String, String>()
        for (name in IREPAIR_FILES) {
            val bytes = downloadBytes("$base/$name")
            val signature = Base64.decode(
                downloadText("$base/$name.sig", 4096).trim(), Base64.DEFAULT
            )
            check(Ed25519Verify.verify(publicKey, bytes, signature)) {
                "firma Ed25519 no válida en $name"
            }
            texts[name] = bytes.toString(Charsets.UTF_8)
            saveOriginal(ExtraSources.Source.IREPAIR, name, bytes)
            saveOriginal(
                ExtraSources.Source.IREPAIR, "$name.sig",
                Base64.encodeToString(signature, Base64.NO_WRAP).toByteArray(Charsets.UTF_8)
            )
        }
        val hashesText = texts.getValue("malware-hashes-core.json")
        val signaturesText = texts.getValue("malware-signatures.json")
        val indicators = ExtraSources.parseIrepairHashes(hashesText) +
            ExtraSources.parseIrepairSignatures(signaturesText)
        val version = ExtraSources.irepairVersion(hashesText)?.toString()
            ?: ExtraSources.irepairUpdated(hashesText) ?: ""
        return indicators to version
    }

    private fun downloadEset(): Pair<List<ExtraSources.Indicator>, String> {
        val zipBytes = downloadBytes(
            "https://codeload.github.com/eset/malware-ioc/zip/refs/heads/master",
            MAX_ESET_ZIP_BYTES
        )
        val indicators = ArrayList<ExtraSources.Indicator>()
        var files = 0
        ZipInputStream(zipBytes.inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val name = entry.name
                val baseName = name.substringAfterLast('/')
                if (!entry.isDirectory &&
                    baseName in setOf("samples.md5", "samples.sha1", "samples.sha256") &&
                    (entry.size == -1L || entry.size in 1..MAX_SAMPLES_BYTES)
                ) {
                    val bytes = zip.readBytes()
                    check(bytes.size <= MAX_SAMPLES_BYTES) { "samples.* demasiado grande" }
                    val text = bytes.toString(Charsets.UTF_8)
                    val family = name.split('/').getOrNull(1) ?: "ESET"
                    indicators += ExtraSources.parseEsetSamples(text, family)
                    files++
                }
                zip.closeEntry()
            }
        }
        check(files > 0) { "zip de ESET sin samples.*" }
        return indicators to "master ($files archivos)"
    }

    /**
     * Aplica archivos iRepair recibidos por LAN: verifica la firma
     * Ed25519 de cada JSON con la clave fijada y el anti-retroceso por
     * versión antes de confirmar nada. Nunca confía en el emisor.
     */
    fun applyLanIrepair(files: Map<String, File>): Result<Int> = runCatching {
        val publicKey = Base64.decode(ExtraSources.IREPAIR_PUBLIC_KEY_B64, Base64.DEFAULT)
        val texts = HashMap<String, String>()
        for (name in IREPAIR_FILES) {
            val file = files[name] ?: error("falta $name")
            val sigFile = files["$name.sig"] ?: error("falta $name.sig")
            val bytes = file.readBytes()
            val signature = Base64.decode(sigFile.readText().trim(), Base64.DEFAULT)
            check(Ed25519Verify.verify(publicKey, bytes, signature)) {
                "firma Ed25519 no válida en $name (LAN)"
            }
            texts[name] = bytes.toString(Charsets.UTF_8)
        }
        val version = ExtraSources.irepairVersion(texts.getValue("malware-hashes-core.json"))
            ?: error("versión iRepair no legible")
        val installed = meta(ExtraSources.Source.IREPAIR).version.toIntOrNull() ?: 0
        check(version > installed) {
            "iRepair $version no es más nuevo que el instalado $installed"
        }
        val indicators = ExtraSources.merge(
            listOf(
                ExtraSources.parseIrepairHashes(texts.getValue("malware-hashes-core.json")) +
                    ExtraSources.parseIrepairSignatures(
                        texts.getValue("malware-signatures.json")
                    )
            )
        )
        check(indicators.size >= MIN_INDICATORS) { "iRepair LAN con pocos indicadores" }
        for ((name, file) in files) {
            saveOriginal(ExtraSources.Source.IREPAIR, name, file.readBytes())
        }
        commitIndicators(ExtraSources.Source.IREPAIR, indicators)
        saveMeta(
            ExtraSources.Source.IREPAIR,
            Meta(
                version = version.toString(),
                updatedAt = System.currentTimeMillis(),
                indicators = indicators.size,
                hashes = indicators.count { it.kind == ExtraSources.Kind.SHA256 },
                packages = indicators.count { it.kind == ExtraSources.Kind.PACKAGE }
            )
        )
        indicators.size
    }

    companion object {
        private const val PREFS = "antiv_extra_dbs"
        private const val MIN_INDICATORS = 50
        private const val MAX_DOWNLOAD_BYTES = 8L * 1024 * 1024
        private const val MAX_STIX_BYTES = 2L * 1024 * 1024
        private const val MAX_STIX_FILES = 30
        private const val MAX_ESET_ZIP_BYTES = 32L * 1024 * 1024
        private const val MAX_SAMPLES_BYTES = 4L * 1024 * 1024
        val IREPAIR_FILES = listOf(
            "malware-hashes-core.json",
            "malware-signatures.json",
            "malware-iocs.json"
        )
    }
}
