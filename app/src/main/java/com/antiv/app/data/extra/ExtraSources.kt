package com.antiv.app.data.extra

/**
 * Bases offline extra gratuitas sin clave, lógica pura (sin Android).
 *
 * Fuentes verificadas vivas el 2026-12-22 (nada de Hypatia, muerto en
 * 2024):
 *  - Echap stalkerware-indicators (CC BY 4.0): ioc.yaml + samples.csv.
 *  - Amnesty MVT indicators (MIT): índice indicators.yaml -> STIX2.
 *  - iRepair Shield DB (datos con atribución; archivos firmados Ed25519
 *    con clave fijada en la app): hashes + paquetes + IOC.
 *  - ESET malware-ioc (BSD-2-Clause): samples.md5/sha1/sha256 del repo.
 *
 * Cada indicador lleva procedencia (fuente) en el nombre de firma:
 * `Android.Extra.<Fuente>:<familia>`. La mezcla deduplica por
 * tipo+valor conservando la primera procedencia en orden de fuentes.
 * MalwareBazaar/ThreatFox/URLhaus quedan fuera: exigen clave personal.
 */
object ExtraSources {

    enum class Source(
        val id: String,
        val displayName: String,
        val license: String,
        val attribution: String
    ) {
        ECHAP(
            "echap", "Echap", "CC BY 4.0",
            "Echap / Coalition Against Stalkerware, stalkerware-indicators (CC BY 4.0)"
        ),
        AMNESTY(
            "amnesty", "Amnesty MVT", "MIT",
            "Amnesty International Security Lab / mvt-project indicators (MIT)"
        ),
        IREPAIR(
            "irepair", "iRepair Shield", "ODbL / atribución",
            "iRepair Shield DB (IREPAIRRN), con datos Echap CC BY 4.0 y abuse.ch CC0"
        ),
        ESET(
            "eset", "ESET IOC", "BSD-2-Clause",
            "ESET malware-ioc (BSD-2-Clause)"
        );

        companion object {
            fun byId(id: String): Source? = entries.firstOrNull { it.id == id }
        }
    }

    enum class Kind { MD5, SHA1, SHA256, PACKAGE, CERT_SHA1, DOMAIN }

    data class Indicator(
        val kind: Kind,
        val value: String,
        val family: String,
        val source: Source
    ) {
        /** Nombre de firma con procedencia, relevancia Android. */
        val signatureName: String
            get() = "Android.Extra.${source.displayName}:${family.ifBlank { "Indicator" }}"
    }

    private val HASH_LENGTHS = mapOf(32 to Kind.MD5, 40 to Kind.SHA1, 64 to Kind.SHA256)
    private val PACKAGE_REGEX = Regex("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+")
    private val DOMAIN_REGEX = Regex(
        "(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,24}"
    )

    fun normalizeHash(raw: String): Pair<Kind, String>? {
        val value = raw.trim().lowercase()
        val kind = HASH_LENGTHS[value.length] ?: return null
        if (value.any { Character.digit(it, 16) < 0 }) return null
        return kind to value
    }

    fun normalizePackage(raw: String): String? {
        val value = raw.trim()
        return if (PACKAGE_REGEX.matches(value) && value.length <= 255) value else null
    }

    fun normalizeDomain(raw: String): String? {
        var value = raw.trim().lowercase()
            .removePrefix("https://").removePrefix("http://")
            .substringBefore('/').substringBefore(':').trimEnd('.')
        if (value.startsWith("*.")) value = value.removePrefix("*.")
        return if (DOMAIN_REGEX.matches(value)) value else null
    }

    /** Deduplica por tipo+valor; gana la primera fuente en el orden dado. */
    fun merge(groups: List<List<Indicator>>): List<Indicator> {
        val seen = HashSet<Pair<Kind, String>>()
        val out = ArrayList<Indicator>()
        for (group in groups) {
            for (indicator in group) {
                if (seen.add(indicator.kind to indicator.value.lowercase())) {
                    out += indicator
                }
            }
        }
        return out
    }

    // ----- Formato normalizado en disco ----------------------------------
    // Una línea por indicador: TIPO|valor|familia (sin '|' ni saltos).
    // La procedencia es la fuente dueña del archivo.

    fun encode(indicators: List<Indicator>): String = indicators.joinToString("\n") {
        "${it.kind.name}|${it.value}|${it.family.replace('|', ' ').replace('\n', ' ')}"
    }

    fun decode(text: String, source: Source): List<Indicator> =
        text.lineSequence().mapNotNull { line ->
            val parts = line.split("|", limit = 3)
            if (parts.size < 2) return@mapNotNull null
            val kind = runCatching { Kind.valueOf(parts[0]) }.getOrNull()
                ?: return@mapNotNull null
            val value = parts[1].trim()
            if (value.isEmpty() || value.length > 255) return@mapNotNull null
            Indicator(kind, value, parts.getOrNull(2)?.trim().orEmpty(), source)
        }.toList()

    // ----- Echap ----------------------------------------------------------

    /**
     * ioc.yaml de Echap: lista de familias con packages/certificates/
     * websites. Parser por líneas suficiente para ese formato concreto
     * (sin dependencia YAML): sigue la familia y la sección actuales.
     */
    fun parseEchapYaml(text: String): List<Indicator> {
        val out = ArrayList<Indicator>()
        var family = ""
        var section = ""
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trimEnd()
            when {
                line.startsWith("- name:") -> {
                    family = line.removePrefix("- name:").trim()
                    section = ""
                }
                line.startsWith("  packages:") -> section = "packages"
                line.startsWith("  certificates:") -> section = "certificates"
                line.startsWith("  websites:") -> section = "websites"
                line.trimStart().startsWith("- ") && section.isNotEmpty() -> {
                    val value = line.trimStart().removePrefix("- ").trim()
                        .trim('"', '\'')
                    when (section) {
                        "packages" -> normalizePackage(value)?.let {
                            out += Indicator(Kind.PACKAGE, it, family, Source.ECHAP)
                        }
                        "certificates" -> normalizeHash(value)?.let { (kind, hash) ->
                            if (kind == Kind.SHA1) {
                                out += Indicator(Kind.CERT_SHA1, hash, family, Source.ECHAP)
                            }
                        }
                        "websites" -> normalizeDomain(value)?.let {
                            out += Indicator(Kind.DOMAIN, it, family, Source.ECHAP)
                        }
                    }
                }
                line.startsWith("  ") && line.contains(':') -> section = ""
            }
        }
        return out
    }

    /** samples.csv de Echap: SHA256,Package Name,Certificate,Version,App. */
    fun parseEchapSamplesCsv(text: String): List<Indicator> {
        val out = ArrayList<Indicator>()
        for ((index, line) in text.lineSequence().withIndex()) {
            if (index == 0 && line.startsWith("SHA256")) continue
            val parts = line.split(",")
            if (parts.size < 5) continue
            val family = parts[4].trim()
            normalizeHash(parts[0])?.let { (kind, hash) ->
                out += Indicator(kind, hash, family, Source.ECHAP)
            }
            normalizePackage(parts[1])?.let {
                out += Indicator(Kind.PACKAGE, it, family, Source.ECHAP)
            }
            normalizeHash(parts[2])?.let { (kind, hash) ->
                if (kind == Kind.SHA1) {
                    out += Indicator(Kind.CERT_SHA1, hash, family, Source.ECHAP)
                }
            }
        }
        return out
    }

    // ----- Amnesty MVT ------------------------------------------------------

    data class StixFileRef(val owner: String, val repo: String, val branch: String, val path: String) {
        val rawUrl: String
            get() = "https://raw.githubusercontent.com/$owner/$repo/$branch/$path"
    }

    /** Índice indicators.yaml de mvt-indicators: extrae los STIX de GitHub. */
    fun parseAmnestyIndex(text: String): List<StixFileRef> {
        val out = ArrayList<StixFileRef>()
        var owner: String? = null
        var repo: String? = null
        var branch: String? = null
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            when {
                line.startsWith("owner:") -> owner = line.removePrefix("owner:").trim()
                line.startsWith("repo:") -> repo = line.removePrefix("repo:").trim()
                line.startsWith("branch:") -> branch = line.removePrefix("branch:").trim()
                line.startsWith("path:") -> {
                    val path = line.removePrefix("path:").trim()
                    val o = owner; val r = repo; val b = branch
                    if (o != null && r != null && b != null &&
                        path.endsWith(".stix2") && !path.contains("..")
                    ) {
                        out += StixFileRef(o, r, b, path)
                    }
                    owner = null; repo = null; branch = null
                }
            }
        }
        return out.distinct()
    }

    private val STIX_PATTERN = Regex(
        """\[(domain-name:value|url:value|app:id|file:hashes\.(?:md5|sha1|sha256))\s*=\s*'([^']+)'\]"""
    )

    /** Patrones STIX2 que AntiV puede usar: hashes, paquetes y dominios. */
    fun parseAmnestyStix(text: String, family: String): List<Indicator> {
        val out = ArrayList<Indicator>()
        for (match in STIX_PATTERN.findAll(text)) {
            val type = match.groupValues[1]
            val value = match.groupValues[2]
            when {
                type.startsWith("file:hashes") -> normalizeHash(value)?.let { (kind, hash) ->
                    out += Indicator(kind, hash, family, Source.AMNESTY)
                }
                type == "app:id" -> normalizePackage(value)?.let {
                    out += Indicator(Kind.PACKAGE, it, family, Source.AMNESTY)
                }
                else -> normalizeDomain(value)?.let {
                    out += Indicator(Kind.DOMAIN, it, family, Source.AMNESTY)
                }
            }
        }
        return out
    }

    // ----- iRepair Shield ---------------------------------------------------

    /** Clave pública Ed25519 fijada (README del repo, verificada 2026-12-22). */
    const val IREPAIR_PUBLIC_KEY_B64 = "gUHODJCm2LX6y+BzV5p8wrOwvIxCeX4dcWnmPFmq0jU="

    private val JSON_HASH_ENTRY = Regex(
        """"([0-9a-fA-F]{64})"\s*:\s*\[\s*"([^"]*)""""
    )
    private val JSON_PACKAGE_ENTRY = Regex(
        """"([a-zA-Z][a-zA-Z0-9_.]*)"\s*:\s*\{\s*"name"\s*:\s*"([^"]*)""""
    )
    private val JSON_VERSION = Regex(""""version"\s*:\s*(\d+)""")
    private val JSON_UPDATED = Regex(""""updated"\s*:\s*"([^"]+)"""")

    fun irepairVersion(text: String): Int? =
        JSON_VERSION.find(text)?.groupValues?.get(1)?.toIntOrNull()

    fun irepairUpdated(text: String): String? =
        JSON_UPDATED.find(text)?.groupValues?.get(1)

    /** malware-hashes-core.json: mapa sha256 -> [familia, ...]. */
    fun parseIrepairHashes(text: String): List<Indicator> =
        JSON_HASH_ENTRY.findAll(text).mapNotNull { match ->
            normalizeHash(match.groupValues[1])?.let { (kind, hash) ->
                Indicator(kind, hash, match.groupValues[2], Source.IREPAIR)
            }
        }.toList()

    /** malware-signatures.json: mapa paquete -> {name, risk, category}. */
    fun parseIrepairSignatures(text: String): List<Indicator> =
        JSON_PACKAGE_ENTRY.findAll(text).mapNotNull { match ->
            normalizePackage(match.groupValues[1])?.let {
                Indicator(Kind.PACKAGE, it, match.groupValues[2], Source.IREPAIR)
            }
        }.toList()

    // ----- ESET -------------------------------------------------------------

    /** samples.md5/sha1/sha256 de ESET: un hash por línea. */
    fun parseEsetSamples(text: String, family: String): List<Indicator> =
        text.lineSequence().mapNotNull { line ->
            normalizeHash(line)?.let { (kind, hash) ->
                Indicator(kind, hash, family, Source.ESET)
            }
        }.toList()
}
