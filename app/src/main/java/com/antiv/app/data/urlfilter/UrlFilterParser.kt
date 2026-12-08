package com.antiv.app.data.urlfilter

import java.security.MessageDigest

/**
 * Parser de listas de filtros para la Protección activa de URL. Reconoce el
 * formato Adblock de oisd.nl ("||dominio^"), sus excepciones ("@@||dominio^")
 * y el formato hosts ("0.0.0.0 dominio"). Cualquier otra línea (comentarios
 * "!" y "#", cabeceras "[", reglas de elemento) se ignora.
 */
object UrlFilterParser {

    private val BLOCK_ABP = Regex("^\\|\\|([a-z0-9._-]+)\\^.*$")
    private val DOMAIN = Regex("^[a-z0-9._-]+$")
    private val ALLOW_ABP = Regex("^@@\\|\\|([a-z0-9._-]+)\\^.*$")
    private val HOSTS = Regex("^(?:0\\.0\\.0\\.0|127\\.0\\.0\\.1)\\s+([a-z0-9._-]+)\\s*$")

    data class Result(val blocked: Set<String>, val allowed: Set<String>)

    fun parse(text: String): Result {
        val blocked = HashSet<String>()
        val allowed = HashSet<String>()
        text.lines().forEach { raw ->
            val line = raw.trim().lowercase()
            if (line.isEmpty() || line.startsWith("!") || line.startsWith("#") || line.startsWith("[")) {
                return@forEach
            }
            BLOCK_ABP.matchEntire(line)?.let { blocked.add(it.groupValues[1]); return@forEach }
            ALLOW_ABP.matchEntire(line)?.let { allowed.add(it.groupValues[1]); return@forEach }
            HOSTS.matchEntire(line)?.let { blocked.add(it.groupValues[1]); return@forEach }
        }
        return Result(blocked, allowed)
    }

    /**
     * FIX v1.1.20: lee la caché en formato PLANO (un dominio por línea), el
     * formato en el que el repositorio guarda las listas descargadas.
     * Releerla con [parse] (formato ABP/hosts) devolvía siempre vacío.
     */
    fun parsePlainDomains(text: String): Set<String> =
        text.lines().mapNotNull { raw ->
            val line = raw.trim().lowercase()
            if (line.isEmpty() || !DOMAIN.matches(line)) null else line
        }.toSet()

    /** true si [domain] es [set] mismo o un subdominio de alguno. */
    fun matches(domain: String, set: Set<String>): Boolean {
        if (domain in set) return true
        var idx = domain.indexOf('.')
        while (idx > 0) {
            if (domain.substring(idx + 1) in set) return true
            idx = domain.indexOf('.', idx + 1)
        }
        return false
    }

    /**
     * Dominio limpio desde la entrada del usuario (URL, host o "dominio/ruta")
     * para la lista blanca; null si no parece un dominio válido.
     */
    fun extractDomain(input: String): String? {
        var s = input.trim().lowercase()
        if (s.isEmpty()) return null
        s = s.removePrefix("https://").removePrefix("http://")
        s = s.substringBefore('/')
        s = s.substringBefore(':') // puerto
        s = s.trimStart('.').trimEnd('.')
        if (s.isEmpty() || !s.contains('.')) return null
        if (!Regex("^[a-z0-9._-]+$").matches(s)) return null
        return s
    }

    /** Nombre de archivo de caché estable para la URL de una lista. */
    fun fileNameFor(url: String): String {
        val digest = MessageDigest.getInstance("MD5").digest(url.toByteArray())
        return "filter_" + digest.joinToString("") { "%02x".format(it) }.take(12) + ".txt"
    }
}
