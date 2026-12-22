package com.antiv.app.service

import java.io.File

/**
 * RONDA 3: registro persistente de políticas connmgr/npm aplicadas.
 * Antes solo vivían en memoria: si el proceso moría (o se desinstalaba
 * AntiV) con el corte activo, las apps quedaban sin red y nadie sabía
 * a quién restaurar. El registro se escribe ANTES de aplicar y se
 * borra tras retirar; la limpieza huérfana lo usa con el cortafuegos
 * apagado.
 */
object PolicyRegistry {
    data class Entry(
        val backend: String,
        val uids: Set<Int> = emptySet(),
        val pkgs: Set<String> = emptySet()
    )

    fun encode(entry: Entry): String = buildString {
        appendLine(entry.backend)
        appendLine(entry.uids.sorted().joinToString(","))
        append(entry.pkgs.sorted().joinToString(","))
    }

    fun decode(text: String): Entry? {
        val lines = text.split("\n")
        if (lines.size < 3) return null
        val backend = lines[0].trim()
        if (backend != "connmgr" && backend != "npm") return null
        val uids = lines[1].split(',').mapNotNull { it.trim().toIntOrNull() }.toSet()
        val pkgs = lines[2].split(',').map { it.trim() }
            .filter { it.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) }
            .toSet()
        return Entry(backend, uids, pkgs)
    }

    fun file(dir: File): File = File(dir, "policy-applied.txt")

    fun save(dir: File, entry: Entry) {
        runCatching {
            val tmp = File(dir, "policy-applied.txt.tmp")
            tmp.writeText(encode(entry))
            if (!tmp.renameTo(file(dir))) {
                tmp.copyTo(file(dir), overwrite = true)
                tmp.delete()
            }
        }
    }

    fun load(dir: File): Entry? = runCatching {
        file(dir).takeIf { it.exists() }?.let { decode(it.readText()) }
    }.getOrNull()

    fun clear(dir: File) {
        runCatching { file(dir).delete() }
    }
}
