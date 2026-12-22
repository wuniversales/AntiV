package com.antiv.app.engine

/**
 * Procedencia de un veredicto online: qué motor lo dio, cuándo y si vino
 * de una consulta nueva o de la caché local por hash. Se muestra en el
 * informe detallado por motor y en la tarjeta de detección (historial),
 * para que un «limpio» o un «detectado» de hace días no parezca de ahora.
 *
 * Decisión de persistencia: la caché por hash (SharedPreferences) guarda
 * motor + instante de guardado (formato v2, compatible con el v1); la
 * detección guardada en el historial lleva además `verdictAt` /
 * `verdictSource` en Room (migración 3→4), porque el historial vive más
 * que la caché (que caduca y se poda).
 */
enum class VerdictSource {
    /** El motor respondió en esta misma tirada de escaneo. */
    FRESH,

    /** Veredicto reutilizado de la caché local por hash. */
    CACHE;

    companion object {
        /** Nombre guardado en Room/prefs → fuente, o null si no consta. */
        fun parse(name: String?): VerdictSource? =
            entries.firstOrNull { it.name == name }
    }
}

data class VerdictProvenance(
    /** Id estable del motor (EngineIds.*); "" si ningún motor lo conocía. */
    val engineId: String,
    /** Nombre visible del motor (p. ej. "VirusTotal"). */
    val engineName: String,
    /** Instante del veredicto (consulta nueva) o de su guardado en caché. */
    val atMs: Long,
    val source: VerdictSource
)
