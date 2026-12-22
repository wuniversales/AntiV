package com.antiv.app.data.lan

import java.io.File
import java.security.MessageDigest

/**
 * Compartir bases entre dispositivos del usuario por red local (LAN),
 * lógica pura sin Android para poder testearla.
 *
 * MODELO DE AMENAZAS (la razón de ser de este diseño):
 *  - El dispositivo que comparte NO es de confianza. Puede estar
 *    comprometido o llevar la app modificada: su objetivo sería servir
 *    una base alterada (p. ej. sin la firma del malware que él lleva) o
 *    una base vieja para congelar a los demás.
 *  - Por eso NO se comparte la mezcla local de fuentes: esa mezcla no
 *    lleva la firma de nadie y se podría manipular en local sin que el
 *    receptor pudiera distinguirla de una buena.
 *  - Se comparten los archivos ORIGINALES tal cual se descargaron
 *    (main.cvd, daily.cvd) y el receptor los verifica como si vinieran
 *    de internet: firma dsig de ClamAV obligatoria (clave privada solo
 *    de ClamAV, no falsificable por un dispositivo comprometido), MD5 de
 *    cabecera contra el cuerpo, parseo completo, anti-retroceso de
 *    versión y commit transaccional con rollback. Lo peor que puede
 *    hacer un emisor malo es no compartir o compartir algo viejo, y
 *    ambas cosas se detectan y se rechazan.
 *  - custom.cvd NO se comparte: es una fuente de terceros sin firma de
 *    ClamAV que verificar; compartirla sería confiar en el emisor.
 *  - Una base reempaquetada tras cdiff tampoco se comparte como oficial:
 *    su dsig va vacío a propósito (no se finge la firma), así que el
 *    receptor la rechazaría; el emisor la excluye del manifiesto.
 *  - El emparejamiento (SAS de 6 dígitos confirmado en ambas pantallas
 *    + pinning de la clave TLS) solo decide CON QUIÉN se habla; la
 *    seguridad de la base no depende de él.
 */
object LanShareLogic {

    /**
     * Únicos archivos compartibles: oficiales firmados por ClamAV e
     * iRepair Shield firmado Ed25519 (verificable en el receptor con la
     * clave fijada). Echap/Amnesty/ESET no llevan firma propia:
     * compartirlos obligaría a confiar en el emisor, así que no se
     * comparten por LAN; se descargan por HTTPS de su fuente.
     */
    val SHAREABLE = listOf(
        "main.cvd", "daily.cvd",
        "malware-hashes-core.json", "malware-hashes-core.json.sig",
        "malware-signatures.json", "malware-signatures.json.sig",
        "malware-iocs.json", "malware-iocs.json.sig"
    )

    fun isIrepair(name: String): Boolean = name.startsWith("malware-")

    /** Tope defensivo por archivo (main/daily reales: cientos de MB). */
    const val MAX_FILE_BYTES = 900L * 1024 * 1024

    /** Entrada del manifiesto: un archivo original ofrecido. */
    data class Entry(
        val name: String,
        val version: Int,
        val date: String,
        val signatures: Long,
        val sizeBytes: Long,
        val sha256: String
    )

    data class Manifest(val deviceName: String, val entries: List<Entry>)

    /**
     * Formato de cable del manifiesto, texto plano línea a línea:
     * ```
     * ANTIV-LAN-MANIFEST 1
     * device <nombre sin saltos, recortado>
     * file main.cvd <versión> <firmas> <bytes> <sha256> <fecha...>
     * end
     * ```
     * La fecha va al final porque la de la cabecera CVD lleva espacios.
     */
    fun encodeManifest(manifest: Manifest): String = buildString {
        appendLine("ANTIV-LAN-MANIFEST 1")
        appendLine("device " + sanitizeDeviceName(manifest.deviceName))
        for (e in manifest.entries) {
            appendLine(
                "file ${e.name} ${e.version} ${e.signatures} ${e.sizeBytes} " +
                    "${e.sha256} ${e.date.replace('\n', ' ').replace('\r', ' ')}"
            )
        }
        appendLine("end")
    }

    /** Parseo estricto: cualquier línea dudosa invalida el manifiesto. */
    fun decodeManifest(text: String): Manifest? {
        val lines = text.split("\n").map { it.trimEnd('\r') }.filter { it.isNotEmpty() }
        if (lines.size < 3 || lines.first() != "ANTIV-LAN-MANIFEST 1") return null
        if (lines.last() != "end") return null
        if (!lines[1].startsWith("device ")) return null
        val device = sanitizeDeviceName(lines[1].removePrefix("device "))
        val entries = ArrayList<Entry>()
        val seen = HashSet<String>()
        for (line in lines.subList(2, lines.size - 1)) {
            val parts = line.split(" ", limit = 7)
            if (parts.size < 7 || parts[0] != "file") return null
            val name = parts[1]
            if (name !in SHAREABLE || !seen.add(name)) return null
            val version = parts[2].toIntOrNull() ?: return null
            val signatures = parts[3].toLongOrNull() ?: return null
            val size = parts[4].toLongOrNull() ?: return null
            val sha = parts[5].lowercase()
            if (version <= 0 || signatures < 0) return null
            if (size <= 0 || size > MAX_FILE_BYTES) return null
            if (sha.length != 64 || sha.any { Character.digit(it, 16) < 0 }) return null
            if (parts[6].isBlank() || parts[6].length > 64) return null
            entries += Entry(name, version, parts[6].trim(), signatures, size, sha)
        }
        if (entries.isEmpty()) return null
        return Manifest(device, entries)
    }

    fun sanitizeDeviceName(raw: String): String =
        raw.replace(Regex("[\\r\\n\\t]"), " ").trim().take(48).ifBlank { "AntiV" }

    /**
     * Anti-retroceso y selección: de lo ofrecido, qué merece descargarse
     * dado lo instalado ([installedVersions]: nombre -> versión CVD, 0 o
     * ausente si no hay base). Solo versiones estrictamente más nuevas;
     * una igual o más vieja NUNCA se acepta (un emisor comprometido no
     * puede congelar ni rebajar al receptor). Las bases son
     * independientes: se puede aceptar daily nueva aunque main ofrecida
     * sea vieja, porque cada archivo se verifica por separado.
     */
    fun selectNewer(manifest: Manifest, installedVersions: Map<String, Int>): List<Entry> =
        manifest.entries.filter { it.version > (installedVersions[it.name] ?: 0) }

    /**
     * Código corto de autenticación (SAS) para el emparejamiento: 6
     * dígitos derivados de ambas huellas de clave y un nonce de sesión.
     * Se muestra en las DOS pantallas y el usuario confirma que coincide
     * (en TV, con el mando; sin cámara ni QR). Un intermediario en la
     * LAN tendría claves distintas en cada lado y los códigos no
     * coincidirían.
     */
    fun pairingSas(fingerprintA: String, fingerprintB: String, nonceHex: String): String {
        val (first, second) = listOf(fingerprintA.lowercase(), fingerprintB.lowercase()).sorted()
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("antiv-lan-pair|$first|$second|${nonceHex.lowercase()}".toByteArray(Charsets.UTF_8))
        var value = 0L
        for (i in 0 until 4) value = (value shl 8) or (digest[i].toLong() and 0xFF)
        return "%06d".format(value % 1_000_000)
    }

    /** Huella de una clave pública: SHA-256 hex de su codificación SPKI. */
    fun fingerprintOf(publicKeyEncoded: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(publicKeyEncoded)
            .joinToString("") { "%02x".format(it) }

    /** SHA-256 hex de un archivo, en streaming. */
    fun sha256Of(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n <= 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * Ventana de emparejamiento: caduca y limita intentos, para que un
     * vecino en la LAN no pueda estar probando emparejamientos sin que
     * el usuario lo vea. Pura: el reloj se inyecta.
     */
    class PairingWindow(
        private val ttlMs: Long = 5 * 60_000L,
        private val maxAttempts: Int = 3
    ) {
        private var openedAtMs: Long = -1
        private var attempts: Int = 0

        fun open(nowMs: Long) {
            openedAtMs = nowMs
            attempts = 0
        }

        fun close() {
            openedAtMs = -1
            attempts = 0
        }

        fun isOpen(nowMs: Long): Boolean =
            openedAtMs >= 0 && nowMs - openedAtMs in 0..ttlMs && attempts < maxAttempts

        /** Registra un intento; false si la ventana ya no admite más. */
        fun registerAttempt(nowMs: Long): Boolean {
            if (!isOpen(nowMs)) return false
            attempts++
            return true
        }
    }
}
