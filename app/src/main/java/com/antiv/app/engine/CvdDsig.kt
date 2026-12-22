package com.antiv.app.engine

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Verificación de la firma digital (dsig) de las bases CVD oficiales de
 * ClamAV, réplica de `cli_versig` en libclamav/dsig.c. Puro (solo
 * [BigInteger]), sin dependencias de Android, para poder testearlo en JVM.
 *
 * Esquema de ClamAV (RSA "crudo", sin padding ni hash adicional):
 *  - La cabecera CVD de 512 bytes es
 *    `ClamAV-VDB:fecha:versión:firmas:fl:md5:dsig:builder:buildtime`
 *    (MD5 en el campo 5 y dsig en el 6 tras partir por ':').
 *  - El dsig se decodifica con el alfabeto `a-zA-Z0-9+/`, sumando
 *    `valor << (6*i)` para el carácter i-ésimo (little-endian de 6 bits).
 *  - `plain = cipher^e mod n` con la clave pública oficial de abajo.
 *  - Los 16 bytes bajos de `plain` en big-endian, en hexadecimal, deben
 *    igualar el MD5 de la cabecera. Como el MD5 ya se comprobó contra el
 *    cuerpo del archivo, esto autentica el cuerpo entero: un espejo
 *    comprometido o un intermediario ya no puede servir una base alterada
 *    con un MD5 recalculado, porque no puede firmar ese MD5 nuevo.
 *
 * La clave es la pública oficial de ClamAV (CLI_NSTR/CLI_ESTR de
 * libclamav/dsig.c). [verify] acepta módulo/exponente inyectables solo
 * para los tests con un par RSA sintético; en producción se usan los
 * oficiales por defecto.
 */
object CvdDsig {

    /** Módulo RSA público oficial de ClamAV (CLI_NSTR, decimal). */
    val OFFICIAL_MODULUS = BigInteger(
        "118640995551645342603070001658453189751527774412027743746599405743243142607464144767361060640655844749760788890022283424922762488917565551002467771109669598189410434699034532232228621591089508178591428456220796841621637175567590476666928698770143328137383952820383197532047771780196576957695822641224262693037"
    )

    /** Exponente RSA público oficial de ClamAV (CLI_ESTR, decimal). */
    val OFFICIAL_EXPONENT = BigInteger("100001027")

    /**
     * Solo las bases oficiales llevan firma de ClamAV. `custom.cvd` es una
     * fuente de terceros que el usuario configura expresamente: puede venir
     * sin firmar o firmada con otra clave, así que exigirle el dsig de
     * ClamAV rompería fuentes legítimas; ahí se mantiene la comprobación
     * MD5 de la cabecera y el HTTPS obligatorio. Los nombres llegan de
     * constantes internas del descargador, no del servidor.
     */
    fun isOfficialDatabase(name: String): Boolean =
        name == "main.cvd" || name == "daily.cvd"

    /**
     * True si [dsig] es una firma válida de [headerMd5Hex] bajo la clave
     * (módulo, exponente) dada. Cualquier entrada mal formada (dsig nulo o
     * vacío, caracteres fuera del alfabeto, MD5 no hexadecimal de 32
     * dígitos, cipher >= módulo) devuelve false, nunca lanza.
     */
    fun verify(
        headerMd5Hex: String,
        dsig: String?,
        modulus: BigInteger = OFFICIAL_MODULUS,
        exponent: BigInteger = OFFICIAL_EXPONENT
    ): Boolean {
        val expectedMd5 = headerMd5Hex.trim().lowercase()
        if (expectedMd5.length != 32 || expectedMd5.any { Character.digit(it, 16) < 0 }) {
            return false
        }
        val signature = dsig?.trim().orEmpty()
        if (signature.isEmpty() || modulus.signum() <= 0 || exponent.signum() <= 0) {
            return false
        }
        // Tope generoso: el dsig oficial ronda los 171 caracteres (1024
        // bits a 6 bits por carácter); esto solo corta entradas absurdas
        // antes de construir un BigInteger gigante.
        if (signature.length > 4096) return false

        var cipher = BigInteger.ZERO
        for (i in signature.indices) {
            val value = alphabetValue(signature[i]) ?: return false
            cipher = cipher.add(BigInteger.valueOf(value.toLong()).shiftLeft(6 * i))
        }
        // Una firma canónica es un residuo módulo n; fuera de rango es
        // mal formada aunque el modPow pudiera calcularse igual.
        if (cipher >= modulus) return false

        val plain = runCatching { cipher.modPow(exponent, modulus) }.getOrNull()
            ?: return false
        // 16 bytes bajos en big-endian == plain mod 2^128, con ceros a la
        // izquierda hasta completar los 32 dígitos hex del MD5.
        val recoveredMd5 = plain.mod(BigInteger.ONE.shiftLeft(128))
            .toString(16).padStart(32, '0')
        return MessageDigest.isEqual(
            recoveredMd5.toByteArray(Charsets.US_ASCII),
            expectedMd5.toByteArray(Charsets.US_ASCII)
        )
    }

    /** Valor de un carácter en el alfabeto dsig `a-zA-Z0-9+/`, o null. */
    private fun alphabetValue(c: Char): Int? = when (c) {
        in 'a'..'z' -> c - 'a'
        in 'A'..'Z' -> 26 + (c - 'A')
        in '0'..'9' -> 52 + (c - '0')
        '+' -> 62
        '/' -> 63
        else -> null
    }
}
