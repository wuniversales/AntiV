package com.antiv.app

import com.antiv.app.engine.CvdDsig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey

/**
 * Firma dsig de las bases CVD oficiales (ver [CvdDsig]).
 *
 * Fixture sintético: se genera un par RSA propio y se firma un MD5 con el
 * mismo esquema de ClamAV (cipher = md5^d mod n, codificado en el alfabeto
 * a-zA-Z0-9+/ en little-endian de 6 bits), inyectando módulo/exponente en
 * el verificador. Así se prueba el algoritmo completo sin necesitar la
 * clave privada de ClamAV ni una base real de cientos de MB.
 */
class CvdDsigTest {

    private val keyPair = KeyPairGenerator.getInstance("RSA")
        .apply { initialize(1024) }.generateKeyPair()
    private val modulus = (keyPair.public as RSAPublicKey).modulus
    private val exponent = (keyPair.public as RSAPublicKey).publicExponent
    private val privateExponent = (keyPair.private as RSAPrivateKey).privateExponent

    /** Codifica como ClamAV: carácter i = bits [6i, 6i+6) del cipher. */
    private fun encodeDsig(cipher: BigInteger): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
        val out = StringBuilder()
        var rest = cipher
        do {
            out.append(alphabet[rest.and(BigInteger.valueOf(63)).toInt()])
            rest = rest.shiftRight(6)
        } while (rest.signum() > 0)
        return out.toString()
    }

    private fun sign(md5Hex: String): String =
        encodeDsig(BigInteger(md5Hex, 16).modPow(privateExponent, modulus))

    private fun verify(md5Hex: String, dsig: String?): Boolean =
        CvdDsig.verify(md5Hex, dsig, modulus, exponent)

    @Test
    fun `acepta un dsig valido firmado con el esquema de ClamAV`() {
        val md5 = "44d88612fea8a8f36de82e1278abb02f" // MD5 de EICAR
        assertTrue(verify(md5, sign(md5)))
        // El MD5 de la cabecera puede venir en mayúsculas
        assertTrue(verify(md5.uppercase(), sign(md5)))
    }

    @Test
    fun `acepta un MD5 con ceros a la izquierda`() {
        // plain < 2^120: sin rellenar a 32 dígitos hex no casaría
        val md5 = "000102030405060708090a0b0c0d0e0f"
        assertTrue(verify(md5, sign(md5)))
    }

    @Test
    fun `rechaza un dsig alterado`() {
        val md5 = "44d88612fea8a8f36de82e1278abb02f"
        val dsig = sign(md5)
        // Cambia el primer carácter por otro válido del alfabeto: el
        // cipher cambia y ya no descifra a este MD5
        val altered = (if (dsig[0] == 'a') 'b' else 'a') + dsig.drop(1)
        assertFalse(verify(md5, altered))
        // Y un dsig truncado tampoco
        assertFalse(verify(md5, dsig.dropLast(4)))
    }

    @Test
    fun `rechaza el dsig de otro MD5`() {
        // Firma auténtica, pero de otra base: no autentica este MD5
        val other = "0123456789abcdef0123456789abcdef"
        assertFalse(verify("44d88612fea8a8f36de82e1278abb02f", sign(other)))
    }

    @Test
    fun `rechaza dsig ausente vacio o con caracteres invalidos`() {
        val md5 = "44d88612fea8a8f36de82e1278abb02f"
        val dsig = sign(md5)
        assertFalse(verify(md5, null))
        assertFalse(verify(md5, ""))
        assertFalse(verify(md5, "   "))
        // '-' y '_' son del base64url, no del alfabeto dsig; '=' es padding
        assertFalse(verify(md5, dsig.dropLast(1) + "-"))
        assertFalse(verify(md5, dsig.dropLast(1) + "_"))
        assertFalse(verify(md5, "$dsig="))
        assertFalse(verify(md5, dsig.replaceRange(3, 4, "!")))
        assertFalse(verify(md5, dsig.replaceRange(3, 4, " ")))
    }

    @Test
    fun `rechaza un MD5 de cabecera mal formado`() {
        val md5 = "44d88612fea8a8f36de82e1278abb02f"
        val dsig = sign(md5)
        assertFalse(verify("", dsig))
        assertFalse(verify(md5.dropLast(2), dsig))
        assertFalse(verify("z".repeat(32), dsig))
    }

    @Test
    fun `solo main y daily son bases oficiales con dsig obligatorio`() {
        assertTrue(CvdDsig.isOfficialDatabase("main.cvd"))
        assertTrue(CvdDsig.isOfficialDatabase("daily.cvd"))
        // custom.cvd: fuente de terceros, puede no venir firmada por ClamAV
        assertFalse(CvdDsig.isOfficialDatabase("custom.cvd"))
        assertFalse(CvdDsig.isOfficialDatabase("main.cvd.part"))
    }

    @Test
    fun `la clave oficial por defecto es la de ClamAV`() {
        // CLI_NSTR / CLI_ESTR de libclamav/dsig.c
        assertEquals(BigInteger("100001027"), CvdDsig.OFFICIAL_EXPONENT)
        assertEquals(1024, CvdDsig.OFFICIAL_MODULUS.bitLength())
        assertTrue(CvdDsig.OFFICIAL_MODULUS.testBit(0)) // impar, como todo RSA
        // Un dsig sintético no verifica contra la clave oficial
        val md5 = "44d88612fea8a8f36de82e1278abb02f"
        assertFalse(CvdDsig.verify(md5, sign(md5)))
    }
}
