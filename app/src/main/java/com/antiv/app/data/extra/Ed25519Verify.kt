package com.antiv.app.data.extra

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Verificación Ed25519 pura (RFC 8032), solo verificar: la app no firma
 * nada. Existe porque `Signature.getInstance("Ed25519")` en Android
 * exige API 33+ y AntiV soporta TV más viejas; iRepair firma sus JSON
 * con Ed25519 y la clave pública va fijada en la app.
 *
 * Ecuación de verificación: [S]B = R + [H(R || A || M)]A sobre
 * Edwards25519. Cualquier entrada mal formada devuelve false.
 */
object Ed25519Verify {

    private val P: BigInteger =
        BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger = BigInteger(
        "37095705934669439343138083508754565189542113879843219016388785533085940283555"
    )
    private val I: BigInteger = BigInteger.TWO.modPow(
        P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(4)), P
    )
    private val BY: BigInteger = BigInteger(
        "46316835694926478169428394003475163141307993866256225615783033603165251855960"
    )
    private val BX: BigInteger = recoverX(BY, even = true)

    private data class Point(val x: BigInteger, val y: BigInteger)

    private val BASE = Point(BX, BY)
    private val IDENTITY = Point(BigInteger.ZERO, BigInteger.ONE)

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val a = decodePoint(publicKey) ?: return false
        val rBytes = signature.copyOfRange(0, 32)
        val r = decodePoint(rBytes) ?: return false
        val s = littleEndian(signature.copyOfRange(32, 64))
        if (s >= L) return false
        val hash = MessageDigest.getInstance("SHA-512").apply {
            update(rBytes)
            update(publicKey)
            update(message)
        }.digest()
        val k = littleEndian(hash).mod(L)
        val left = scalarMultiply(BASE, s)
        val right = add(r, scalarMultiply(a, k))
        return left.x == right.x && left.y == right.y
    }

    private fun littleEndian(bytes: ByteArray): BigInteger {
        var value = BigInteger.ZERO
        for (i in bytes.indices.reversed()) {
            value = value.shiftLeft(8).add(BigInteger.valueOf(bytes[i].toLong() and 0xFF))
        }
        return value
    }

    private fun decodePoint(bytes: ByteArray): Point? {
        val yWithSign = littleEndian(bytes)
        val sign = yWithSign.testBit(255)
        val y = yWithSign.clearBit(255)
        if (y >= P) return null
        val x = recoverX(y, even = !sign)
        // recoverX devuelve la raíz par; si el signo pide impar, se niega
        val signedX = if (x.testBit(0) == sign) x else P.subtract(x)
        if (sign && signedX.signum() == 0) return null
        return Point(signedX, y)
    }

    /** x = sqrt((y²-1)/(d·y²+1)) mod p, raíz par (RFC 8032 §5.1.3). */
    private fun recoverX(y: BigInteger, even: Boolean): BigInteger {
        val y2 = y.multiply(y).mod(P)
        val numerator = y2.subtract(BigInteger.ONE).mod(P)
        val denominator = D.multiply(y2).add(BigInteger.ONE).mod(P)
        val xx = numerator.multiply(denominator.modInverse(P)).mod(P)
        var x = xx.modPow(P.add(BigInteger.valueOf(3)).divide(BigInteger.valueOf(8)), P)
        val check = x.multiply(x).subtract(xx).mod(P)
        if (check.signum() != 0) {
            x = x.multiply(I).mod(P)
            if (x.multiply(x).subtract(xx).mod(P).signum() != 0) {
                // Sin raíz: punto inválido; se devuelve 0 y la ecuación
                // de verificación fallará (nunca acepta por accidente)
                return BigInteger.ZERO
            }
        }
        if (x.testBit(0) != !even) x = P.subtract(x)
        return x
    }

    private fun add(p: Point, q: Point): Point {
        val x1x2 = p.x.multiply(q.x).mod(P)
        val y1y2 = p.y.multiply(q.y).mod(P)
        val dxxyy = D.multiply(x1x2).multiply(y1y2).mod(P)
        val x = p.x.multiply(q.y).add(q.x.multiply(p.y)).mod(P)
            .multiply(BigInteger.ONE.add(dxxyy).modInverse(P)).mod(P)
        val y = y1y2.add(x1x2).mod(P)
            .multiply(BigInteger.ONE.subtract(dxxyy).mod(P).modInverse(P)).mod(P)
        return Point(x, y)
    }

    private fun scalarMultiply(point: Point, scalar: BigInteger): Point {
        var result = IDENTITY
        var addend = point
        var e = scalar
        while (e.signum() > 0) {
            if (e.testBit(0)) result = add(result, addend)
            addend = add(addend, addend)
            e = e.shiftRight(1)
        }
        return result
    }
}
