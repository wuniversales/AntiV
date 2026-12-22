package com.antiv.app.data.lan

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Calendar
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal

/**
 * Identidad TLS del dispositivo para compartir bases por LAN: par de
 * claves EC en AndroidKeyStore (la privada nunca sale del almacén) con
 * certificado autofirmado. La confianza no viene de una CA: viene del
 * emparejamiento con código SAS confirmado en ambas pantallas y del
 * pinning posterior de la huella de la clave pública del par.
 */
object LanIdentity {

    private const val ALIAS = "antiv_lan_identity"

    /** Huella (SHA-256 del SPKI) de nuestra clave pública; crea la identidad si falta. */
    fun fingerprint(): String = LanShareLogic.fingerprintOf(certificate().publicKey.encoded)

    fun certificate(): X509Certificate {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getCertificate(ALIAS) as? X509Certificate)?.let { return it }
        val start = Calendar.getInstance()
        val end = Calendar.getInstance().apply { add(Calendar.YEAR, 10) }
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(
                java.security.spec.ECGenParameterSpec("secp256r1")
            )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setCertificateSubject(X500Principal("CN=AntiV LAN"))
            .setCertificateSerialNumber(BigInteger.ONE)
            .setCertificateNotBefore(start.time)
            .setCertificateNotAfter(end.time)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            .apply { initialize(spec) }
            .generateKeyPair()
        return keyStore.getCertificate(ALIAS) as X509Certificate
    }

    /**
     * Contexto TLS mutuo: presentamos nuestro certificado y aceptamos el
     * del par solo si [acceptPeer] lo aprueba por su huella (emparejado
     * fijado, o ventana de emparejamiento abierta con SAS por confirmar).
     */
    fun sslContext(acceptPeer: (fingerprint: String) -> Boolean): SSLContext {
        certificate() // asegura que la identidad existe
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val keyManagers = KeyManagerFactory
            .getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(keyStore, null) }
            .keyManagers
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
                check(chain)

            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) =
                check(chain)

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()

            private fun check(chain: Array<X509Certificate>) {
                val leaf = chain.firstOrNull()
                    ?: throw java.security.cert.CertificateException("sin certificado del par")
                val fingerprint = LanShareLogic.fingerprintOf(leaf.publicKey.encoded)
                if (!acceptPeer(fingerprint)) {
                    throw java.security.cert.CertificateException(
                        "dispositivo LAN no emparejado"
                    )
                }
            }
        }
        return SSLContext.getInstance("TLS").apply {
            init(keyManagers, arrayOf(trustManager), null)
        }
    }

    /** Huella del certificado que presentó el par en una sesión TLS. */
    fun peerFingerprint(session: javax.net.ssl.SSLSession): String? = runCatching {
        val cert = session.peerCertificates.firstOrNull() as? X509Certificate
        cert?.let { LanShareLogic.fingerprintOf(it.publicKey.encoded) }
    }.getOrNull()
}
