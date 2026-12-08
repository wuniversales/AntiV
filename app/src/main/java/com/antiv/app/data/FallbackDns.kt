package com.antiv.app.data

import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * DNS con reserva por DNS-over-HTTPS (DoH).
 *
 * Algunas redes/aplicaciones de filtrado rompen la resolución del DNS del
 * sistema para apps concretas (mientras el navegador funciona, porque Chrome
 * y similares usan su propio DoH). Ante un fallo del resolver del sistema,
 * este Dns consulta los resolvers públicos de Cloudflare (1.1.1.1) y Google
 * (8.8.8.8) por HTTPS — con IPs literales, para no depender del DNS roto —
 * y usa la respuesta JSON como lista de direcciones.
 */
object FallbackDns : Dns {

    private data class CacheEntry(val addresses: List<InetAddress>, val at: Long)

    private val cache = ConcurrentHashMap<String, CacheEntry>()

    private const val CACHE_TTL_MS = 5 * 60 * 1000L

    private val dohClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()

    override fun lookup(hostname: String): List<InetAddress> {
        val cached = cache[hostname]
        if (cached != null && System.currentTimeMillis() - cached.at < CACHE_TTL_MS) {
            return cached.addresses
        }
        val addresses = try {
            Dns.SYSTEM.lookup(hostname)
        } catch (systemFailure: UnknownHostException) {
            dohLookup(hostname) ?: throw systemFailure
        }
        if (addresses.isNotEmpty()) {
            cache[hostname] = CacheEntry(addresses, System.currentTimeMillis())
        }
        return addresses
    }

    /** Consulta A por JSON-DoH; devuelve null si ningún resolver responde. */
    private fun dohLookup(hostname: String): List<InetAddress>? {
        val endpoints = listOf(
            "https://1.1.1.1/dns-query?name=$hostname&type=A",
            "https://8.8.8.8/resolve?name=$hostname&type=A"
        )
        for (endpoint in endpoints) {
            try {
                val request = Request.Builder()
                    .url(endpoint)
                    .header("Accept", "application/dns-json")
                    .build()
                dohClient.newCall(request).execute().use { response ->
                    if (!response.isSuccessful) return@use
                    val body = response.body?.string() ?: return@use
                    val answers = JSONObject(body).optJSONArray("Answer") ?: return@use
                    val ips = mutableListOf<InetAddress>()
                    for (i in 0 until answers.length()) {
                        val answer = answers.optJSONObject(i) ?: continue
                        if (answer.optInt("type") == 1) {
                            runCatching { InetAddress.getByName(answer.getString("data")) }
                                .getOrNull()?.let { ips.add(it) }
                        }
                    }
                    if (ips.isNotEmpty()) return ips
                }
            } catch (_: Exception) {
                // endpoint caído o bloqueado: siguiente resolver
            }
        }
        return null
    }
}
