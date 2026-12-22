package com.antiv.app.online

import com.antiv.app.engine.Severity
import kotlinx.coroutines.delay
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.asRequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * v1.4.1: motores en línea SIN clave API (idea y endpoints tomados de un
 * servicio de KDE "ScanFile"). NordVPN consulta solo el hash; Jotti, Dr.Web,
 * "ClamAV online" (garyshood.com) y SecureZZ SUBEN el archivo completo y
 * devuelven un veredicto. Todos son endpoints web no oficiales: pueden
 * cambiar, limitar o dejar de funcionar sin aviso; cada fallo se trata como
 * "no disponible" y nunca rompe el escaneo.
 */

/** Veredicto de un motor que analiza SUBIENDO el archivo. */
sealed class UploadScanVerdict {
    data class Malicious(val label: String, val severity: Severity) : UploadScanVerdict()
    data object Clean : UploadScanVerdict()

    /**
     * El servicio aceptó el archivo pero el análisis no terminó a tiempo.
     * [resumeToken] permite retomar el sondeo más tarde sin re-subir
     * (id de trabajo de Jotti, código de resultados de ClamAV online).
     */
    data class Queued(val resumeToken: String = "") : UploadScanVerdict()
    data object RateLimited : UploadScanVerdict()
    data class Failed(val reason: String) : UploadScanVerdict()
}

private fun quickClient() = OkHttpClient.Builder()
    .dns(com.antiv.app.data.FallbackDns)
    .connectTimeout(15, TimeUnit.SECONDS).readTimeout(30, TimeUnit.SECONDS)
    .callTimeout(45, TimeUnit.SECONDS).build()

private fun uploadClient() = OkHttpClient.Builder()
    .dns(com.antiv.app.data.FallbackDns)
    .connectTimeout(15, TimeUnit.SECONDS).readTimeout(120, TimeUnit.SECONDS)
    .callTimeout(240, TimeUnit.SECONDS).build()

private const val UA =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"

private fun multipart(file: File, field: String, extra: Map<String, String>): MultipartBody {
    val b = MultipartBody.Builder().setType(MultipartBody.FORM)
    for ((k, v) in extra) b.addFormDataPart(k, v)
    b.addFormDataPart(
        field, file.name,
        file.asRequestBody("application/octet-stream".toMediaTypeOrNull())
    )
    return b.build()
}

/** Quita etiquetas HTML y entidades básicas, compacta espacios. */
private fun stripHtml(html: String): String = html
    .replace(Regex("<[^>]*>"), " ")
    .replace("&nbsp;", " ").replace("&gt;", ">").replace("&lt;", "<")
    .replace("&amp;", "&").replace("&quot;", "\"")
    .replace(Regex("[ \\t]+"), " ")

/**
 * NordVPN File Checker: POST {"sha256": h} a file-checker.nordvpn.com.
 * Solo viaja el hash. categories[] con id != 0 o descripción no vacía = malicioso;
 * entradas "id 0" sin texto = conocido limpio; sin categories = no lo conoce.
 */
class NordVpnClient {
    private val client = quickClient()

    fun check(sha256: String): HashVerdict = try {
        val body = "{\"sha256\":\"$sha256\"}"
            .toRequestBody("application/json".toMediaTypeOrNull())
        val req = Request.Builder()
            .url("https://file-checker.nordvpn.com/v1/public-filehash-checker/check")
            .header("accept", "application/json")
            .header("origin", "https://nordvpn.com")
            .header("referer", "https://nordvpn.com/")
            .header("user-agent", UA)
            .post(body).build()
        client.newCall(req).execute().use { r ->
            when (r.code) {
                200 -> {
                    val json = JSONObject(r.body?.string() ?: "{}")
                    val cats = json.optJSONArray("categories")
                    if (cats == null || cats.length() == 0) {
                        HashVerdict.NotFound
                    } else {
                        val bad = ArrayList<String>()
                        var benign = false
                        for (i in 0 until cats.length()) {
                            val c = cats.optJSONObject(i) ?: continue
                            val descs = c.optJSONArray("description")
                            val texts = ArrayList<String>()
                            if (descs != null) {
                                for (j in 0 until descs.length()) {
                                    descs.optString(j, "").takeIf { it.isNotBlank() }
                                        ?.let { texts += it }
                                }
                            }
                            if (c.optInt("id", 0) != 0 || texts.isNotEmpty()) bad += texts
                            else benign = true
                        }
                        if (bad.isNotEmpty()) {
                            HashVerdict.Malicious(
                                "NordVPN: " + bad.take(3).joinToString(", "),
                                Severity.HIGH
                            )
                        } else if (benign) HashVerdict.Clean else HashVerdict.NotFound
                    }
                }
                404 -> HashVerdict.NotFound
                429 -> HashVerdict.RateLimited
                else -> HashVerdict.Failed("http-${r.code}")
            }
        }
    } catch (e: Exception) {
        HashVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }
}

/**
 * Jotti (virusscan.jotti.org): sube el archivo (máx. 250 MB) y espera el
 * veredicto de sus motores (sondeo cada 4 s, ~50 s máx.; si no termina,
 * [UploadScanVerdict.Queued]).
 */
class JottiClient {
    private val up = uploadClient()
    private val poll = quickClient()

    suspend fun scan(file: File): UploadScanVerdict = try {
        val req = Request.Builder()
            .url("https://virusscan.jotti.org/en-US/submit-file?isAjax=true")
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Origin", "https://virusscan.jotti.org")
            .header("Referer", "https://virusscan.jotti.org/")
            .header("User-Agent", UA)
            .post(multipart(file, "sample-file[]", mapOf("MAX_FILE_SIZE" to "250000000")))
            .build()
        val id = up.newCall(req).execute().use { r ->
            if (r.code == 429) return UploadScanVerdict.RateLimited
            if (!r.isSuccessful) return UploadScanVerdict.Failed("http-${r.code}")
            val redirect = JSONObject(r.body?.string() ?: "{}").optString("redirecturl", "")
            redirect.substringAfterLast('/').takeIf { it.isNotBlank() }
        } ?: return UploadScanVerdict.Failed("sin-id")

        repeat(POLLS) {
            delay(4_000)
            // Un fallo transitorio de sondeo no aborta: se sigue esperando
            val v = runCatching { pollOnce(id) }.getOrNull()
            if (v is UploadScanVerdict.Malicious || v == UploadScanVerdict.Clean) return v
        }
        UploadScanVerdict.Queued(id)
    } catch (e: Exception) {
        UploadScanVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }

    /**
     * Re-consulta de un trabajo en cola sin re-subir el archivo: un solo
     * sondeo con el id guardado. Sigue en cola → [UploadScanVerdict.Queued]
     * con el mismo token; id caducado/error → Failed (el recheck pasará
     * entonces a la cadena por hash).
     */
    fun resume(id: String): UploadScanVerdict = try {
        pollOnce(id) ?: UploadScanVerdict.Queued(id)
    } catch (e: Exception) {
        UploadScanVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }

    /** Un sondeo: veredicto si terminó, null si sigue analizando. */
    private fun pollOnce(id: String): UploadScanVerdict? {
        val pReq = Request.Builder()
            .url("https://virusscan.jotti.org/ajax/filescanjobprogress.php?id=$id&lang=en-US")
            .header("User-Agent", UA).get().build()
        val json = poll.newCall(pReq).execute().use { r ->
            if (!r.isSuccessful) return UploadScanVerdict.Failed("http-${r.code}")
            JSONObject(r.body?.string() ?: "{}")
        }
        val done = json.optJSONObject("meta")?.optString("finishstamp", "")?.isNotBlank() == true
        if (!done) return null
        val scanners = json.optJSONObject("filescanner")
        if (scanners == null || scanners.length() == 0) return UploadScanVerdict.Clean
        val hits = ArrayList<String>()
        val keys = scanners.keys()
        while (keys.hasNext()) {
            val engine = keys.next()
            val v = scanners.optJSONObject(engine) ?: continue
            val malware = v.optString("malwarename", "").trim()
            if (malware.isNotEmpty() && malware != "null") hits += "$engine: $malware"
        }
        return if (hits.isNotEmpty()) {
            UploadScanVerdict.Malicious(
                "Jotti: " + hits.take(3).joinToString("; "), Severity.HIGH
            )
        } else UploadScanVerdict.Clean
    }

    companion object { private const val POLLS = 12 }
}

/**
 * Dr.Web (online.drweb.com): sube el archivo (máx. 10 MB) y responde con el
 * informe en HTML dentro del JSON. Se extrae "Virus(es) found: N".
 */
class DrWebClient {
    private val up = uploadClient()

    suspend fun scan(file: File): UploadScanVerdict = try {
        val req = Request.Builder()
            .url("https://online.drweb.com/result2/")
            .header("User-Agent", UA)
            .post(
                multipart(
                    file, "chkfile",
                    mapOf("mode" to "do_check", "lng" to "en", "format" to "interactive_html")
                )
            ).build()
        up.newCall(req).execute().use { r ->
            when {
                r.code == 429 -> UploadScanVerdict.RateLimited
                !r.isSuccessful -> UploadScanVerdict.Failed("http-${r.code}")
                else -> {
                    val json = JSONObject(r.body?.string() ?: "{}")
                    val data = json.optString("data", "")
                    if (data.isBlank()) {
                        UploadScanVerdict.Failed("respuesta-invalida")
                    } else {
                        val text = stripHtml(data)
                        val m = Regex("Virus\\(es\\) found:\\s*(\\d+)", RegexOption.IGNORE_CASE)
                            .find(text)
                        when {
                            m == null -> UploadScanVerdict.Failed("respuesta-invalida")
                            (m.groupValues[1].toIntOrNull() ?: 0) > 0 -> UploadScanVerdict.Malicious(
                                "Dr.Web: Virus(es) found: ${m.groupValues[1]}", Severity.HIGH
                            )
                            else -> UploadScanVerdict.Clean
                        }
                    }
                }
            }
        }
    } catch (e: Exception) {
        UploadScanVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }
}

/**
 * "ClamAV online" (garyshood.com, web de terceros NO oficial): sube el
 * archivo (máx. 100 MB) y sondea la página de resultados. Salida tipo
 * ClamAV: "…: nombre FOUND" o "… OK".
 */
class GaryshoodClient {
    private val up = uploadClient()
    private val poll = quickClient()

    suspend fun scan(file: File): UploadScanVerdict = try {
        val req = Request.Builder()
            .url("https://www.garyshood.com/virus/scan.php")
            .header("User-Agent", UA)
            .post(multipart(file, "userfile", mapOf("MAX_FILE_SIZE" to "100000000", "method" to "upload")))
            .build()
        val code = up.newCall(req).execute().use { r ->
            if (r.code == 429) return UploadScanVerdict.RateLimited
            if (!r.isSuccessful) return UploadScanVerdict.Failed("http-${r.code}")
            val html = r.body?.string() ?: ""
            Regex("results\\.php\\?r=([0-9a-zA-Z]+)").find(html)?.groupValues?.get(1)
        } ?: return UploadScanVerdict.Failed("sin-codigo")

        repeat(POLLS) {
            delay(4_000)
            // Como antes: un sondeo fallido o ilegible no aborta la espera;
            // si no llega veredicto queda en cola y se re-consulta después
            val v = runCatching { pollOnce(code) }.getOrNull()
            if (v is UploadScanVerdict.Malicious || v == UploadScanVerdict.Clean) return v
        }
        UploadScanVerdict.Queued(code)
    } catch (e: Exception) {
        UploadScanVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }

    /** Re-consulta con el código guardado, sin re-subir (ver JottiClient.resume). */
    fun resume(code: String): UploadScanVerdict = try {
        pollOnce(code) ?: UploadScanVerdict.Queued(code)
    } catch (e: Exception) {
        UploadScanVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }

    /** Un sondeo: veredicto si terminó, null si sigue analizando. */
    private fun pollOnce(code: String): UploadScanVerdict? {
        val pReq = Request.Builder()
            .url("https://www.garyshood.com/virus/results.php?r=$code")
            .header("User-Agent", UA).get().build()
        val text = poll.newCall(pReq).execute().use { r ->
            if (!r.isSuccessful) return UploadScanVerdict.Failed("http-${r.code}")
            stripHtml(r.body?.string() ?: "")
        }
        if (text.contains("is scanning", ignoreCase = true)) return null
        val found = Regex("([^\n]{1,120} FOUND)").find(text)?.groupValues?.get(1)?.trim()
        return when {
            found != null -> UploadScanVerdict.Malicious(
                "ClamAV online: $found", Severity.HIGH
            )
            text.contains(" OK") -> UploadScanVerdict.Clean
            else -> UploadScanVerdict.Failed("respuesta-invalida")
        }
    }

    companion object { private const val POLLS = 8 }
}

/**
 * SecureZZ (securezz.com): sube el archivo (máx. 100 MB) y responde JSON con
 * localScan.infected / virusName y un recuento de reglas YARA.
 */
class SecurezzClient(private val email: String = "", private val pass: String = "") {
    /** v1.4.1: cookies de sesión en memoria (login opcional, sube la cuota diaria) */
    private val jar = object : okhttp3.CookieJar {
        private val store = mutableMapOf<String, okhttp3.Cookie>()
        @Synchronized override fun saveFromResponse(url: okhttp3.HttpUrl, cookies: List<okhttp3.Cookie>) {
            cookies.forEach { store[it.name] = it }
        }
        @Synchronized override fun loadForRequest(url: okhttp3.HttpUrl): List<okhttp3.Cookie> =
            store.values.filter { it.matches(url) }
        @Synchronized fun clear() = store.clear()
    }
    private val up = uploadClient().newBuilder().cookieJar(jar).build()
    private var loggedIn = false

    /** Inicia sesión (email + clave, sin captcha). true si el servidor la acepta. */
    private fun login(): Boolean {
        if (email.isBlank() || pass.isBlank()) return false
        return try {
            val body = JSONObject().put("email", email).put("password", pass).toString()
                .toRequestBody("application/json".toMediaTypeOrNull())
            val req = Request.Builder().url("https://securezz.com/api/auth/login")
                .header("origin", "https://securezz.com")
                .header("referer", "https://securezz.com/es/login")
                .header("User-Agent", UA).post(body).build()
            up.newCall(req).execute().use { r ->
                val ok = r.isSuccessful &&
                    JSONObject(r.body?.string() ?: "{}").optString("status") == "success"
                loggedIn = ok
                ok
            }
        } catch (e: Exception) { false }
    }

    /** Botón «Probar»: devuelve un texto con el plan y la cuota, o el error. */
    fun testLogin(): String = try {
        if (email.isBlank() || pass.isBlank()) "Falta email o clave"
        else if (!login()) "No se pudo iniciar sesión (revisa email/clave; si la cuenta no está verificada, verifícala en la web)"
        else {
            val req = Request.Builder().url("https://securezz.com/api/auth/me")
                .header("User-Agent", UA).get().build()
            up.newCall(req).execute().use { r ->
                val j = JSONObject(r.body?.string() ?: "{}")
                val lim = j.optJSONObject("planLimits")
                "OK · plan " + j.optString("plan", "?") +
                    (if (lim != null) " · " + lim.optInt("dailyScans") + " análisis/día · " +
                        lim.optInt("uploadMB") + " MB" else "")
            }
        }
    } catch (e: Exception) { e.message ?: e.javaClass.simpleName }

    suspend fun scan(file: File): UploadScanVerdict {
        if (!loggedIn) login() // si falla, sigue en modo anónimo
        val v = scanOnce(file)
        // sesión caducada: un solo reintento con login nuevo
        if (v is UploadScanVerdict.Failed && v.reason.let { it == "http-401" || it == "http-403" } &&
            email.isNotBlank()
        ) {
            loggedIn = false
            jar.clear()
            login()
            return scanOnce(file)
        }
        return v
    }

    private fun scanOnce(file: File): UploadScanVerdict = try {
        val req = Request.Builder()
            .url("https://securezz.com/api/scan-av")
            .header("accept", "*/*")
            .header("origin", "https://securezz.com")
            .header("referer", "https://securezz.com/es/threat-scan")
            .header("User-Agent", UA)
            .post(multipart(file, "file", emptyMap()))
            .build()
        up.newCall(req).execute().use { r ->
            when {
                r.code == 429 -> UploadScanVerdict.RateLimited
                !r.isSuccessful -> UploadScanVerdict.Failed("http-${r.code}")
                else -> {
                    val json = JSONObject(r.body?.string() ?: "{}")
                    val local = json.optJSONObject("localScan")
                    val yara = json.optJSONObject("yaraScan")
                    if (local == null && yara == null) {
                        UploadScanVerdict.Failed("respuesta-invalida")
                    } else if (local?.optBoolean("infected", false) == true) {
                        val name = local.optString("virusName", "").trim()
                        UploadScanVerdict.Malicious(
                            "SecureZZ: " + name.ifBlank { "malware" }, Severity.HIGH
                        )
                    } else if ((yara?.optInt("count", 0) ?: 0) > 0) {
                        val rules = yara!!.optJSONArray("rulesMatched")
                        val first = if (rules != null && rules.length() > 0)
                            rules.optString(0, "") else ""
                        UploadScanVerdict.Malicious(
                            "SecureZZ YARA: " + first.ifBlank { "reglas coincidentes" },
                            Severity.MEDIUM
                        )
                    } else UploadScanVerdict.Clean
                }
            }
        }
    } catch (e: Exception) {
        UploadScanVerdict.Failed(e.message ?: e.javaClass.simpleName)
    }
}
