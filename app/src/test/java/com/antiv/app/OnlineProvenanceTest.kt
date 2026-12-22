package com.antiv.app

import com.antiv.app.engine.VerdictSource
import com.antiv.app.online.CacheEntry
import com.antiv.app.online.CacheEntryCodec
import com.antiv.app.online.PendingUpload
import com.antiv.app.online.RecheckOutcome
import com.antiv.app.online.RecheckPolicy
import com.antiv.app.online.RecheckTransition
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Procedencia del veredicto online y recheck de subidas en cola:
 * códec de caché v1/v2, registro de pendientes y política de reintentos.
 */
class OnlineProvenanceTest {

    private val hour = 3_600_000L
    private val day = 24 * hour
    private val t0 = 1_800_000_000_000L

    // ---- Caché por hash: formato y compatibilidad ----

    @Test
    fun `cache v2 conserva motor fecha y veredicto`() {
        val entry = CacheEntry("M", "VIRUSTOTAL", "VirusTotal: 5/70", "MEDIUM", t0, t0 + 7 * day)
        val decoded = CacheEntryCodec.decode(CacheEntryCodec.encode(entry), t0 + hour)
        assertEquals(entry, decoded)
    }

    @Test
    fun `cache v1 sin fecha la deriva de la caducidad`() {
        // Formato antiguo: tipo|expira|motor|etiqueta|severidad
        val expires = t0 + 3 * day
        val decoded = CacheEntryCodec.decode("C|$expires|KOODOUS||", t0 + hour)
        assertEquals("KOODOUS", decoded?.engineId)
        assertEquals(t0, decoded?.storedAtMs)
    }

    @Test
    fun `cache v1 maliciosa deriva la fecha con su ttl`() {
        val expires = t0 + 7 * day
        val decoded = CacheEntryCodec.decode("M|$expires|JOTTI|Jotti: X|HIGH", t0 + day)
        assertEquals(t0, decoded?.storedAtMs)
        assertEquals("Jotti: X", decoded?.label)
    }

    @Test
    fun `cache caducada o corrupta no sirve`() {
        assertNull(CacheEntryCodec.decode("C|${t0 - 1}|KOODOUS||", t0))
        assertNull(CacheEntryCodec.decode("basura", t0))
        assertNull(CacheEntryCodec.decode("", t0))
        assertNull(CacheEntryCodec.decode(null, t0))
        assertNull(CacheEntryCodec.decode("X|${t0 + day}|KOODOUS||", t0))
        assertNull(CacheEntryCodec.decode("C|no-es-numero|KOODOUS||", t0))
    }

    @Test
    fun `etiqueta con barra vertical no rompe el formato`() {
        val entry = CacheEntry("M", "JOTTI", "a|b", "HIGH", t0, t0 + 7 * day)
        val decoded = CacheEntryCodec.decode(CacheEntryCodec.encode(entry), t0)
        assertEquals("a/b", decoded?.label)
        assertEquals(t0, decoded?.storedAtMs)
    }

    // ---- Registro de pendientes ----

    private fun pending(
        attempts: Int = 0,
        queuedAt: Long = t0,
        nextDue: Long = RecheckPolicy.initialNextDue(t0),
        token: String = "job-123"
    ) = PendingUpload(
        sha256 = "a".repeat(64), engineId = "JOTTI", queuedAtMs = queuedAt,
        attempts = attempts, nextDueMs = nextDue, resumeToken = token,
        label = "App | rara %100", apkPath = "/sdcard/Download/app|x.apk",
        packageName = "com.example.app"
    )

    @Test
    fun `pendiente sobrevive a encode decode con caracteres especiales`() {
        val p = pending()
        assertEquals(p, PendingUpload.decode(p.encode()))
    }

    @Test
    fun `pendiente corrupto se descarta`() {
        assertNull(PendingUpload.decode(null))
        assertNull(PendingUpload.decode(""))
        assertNull(PendingUpload.decode("2|a|b|1|0|2||||"))
        assertNull(PendingUpload.decode("1||JOTTI|1|0|2||||"))
        assertNull(PendingUpload.decode("1|abc|JOTTI|no|0|2||||"))
    }

    @Test
    fun `re-subida fusiona sin reiniciar antiguedad ni intentos`() {
        val old = pending(attempts = 3)
        val newer = pending(token = "job-999").copy(engineId = "CLAMAVONLINE", label = "")
        val merged = old.mergedWith(newer)
        assertEquals(t0, merged.queuedAtMs)
        assertEquals(3, merged.attempts)
        assertEquals(old.nextDueMs, merged.nextDueMs)
        assertEquals("CLAMAVONLINE", merged.engineId)
        assertEquals("job-999", merged.resumeToken)
        assertEquals(old.label, merged.label)
    }

    // ---- Política de recheck ----

    @Test
    fun `primera re-consulta a los 15 minutos y backoff con tope`() {
        assertEquals(t0 + 15 * 60_000L, RecheckPolicy.initialNextDue(t0))
        assertEquals(30 * 60_000L, RecheckPolicy.delayForAttempt(1))
        assertEquals(60 * 60_000L, RecheckPolicy.delayForAttempt(2))
        assertEquals(RecheckPolicy.MAX_DELAY_MS, RecheckPolicy.delayForAttempt(30))
    }

    @Test
    fun `due solo cuando toca y no ha caducado`() {
        val p = pending()
        assertFalse(RecheckPolicy.isDue(p, t0))
        assertTrue(RecheckPolicy.isDue(p, p.nextDueMs))
        val viejo = pending(queuedAt = t0 - 8 * day, nextDue = t0 - day)
        assertTrue(RecheckPolicy.isExpired(viejo, t0))
        assertFalse(RecheckPolicy.isDue(viejo, t0))
        val agotado = pending(attempts = RecheckPolicy.MAX_ATTEMPTS)
        assertTrue(RecheckPolicy.isExpired(agotado, t0))
    }

    @Test
    fun `veredicto firme resuelve el pendiente`() {
        val p = pending()
        assertEquals(
            RecheckTransition.Resolved,
            RecheckPolicy.onOutcome(p, RecheckOutcome.DETECTED, t0)
        )
        assertEquals(
            RecheckTransition.Resolved,
            RecheckPolicy.onOutcome(p, RecheckOutcome.CLEAN, t0)
        )
    }

    @Test
    fun `sigue en cola reprograma conservando el token`() {
        val p = pending()
        val t = RecheckPolicy.onOutcome(p, RecheckOutcome.STILL_PENDING, t0)
        val retry = (t as RecheckTransition.Retry).entry
        assertEquals(1, retry.attempts)
        assertEquals(t0 + RecheckPolicy.delayForAttempt(1), retry.nextDueMs)
        assertEquals("job-123", retry.resumeToken)
    }

    @Test
    fun `fallo de re-consulta pierde el token y pasa a hash`() {
        val p = pending()
        val t = RecheckPolicy.onOutcome(p, RecheckOutcome.FAILED, t0)
        val retry = (t as RecheckTransition.Retry).entry
        assertEquals("", retry.resumeToken)
        assertEquals(1, retry.attempts)
    }

    @Test
    fun `sin veredicto tras el maximo de intentos se abandona`() {
        val p = pending(attempts = RecheckPolicy.MAX_ATTEMPTS - 1)
        assertEquals(
            RecheckTransition.Dropped,
            RecheckPolicy.onOutcome(p, RecheckOutcome.STILL_PENDING, t0)
        )
    }

    @Test
    fun `fuente de procedencia se parsea desde lo guardado`() {
        assertEquals(VerdictSource.FRESH, VerdictSource.parse("FRESH"))
        assertEquals(VerdictSource.CACHE, VerdictSource.parse("CACHE"))
        assertNull(VerdictSource.parse(""))
        assertNull(VerdictSource.parse(null))
        assertNull(VerdictSource.parse("OTRA"))
    }
}
