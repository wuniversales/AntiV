package com.antiv.app

import com.antiv.app.data.CvdHeader
import com.antiv.app.data.CvdHeaderParser
import com.antiv.app.data.DatabaseFileInfo
import com.antiv.app.data.DatabaseStaleness
import com.antiv.app.data.HealthCheck
import com.antiv.app.data.HealthInput
import com.antiv.app.data.HealthIssue
import com.antiv.app.data.HealthTarget
import com.antiv.app.data.OnlineEngineState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Cabecera real de base (versión/fecha/firmas), caducidad de daily.cvd y
 * salud accionable: lógica pura, sin Android.
 */
class DatabaseHealthTest {

    private val dayMs = 24L * 60 * 60 * 1000
    private val now = 1_800_000_000_000L

    // ---- Parseo de cabecera ClamAV-VDB ------------------------------------

    @Test
    fun `cabecera oficial completa version firmas y buildtime_sec`() {
        // Formato real: ClamAV-VDB:buildtime:version:nsigs:fl:md5:dsig:builder:buildtime_sec
        val header = CvdHeaderParser.parse(
            "ClamAV-VDB:16 Dec 2025 23-18 +0000:63:3287027:90:" +
                "9c353a6b9c353a6b9c353a6b9c353a6b:dsig:builder:1765927080"
        )!!
        assertEquals(63, header.version)
        assertEquals(3287027L, header.signatures)
        assertEquals(1765927080L * 1000, header.buildTimeMs)
    }

    @Test
    fun `cabecera sin buildtime_sec parsea la fecha de texto`() {
        val header = CvdHeaderParser.parse(
            "ClamAV-VDB:16 Dec 2025 23-18 +0000:63:3287027:90:9c353a6b"
        )!!
        assertEquals(63, header.version)
        // 16 Dec 2025 23:18 UTC
        assertEquals(1765927080000L, header.buildTimeMs)
    }

    @Test
    fun `cabecera con zona horaria distinta de UTC`() {
        val header = CvdHeaderParser.parse(
            "ClamAV-VDB:16 Dec 2025 18-18 -0500:27500:1000:90:md5"
        )!!
        assertEquals(27500, header.version)
        assertEquals(1765927080000L, header.buildTimeMs)
    }

    @Test
    fun `relleno de espacios y salto de linea de los 512 bytes`() {
        val line = "ClamAV-VDB:16 Dec 2025 23-18 +0000:63:3287027:90:md5:dsig:b:1765927080\n"
        val padded = line + " ".repeat(512 - line.length)
        val header = CvdHeaderParser.parse(padded)!!
        assertEquals(63, header.version)
        assertEquals(1765927080000L, header.buildTimeMs)
    }

    @Test
    fun `no cabecera devuelve null`() {
        assertNull(CvdHeaderParser.parse(""))
        assertNull(CvdHeaderParser.parse("44d88612fea8a8f36de82e1278abb02f:68:Eicar"))
        assertNull(CvdHeaderParser.parse("<html>error</html>"))
    }

    @Test
    fun `campos no numericos quedan a null sin romper`() {
        val header = CvdHeaderParser.parse("ClamAV-VDB:fecha rara:abc:xyz:90:md5")!!
        assertNull(header.version)
        assertNull(header.signatures)
        assertNull(header.buildTimeMs)
    }

    @Test
    fun `readHeader lee el archivo y tolera ausentes y sin cabecera`() {
        val dir = Files.createTempDirectory("antiv-health").toFile()
        try {
            val cvd = File(dir, "daily.cvd")
            val line = "ClamAV-VDB:16 Dec 2025 23-18 +0000:27500:1000:90:md5:dsig:b:1765927080\n"
            cvd.writeBytes((line + " ".repeat(512 - line.length)).toByteArray(Charsets.US_ASCII) + byteArrayOf(0x1f, 0x8b.toByte()))
            assertEquals(27500, CvdHeaderParser.readHeader(cvd)?.version)

            val plain = File(dir, "custom.cvd")
            plain.writeText("44d88612fea8a8f36de82e1278abb02f:68:Eicar\n")
            assertNull(CvdHeaderParser.readHeader(plain))
            assertNull(CvdHeaderParser.readHeader(File(dir, "no-existe.cvd")))
        } finally {
            dir.deleteRecursively()
        }
    }

    // ---- Caducidad ----------------------------------------------------------

    private fun daily(ageDays: Long, present: Boolean = true) = DatabaseFileInfo(
        name = "daily.cvd",
        present = present,
        header = CvdHeader(27500, 1000, now - ageDays * dayMs),
        fileTimeMs = now
    )

    @Test
    fun `daily de 2 dias no caduca y de 4 si con intervalo diario`() {
        assertFalse(DatabaseStaleness.isDailyStale(daily(2), 24, now))
        assertFalse(DatabaseStaleness.isDailyStale(daily(3), 24, now))
        assertTrue(DatabaseStaleness.isDailyStale(daily(4), 24, now))
    }

    @Test
    fun `intervalo semanal da margen y manual usa el suelo de 3 dias`() {
        // Cada 7 días + 24 h de gracia: a los 7 no avisa, a los 9 sí
        assertFalse(DatabaseStaleness.isDailyStale(daily(7), 168, now))
        assertTrue(DatabaseStaleness.isDailyStale(daily(9), 168, now))
        // Solo manual (0): suelo de 3 días
        assertTrue(DatabaseStaleness.isDailyStale(daily(4), 0, now))
        assertEquals(3 * dayMs, DatabaseStaleness.dailyThresholdMs(0))
        assertEquals(8 * dayMs, DatabaseStaleness.dailyThresholdMs(168))
        assertEquals(3 * dayMs, DatabaseStaleness.dailyThresholdMs(3))
    }

    @Test
    fun `sin cabecera manda la fecha del archivo y ausente no caduca`() {
        val noHeader = DatabaseFileInfo("daily.cvd", true, null, now - 5 * dayMs)
        assertTrue(DatabaseStaleness.isDailyStale(noHeader, 24, now))
        assertFalse(DatabaseStaleness.isDailyStale(daily(30, present = false), 24, now))
        assertEquals(5L, DatabaseStaleness.ageDays(now - 5 * dayMs, now))
        assertEquals(0L, DatabaseStaleness.ageDays(now + dayMs, now))
    }

    // ---- Salud accionable ---------------------------------------------------

    private fun healthyInput() = HealthInput(
        main = DatabaseFileInfo("main.cvd", true, CvdHeader(63, 100, now - 400 * dayMs), now),
        daily = daily(1),
        custom = DatabaseFileInfo("custom.cvd", false, null, 0),
        customDbConfigured = false,
        updateIntervalHours = 24,
        clamavEnabled = true,
        scanMode = "both",
        onlineEngines = listOf(
            OnlineEngineState("VirusTotal", enabled = true, needsKey = true, hasKey = true),
            OnlineEngineState("NordVPN", enabled = true, needsKey = false, hasKey = true)
        ),
        firewallEnabled = true,
        firewallRunning = true,
        urlFilterEnabled = true,
        urlFilterActiveMode = "vpn",
        urlFilterDomainsCount = 1000,
        urlFilterLastUpdateMs = now - dayMs,
        nowMs = now
    )

    @Test
    fun `todo correcto no da problemas aunque main sea vieja`() {
        // main.cvd de hace 400 días NO es problema: se republica rara vez
        assertTrue(HealthCheck.evaluate(healthyInput()).isEmpty())
    }

    @Test
    fun `bases ausentes y daily caducada llevan a Actualizaciones`() {
        val issues = HealthCheck.evaluate(
            healthyInput().copy(
                main = DatabaseFileInfo("main.cvd", false, null, 0),
                daily = daily(10)
            )
        )
        assertEquals(
            listOf(
                HealthIssue.DatabaseMissing("main.cvd"),
                HealthIssue.DailyStale(10)
            ),
            issues
        )
        assertTrue(issues.all { it.target == HealthTarget.UPDATES })
    }

    @Test
    fun `custom configurada pero ausente lleva al ajuste de bases`() {
        val issues = HealthCheck.evaluate(healthyInput().copy(customDbConfigured = true))
        assertEquals(listOf(HealthIssue.CustomDatabaseMissing), issues)
        assertEquals(HealthTarget.SETTINGS_DATABASES, issues[0].target)
    }

    @Test
    fun `motor local apagado salvo en modo solo en linea`() {
        assertEquals(
            listOf(HealthIssue.ClamAvEngineOff),
            HealthCheck.evaluate(healthyInput().copy(clamavEnabled = false))
        )
        assertTrue(
            HealthCheck.evaluate(
                healthyInput().copy(clamavEnabled = false, scanMode = "online")
            ).isEmpty()
        )
    }

    @Test
    fun `motores activados sin clave se agrupan y los sin clave no cuentan`() {
        val issues = HealthCheck.evaluate(
            healthyInput().copy(
                onlineEngines = listOf(
                    OnlineEngineState("VirusTotal", true, needsKey = true, hasKey = false),
                    OnlineEngineState("Koodous", true, needsKey = true, hasKey = false),
                    OnlineEngineState("MetaDefender", false, needsKey = true, hasKey = false),
                    OnlineEngineState("NordVPN", true, needsKey = false, hasKey = true)
                )
            )
        )
        assertEquals(
            listOf(HealthIssue.OnlineEnginesWithoutKey(listOf("VirusTotal", "Koodous"))),
            issues
        )
        assertEquals(HealthTarget.SETTINGS_ONLINE, issues[0].target)
    }

    @Test
    fun `modo solo en linea sin motores activados`() {
        val issues = HealthCheck.evaluate(
            healthyInput().copy(
                scanMode = "online",
                onlineEngines = listOf(
                    OnlineEngineState("NordVPN", false, needsKey = false, hasKey = true)
                )
            )
        )
        assertEquals(listOf(HealthIssue.OnlineModeWithoutEngines), issues)
        assertEquals(HealthTarget.SETTINGS_SCAN_MODE, issues[0].target)
    }

    @Test
    fun `cortafuegos encendido pero sin correr y apagado no es problema`() {
        val issues = HealthCheck.evaluate(healthyInput().copy(firewallRunning = false))
        assertEquals(listOf(HealthIssue.FirewallNotRunning), issues)
        assertEquals(HealthTarget.FIREWALL, issues[0].target)
        assertTrue(
            HealthCheck.evaluate(
                healthyInput().copy(firewallEnabled = false, firewallRunning = false)
            ).isEmpty()
        )
    }

    @Test
    fun `filtro URL encendido sin activar y listas caducadas`() {
        val issues = HealthCheck.evaluate(
            healthyInput().copy(
                urlFilterActiveMode = "",
                urlFilterLastUpdateMs = now - 8 * dayMs
            )
        )
        assertEquals(
            listOf(HealthIssue.UrlFilterNotRunning, HealthIssue.UrlListsStale),
            issues
        )
        assertEquals(HealthTarget.SETTINGS_URL_FILTER, issues[0].target)
        assertEquals(HealthTarget.UPDATES, issues[1].target)
        // Apagado a propósito: ni filtro ni listas son problema
        assertTrue(
            HealthCheck.evaluate(
                healthyInput().copy(
                    urlFilterEnabled = false,
                    urlFilterActiveMode = "",
                    urlFilterDomainsCount = 0,
                    urlFilterLastUpdateMs = 0
                )
            ).isEmpty()
        )
        // Encendido pero listas nunca descargadas
        assertEquals(
            listOf(HealthIssue.UrlListsStale),
            HealthCheck.evaluate(
                healthyInput().copy(urlFilterDomainsCount = 0, urlFilterLastUpdateMs = 0)
            )
        )
    }
}
