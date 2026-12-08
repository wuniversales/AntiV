package com.antiv.app.engine

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * FIX v1.1.13: el progreso del escaneo privilegiado (root/Shizuku/Dhizuku)
 * debe avanzar POR ARCHIVO y no por lote de BATCH_SIZE — antes el contador
 * saltaba (100 → 250 de golpe) y parecía ir "a golpes".
 *
 * Vive en com.antiv.app.engine porque [PrivilegedRunner] es sealed (el falso
 * runner debe declararse en el mismo paquete y módulo).
 */
class PrivilegedProgressTest {

    /** Runner falso: entrega cada archivo por el protocolo del scanner. */
    private class FakeRunner(private val paths: List<String>) : PrivilegedRunner {
        override val label get() = "fake"

        override fun runCommand(command: String): String? =
            if (command.contains("find")) paths.joinToString("\n") else null

        override fun streamFiles(paths: List<String>, onFile: (String, ByteArray?) -> Unit) {
            paths.forEach { onFile(it, byteArrayOf(0x4d, 0x5a, 0x01, 0x02)) }
        }

        override fun cancel() = Unit
    }

    @Test
    fun `el progreso avanza uno a uno por archivo`() = runBlocking {
        val builder = SignatureIndex.Builder()
        builder.addHash("innocuous", "0123456789abcdef0123456789abcdef")
        val index = builder.build()
        val paths = (1..250).map { "/system/app/app$it.bin" }
        val scannedSteps = mutableListOf<Int>()
        val scanner = AdvancedScanner { index }

        val result = scanner.scanPrivileged(
            runner = FakeRunner(paths),
            onProgress = { scanned, _, _ -> scannedSteps.add(scanned) },
            isCancelled = { false },
            onDetections = { _, _, _ -> }
        )

        // v1.3.3: el resultado separa archivos y apps analizadas
        assertEquals(paths.size, result.files)
        assertEquals(0, result.apps)
        // FIX: cada archivo dispara exactamente una actualización consecutiva
        assertEquals((1..paths.size).toList(), scannedSteps)
    }

    /**
     * v1.3.3: los APK bajo /data/app cuentan como "apps analizadas" en el
     * resumen — antes el informe privilegiado decía SIEMPRE 0 apps (incluso
     * al Detener o Pausar+Detener).
     */
    @Test
    fun `los apk de apps instaladas cuentan como apps`() = runBlocking {
        val builder = SignatureIndex.Builder()
        builder.addHash("innocuous", "0123456789abcdef0123456789abcdef")
        val index = builder.build()
        val paths = (1..20).map { "/data/app/~~xyz/pkg-$it.apk" } +
            (1..10).map { "/system/lib/lib$it.so" }
        val scanner = AdvancedScanner { index }

        val result = scanner.scanPrivileged(
            runner = FakeRunner(paths),
            onProgress = { _, _, _ -> },
            isCancelled = { false },
            onDetections = { _, _, _ -> }
        )

        assertEquals(30, result.files)
        assertEquals(20, result.apps)
    }
}
