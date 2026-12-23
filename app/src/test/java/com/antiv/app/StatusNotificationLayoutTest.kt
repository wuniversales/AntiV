package com.antiv.app

import com.antiv.app.notifications.StatusNotificationLayout
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StatusNotificationLayoutTest {
    @Test
    fun `actualizando sin escaneo solo muestra la fila inferior`() {
        assertTrue(
            StatusNotificationLayout.showOnlyUpdateLine(
                scanRunning = false, updateRunning = true, updatePaused = false
            )
        )
        assertTrue(
            StatusNotificationLayout.showOnlyUpdateLine(
                scanRunning = false, updateRunning = false, updatePaused = true
            )
        )
    }

    @Test
    fun `con escaneo o sin actualizacion se mantiene el diseno completo`() {
        assertFalse(
            StatusNotificationLayout.showOnlyUpdateLine(
                scanRunning = true, updateRunning = true, updatePaused = false
            )
        )
        assertFalse(
            StatusNotificationLayout.showOnlyUpdateLine(
                scanRunning = false, updateRunning = false, updatePaused = false
            )
        )
        assertFalse(
            StatusNotificationLayout.showOnlyUpdateLine(
                scanRunning = true, updateRunning = false, updatePaused = false
            )
        )
    }
}
