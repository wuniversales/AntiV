package com.antiv.app

import com.antiv.app.data.settings.AppSettings
import com.antiv.app.engine.OnlineConfig
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * Privacidad por defecto: subir el archivo completo a motores online es
 * opt-in. Una instalación nueva (sin valor guardado en DataStore) no debe
 * enviar archivos a terceros; solo se sube si el usuario lo activa
 * expresamente en Ajustes tras el aviso de privacidad. El valor guardado
 * de quien ya lo activó a mano se respeta (la clave existe en DataStore y
 * manda sobre estos defectos).
 */
class PrivacyDefaultsTest {

    @Test
    fun `uploadFullFile esta apagado por defecto en los ajustes`() {
        assertFalse(AppSettings().uploadFullFile)
    }

    @Test
    fun `uploadFull esta apagado por defecto en la configuracion online`() {
        assertFalse(OnlineConfig().uploadFull)
    }

    @Test
    fun `el corte de red con pantalla apagada esta apagado por defecto`() {
        // Si se activa rompe notificaciones push y mensajería en segundo
        // plano: nunca debe venir encendido de serie.
        assertFalse(AppSettings().firewallScreenOff)
    }
}
