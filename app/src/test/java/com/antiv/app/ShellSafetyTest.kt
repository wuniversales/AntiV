package com.antiv.app

import com.antiv.app.engine.ShellSafety
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * El nombre de paquete se interpola en órdenes de shell privilegiada
 * (pm/am con root/Shizuku/Dhizuku): debe rechazarse cualquier cosa que no
 * tenga forma de paquete Android, venga de donde venga el dato.
 */
class ShellSafetyTest {

    @Test
    fun `acepta paquetes android normales`() {
        assertTrue(ShellSafety.isValidPackageName("com.example.app"))
        assertTrue(ShellSafety.isValidPackageName("org.mozilla.firefox"))
        assertTrue(ShellSafety.isValidPackageName("com.antiv.app"))
        assertTrue(ShellSafety.isValidPackageName("a.b"))
    }

    @Test
    fun `rechaza inyeccion de comandos y formas invalidas`() {
        assertFalse(ShellSafety.isValidPackageName("com.example.app; rm -rf /"))
        assertFalse(ShellSafety.isValidPackageName("com.example.app && id"))
        assertFalse(ShellSafety.isValidPackageName("com.example.app|id"))
        assertFalse(ShellSafety.isValidPackageName("\$(id).example.com"))
        assertFalse(ShellSafety.isValidPackageName("com.example.app`id`"))
        assertFalse(ShellSafety.isValidPackageName("com.example.app --user 0"))
        assertFalse(ShellSafety.isValidPackageName("sinpuntos"))
        assertFalse(ShellSafety.isValidPackageName("1com.example.app"))
        assertFalse(ShellSafety.isValidPackageName("com..app"))
        assertFalse(ShellSafety.isValidPackageName(""))
    }
}
