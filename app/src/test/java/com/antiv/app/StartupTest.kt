package com.antiv.app

import android.view.View
import android.widget.TextView
import androidx.work.Configuration
import androidx.work.WorkManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper

/**
 * Reproducción del arranque completo en JVM: Application (attachBaseContext +
 * onCreate + ServiceLocator + schedulers) y MainActivity (Composición Compose
 * inicial). Si algo de este pipeline lanza una excepción, la app "no abre"
 * en el dispositivo: este test falla con el stacktrace real.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = AntiVApp::class)
class StartupTest {

    /**
     * Robolectric no ejecuta los providers de androidx.startup, así que
     * WorkManager no se inicializa solo. HomeScreen y las pantallas de
     * actualización lo consultan al componer: lo inicializamos si faltó.
     */
    @Before
    fun prepararWorkManager() {
        val app = RuntimeEnvironment.getApplication()
        if (runCatching { WorkManager.getInstance(app) }.isFailure) {
            WorkManager.initialize(app, Configuration.Builder().build())
        }
    }

    @Test
    fun `la aplicacion arranca sin excepciones`() {
        val app = RuntimeEnvironment.getApplication() as AntiVApp
        assertNotNull(ServiceLocator.settingsRepository)
        assertNotNull(ServiceLocator.signatureRepository)
        assertNotNull(ServiceLocator.databaseManager)
        ShadowLooper.idleMainLooper()
    }

    @Test
    fun `MainActivity se crea y compone sin excepciones`() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        controller.create()
        ShadowLooper.idleMainLooper()
        controller.start().resume().visible()
        ShadowLooper.idleMainLooper()
        val activity = controller.get()
        assertNotNull(activity.window)
        // La puerta anti-crash solo aparece si hubo crash reciente; en un entorno
        // limpio debe mostrarse el andamiaje normal (o cualquier vista no vacía).
        val root: View? = activity.window.decorView
        assertNotNull(root)
        // Si la puerta anti-crash se activó, el primer TextView contiene el informe;
        // en arranque limpio no debe haber crash reporte reciente.
        assertTrue(CrashReporter.lastReportIfRecent(5 * 60_000L) == null)
    }

    @Test
    fun `la puerta anti-crash muestra el informe cuando hubo crash reciente`() {
        // Simula un crash reciente escribiendo un informe
        val dir = java.io.File(RuntimeEnvironment.getApplication().filesDir, "crash-reports").apply { mkdirs() }
        java.io.File(dir, "crash-test.txt").writeText("TestCrash: NullPointerException en Startup")
        val controller = Robolectric.buildActivity(MainActivity::class.java)
        controller.create()
        ShadowLooper.idleMainLooper()
        val activity = controller.get()
        // La puerta anti-crash debe haber instalado un TextView con el informe
        val found = findTextViewWithText(activity.window.decorView, "TestCrash")
        assertTrue("La puerta anti-crash no mostró el informe", found)
        java.io.File(dir, "crash-test.txt").delete()
    }

    private fun findTextViewWithText(view: View, needle: String): Boolean {
        if (view is TextView && view.text?.toString()?.contains(needle) == true) return true
        if (view is android.view.ViewGroup) {
            for (i in 0 until view.childCount) {
                if (findTextViewWithText(view.getChildAt(i), needle)) return true
            }
        }
        return false
    }
}
