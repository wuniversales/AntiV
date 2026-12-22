package com.antiv.app

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.compose.runtime.SideEffect
import androidx.lifecycle.withResumed
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.LaunchedEffect
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antiv.app.data.settings.AppSettings
import com.antiv.app.data.settings.SettingsRepository
import com.antiv.app.security.DeviceCredential
import com.antiv.app.ui.nav.AntiVAppScaffold
import com.antiv.app.ui.nav.NavigationBus
import com.antiv.app.ui.screens.LockScreen
import com.antiv.app.ui.theme.AntiVTheme

/**
 * Activity única de AntiV. Pantalla de bloqueo opcional + andamiaje adaptativo
 * (teléfono / tablet / Android TV).
 */
class MainActivity : FragmentActivity() {

    private val api29UnlockLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) ServiceLocator.appLockManager.unlock()
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* sin notificaciones la protección sigue funcionando sin avisos */ }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(LocaleHelper.wrap(newBase, SettingsRepository(newBase).languageTagBlocking()))
    }

    @OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Puerta anti-crash: si el último arranque murió hace menos de 5 minutos,
        // muestra el informe en pantalla (UI nativa, sin Compose) en vez de
        // reiniciar en un bucle invisible. El usuario puede reintentar o ignorar.
        val recentCrash = CrashReporter.lastReportIfRecent(5 * 60_000L)
        if (recentCrash != null && !intent.getBooleanExtra("antiv_retry", false)) {
            showCrashGate(recentCrash)
            return
        }
        enableEdgeToEdge()
        // v1.2.7: la notificación de detecciones abre el informe completo
        // (pestaña Escanear); la actividad es singleTask, así que el extra
        // llega por onCreate (app cerrada) o por onNewIntent (abierta)
        intent?.getStringExtra("antiv_tab")?.let { NavigationBus.requestedTab.value = it }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        setContent {
            val settings by ServiceLocator.settingsRepository.settings
                .collectAsStateWithLifecycle(initialValue = AppSettings())
            val unlocked by ServiceLocator.appLockManager.unlocked.collectAsStateWithLifecycle()
            val locked = settings.appLockEnabled && !unlocked &&
                DeviceCredential.isDeviceSecure(this@MainActivity)
            SideEffect {
                ServiceLocator.appLockManager.mode = settings.appLockMode
                // RONDA 3: con bloqueo activado, sin miniatura en Recientes
                // ni capturas (la pantalla bloqueada enseñaba el contenido)
                if (settings.appLockEnabled) {
                    window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
                }
            }
            AntiVTheme(themeMode = settings.themeMode) {
                // v1.4.3 (TV): con el D-pad, el scroll alinea arriba el rect
                // pedido; las filas piden su tarjeta entera (ver SectionCard),
                // así se ven el título y el icono de la sección
                androidx.compose.runtime.CompositionLocalProvider(
                    androidx.compose.foundation.gestures.LocalBringIntoViewSpec provides
                        com.antiv.app.ui.components.TopSnapBringIntoViewSpec
                ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    if (locked) LockGate() else AntiVAppScaffold()
                }
                }
            }
        }
    }

    /** v1.2.7: taps a la notificación con la app ya abierta (singleTask). */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.getStringExtra("antiv_tab")?.let { NavigationBus.requestedTab.value = it }
    }

    /** Pantalla nativa con el último informe de crash (sin Compose, a prueba de todo). */
    private fun showCrashGate(report: String) {
        try {
            val ctx = this
            val scroll = android.widget.ScrollView(ctx)
            val column = android.widget.LinearLayout(ctx).apply {
                orientation = android.widget.LinearLayout.VERTICAL
                setPadding(48, 48, 48, 48)
            }
            column.addView(android.widget.TextView(ctx).apply {
                text = getString(R.string.crash_gate_title)
                textSize = 18f
                setPadding(0, 0, 0, 24)
            })
            column.addView(android.widget.TextView(ctx).apply {
                text = getString(R.string.crash_gate_hint) + "\n\n" + report
                textSize = 12f
                setTextIsSelectable(true)
            })
            scroll.addView(column)
            val bar = android.widget.LinearLayout(ctx).apply {
                orientation = android.widget.LinearLayout.HORIZONTAL
                setPadding(48, 24, 48, 48)
                gravity = android.view.Gravity.END
            }
            bar.addView(android.widget.Button(ctx).apply {
                text = getString(R.string.crash_gate_retry)
                setOnClickListener {
                    CrashReporter.clearRecentReports()
                    startActivity(
                        android.content.Intent(ctx, MainActivity::class.java)
                            .putExtra("antiv_retry", true)
                    )
                    finish()
                }
            })
            val root = android.widget.LinearLayout(ctx).apply {
                orientation = android.widget.LinearLayout.VERTICAL
                addView(scroll, android.widget.LinearLayout.LayoutParams(
                    android.widget.LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
                addView(bar, android.widget.LinearLayout.LayoutParams(
                    android.widget.LinearLayout.LayoutParams.MATCH_PARENT,
                    android.widget.LinearLayout.LayoutParams.WRAP_CONTENT))
            }
            setContentView(root)
        } catch (t: Throwable) {
            // Hasta la puerta anti-crash falló: informe mínimo en pantalla
            try {
                setContentView(android.widget.TextView(this).apply {
                    text = report
                    setPadding(48, 48, 48, 48)
                })
            } catch (_: Throwable) {
            }
        }
    }

    /**
     * Puerta de bloqueo: biometría/credencial en API 30+, KeyguardManager en API 29.
     * Lanza el diálogo del sistema directamente UNA vez por ciclo de bloqueo
     * (autoTried se guarda con rememberSaveable y se descarta al desbloquear);
     * si el usuario cancela, queda el botón "Desbloquear" para reintentar.
     */
    @Composable
    private fun LockGate() {
        val context = LocalContext.current
        var errorText by remember { mutableStateOf<String?>(null) }
        val hasCredential = remember { DeviceCredential.isDeviceSecure(context) }
        var autoTried by rememberSaveable { mutableStateOf(false) }
        val startUnlock: () -> Unit = {
            if (Build.VERSION.SDK_INT >= 30) {
                DeviceCredential.authenticate(
                    this,
                    onSuccess = { ServiceLocator.appLockManager.unlock() },
                    onError = { message -> if (message != null) errorText = message }
                )
            } else {
                val intent = DeviceCredential.createApi29Intent(
                    context,
                    getString(R.string.lock_title),
                    getString(R.string.lock_subtitle)
                )
                if (intent != null) {
                    api29UnlockLauncher.launch(intent)
                } else {
                    errorText = getString(R.string.lock_no_credentials)
                }
            }
        }
        LaunchedEffect(Unit) {
            if (!autoTried && hasCredential) {
                // espera a estar en primer plano (RESUMED) antes de mostrar el diálogo
                this@MainActivity.lifecycle.withResumed { }
                autoTried = true
                startUnlock()
            }
        }
        LockScreen(
            hasCredential = hasCredential,
            errorText = errorText,
            onUnlock = startUnlock
        )
    }

    override fun onResume() {
        super.onResume()
        ServiceLocator.appLockManager.onResumed()
    }

    override fun onPause() {
        super.onPause()
        ServiceLocator.appLockManager.onPaused()
    }

    override fun onDestroy() {
        ServiceLocator.appLockManager.onActivityDestroyed(isFinishing)
        super.onDestroy()
    }
}
