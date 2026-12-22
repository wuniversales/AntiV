package com.antiv.app

import com.antiv.app.data.db.AntiVDatabase
import com.antiv.app.data.firewall.FirewallRepository
import com.antiv.app.data.urlfilter.UrlFilterRepository
import com.antiv.app.data.history.HistoryRepository
import com.antiv.app.data.settings.SettingsRepository
import com.antiv.app.data.DatabaseManager
import com.antiv.app.data.signatures.SignatureRepository
import com.antiv.app.engine.AdvancedScanner
import com.antiv.app.engine.HybridScanner
import com.antiv.app.engine.ScanController
import com.antiv.app.notifications.Notifier
import com.antiv.app.security.AppLockManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Contenedor de dependencias manual (sin Hilt para mantener el proyecto
 * simple y directo). [init] se llama desde [AntiVApp.onCreate].
 */
object ServiceLocator {

    @Volatile
    private var initialized = false

    lateinit var appScope: CoroutineScope
        private set
    lateinit var settingsRepository: SettingsRepository
        private set
    lateinit var database: AntiVDatabase
        private set
    lateinit var historyRepository: HistoryRepository
        private set
    lateinit var notifier: Notifier
        private set
    lateinit var signatureRepository: SignatureRepository
        private set
    lateinit var databaseManager: DatabaseManager
        private set
    lateinit var scanController: ScanController
    lateinit var cloudCache: com.antiv.app.online.CloudCache
        private set
    lateinit var appLockManager: AppLockManager
        private set
    lateinit var urlFilterRepository: UrlFilterRepository
        private set
    lateinit var firewallRepository: FirewallRepository
        private set
    lateinit var urlScanner: com.antiv.app.engine.UrlScanner
        private set

    fun init(context: android.content.Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            val app = context.applicationContext
            appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            settingsRepository = SettingsRepository(app)
            // v1.4.2: migracion del viejo interruptor LAN al selector por app
            appScope.launch { settingsRepository.migrateFirewallLanIfNeeded() }
            database = AntiVDatabase.build(app)
            historyRepository = HistoryRepository(database.detectionDao(), database.allowlistDao())
            notifier = Notifier(app)
            cloudCache = com.antiv.app.online.CloudCache(app)
            signatureRepository = SignatureRepository(app)
            databaseManager = DatabaseManager(app, signatureRepository)
            scanController = ScanController(
                appContext = app,
                scanner = createHybridScanner(),
                history = historyRepository,
                settingsRepository = settingsRepository,
                notifier = notifier,
                externalScope = appScope,
                signatureRepository = signatureRepository
            )
            appLockManager = AppLockManager(settingsRepository)
            urlFilterRepository = UrlFilterRepository(app, settingsRepository)
            firewallRepository = FirewallRepository(app, settingsRepository)
            urlScanner = com.antiv.app.engine.UrlScanner(
                app,
                createHybridScanner(),
                settingsRepository,
                appScope
            )
            // v1.2.3: aplica la retención del historial al arrancar la app
            appScope.launch { runCatching { historyRepository.applyRetention() } }
            // Subidas en cola de sesiones anteriores: programa su
            // re-consulta (vencidas = en cuanto haya red)
            runCatching { com.antiv.app.work.PendingRecheckScheduler.schedule(app) }
            initialized = true
        }
    }

    /** Crea un escáner híbrido atado al índice de firmas actual. */
    fun createHybridScanner(): HybridScanner = HybridScanner(
        indexProvider = { signatureRepository.currentIndexBlocking() },
        isTrusted = { sha256 -> historyRepository.isTrusted(sha256) }
    )

    /** Escáner avanzado (archivos del sistema) atado al índice actual. */
    fun createAdvancedScanner(): AdvancedScanner =
        AdvancedScanner { signatureRepository.currentIndexBlocking() }
}
