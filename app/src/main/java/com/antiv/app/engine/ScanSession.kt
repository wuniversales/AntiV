package com.antiv.app.engine

import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import com.antiv.app.data.db.DetectionEntity
import com.antiv.app.data.db.EngineIds
import com.antiv.app.data.db.SessionTypes
import com.antiv.app.engine.AdvancedScanner
import com.antiv.app.engine.HybridScanner
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.engine.PrivilegedRunner
import java.io.File
import com.antiv.app.engine.RootRunner
import com.antiv.app.engine.Severity
import com.antiv.app.service.ScanForegroundService
import com.antiv.app.util.AppInventory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/** Resumen de una tirada de escaneo. v1.2.9: añade la duración. */
data class ScanSummary(
    val apps: Int,
    val files: Int,
    val infected: Int,
    val errors: Int,
    val durationMs: Long = 0L
)

/** Estado de UI del escaneo, observable desde cualquier pantalla o servicio. */
data class ScanUiState(
    val running: Boolean = false,
    val phase: String = "",
    val done: Int = 0,
    val total: Int = 0,
    val current: String = "",
    val cancelled: Boolean = false,
    val paused: Boolean = false,
    val summary: ScanSummary? = null,
    // v1.2.9: detalle de las detecciones de la última tirada para el
    // informe completo (tope 50, orden de aparición)
    val lastDetections: List<DetectionEntity> = emptyList(),
    // v1.3.0: resultado por APP analizada (para listar en el informe qué
    // apps se analizaron y su estado; tope 500)
    val lastItems: List<ScanItemResult> = emptyList(),
    val message: String? = null,
    // v1.4.2: true cuando el contador mezcla apps Y archivos (completo y
    // privilegiado): la notificación y Escanear dicen "elementos", no "apps"
    val countsMixed: Boolean = false
)

/**
 * Sesión de escaneo a nivel de proceso: los tres modos (rápido, completo y
 * privilegiado) corren aquí y no en la pantalla, para que el progreso siga
 * vivo al cambiar de pestaña y el servicio en primer plano mantenga el
 * escaneo aunque la app se cierre.
 */
object ScanSession {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val _ui = MutableStateFlow(ScanUiState())
    val ui: StateFlow<ScanUiState> = _ui
    private val cancelFlag = AtomicBoolean(false)
    private val pausedFlag = AtomicBoolean(false)

    /** v1.4.2: al pausar, los archivos en vuelo ABORTAN al instante (no esperan
     *  a terminar) y al continuar se reescanean desde cero. La comprueban los
     *  mismos puntos de control que la cancelación. */
    private val abortItems = AtomicBoolean(false)

    /**
     * v1.4.1: estado vivo de la tirada en curso. Permite cerrar el informe
     * AL INSTANTE al pulsar Detener, con lo escaneado hasta ese momento,
     * aunque el trabajo (hash de un archivo grande, red, shell) tarde en
     * enterarse de la cancelación.
     */
    private class RunState {
        @Volatile var apps = 0
        @Volatile var files = 0
        @Volatile var infected = 0
        @Volatile var errors = 0
        @Volatile var sessionId = 0L
        @Volatile var startedMs = System.currentTimeMillis()
        val detections: MutableList<DetectionEntity> =
            java.util.Collections.synchronizedList(mutableListOf<DetectionEntity>())
        val items: MutableList<ScanItemResult> =
            java.util.Collections.synchronizedList(mutableListOf<ScanItemResult>())
        val finalized = AtomicBoolean(false)
    }

    @Volatile private var cur: RunState? = null
    @Volatile private var scanJob: Job? = null
    @Volatile private var appCtx: Context? = null

    /**
     * Cierra la tirada UNA sola vez (la que llegue primero: el final normal o
     * el cierre forzado por Detener): guarda detecciones y publica el informe.
     */
    private suspend fun complete(context: Context, st: RunState, cancelled: Boolean) {
        if (!st.finalized.compareAndSet(false, true)) return
        val dets = st.detections.toList()
        saveDetectionsAndTimestamp(context, st.sessionId, dets)
        runCatching {
            val mode = ServiceLocator.settingsRepository.onlineConfig().scanMode
            ServiceLocator.historyRepository.saveScannedApps(st.sessionId, st.items.toList(), mode)
        }
        finish(
            context,
            ScanSummary(
                st.apps, st.files, st.infected, st.errors,
                System.currentTimeMillis() - st.startedMs
            ),
            dets,
            st.items.toList(),
            st.sessionId,
            cancelled
        )
    }

    /** v1.4.2: true si Detener se pulso en la NOTIFICACION. */
    @Volatile private var stoppedFromNotification = false

    fun cancel(fromNotification: Boolean = false) {
        stoppedFromNotification = fromNotification
        val st = cur
        val ctx = appCtx
        val wasRunning = _ui.value.running
        cancelFlag.set(true)
        // FIX v1.1.19: detener DESPIERTA la pausa — antes, al pausar y pulsar
        // Detener, el lote privilegiado en curso seguía hasta el final
        pausedFlag.set(false)
        _ui.update { it.copy(cancelled = true, paused = false) }
        // Cierre forzado: si en 300 ms el escaneo no ha terminado por sí solo,
        // se corta el trabajo y se muestra el informe con lo analizado
        if (wasRunning && st != null && ctx != null) {
            scope.launch {
                delay(300)
                if (!st.finalized.get() && _ui.value.running) {
                    scanJob?.cancel()
                    complete(ctx, st, true)
                }
            }
        }
    }

    /** FIX v1.1.14: pausa/continúa el análisis en caliente.
     *  v1.4.2: pausar ABORTA el archivo en curso (bandera abortItems): la UI
     *  responde al instante y al continuar ese archivo se reescanea desde cero. */
    fun pause() {
        pausedFlag.set(true)
        abortItems.set(true)
        _ui.update { it.copy(paused = true) }
    }

    fun resume() {
        // Orden importante: primero se baja la bandera de aborto y DESPUÉS se
        // despierta a los hilos aparcados, para que rehagan el archivo limpios.
        abortItems.set(false)
        pausedFlag.set(false)
        _ui.update { it.copy(paused = false) }
    }

    /**
     * Punto de control de la pausa: los callbacks de los scanners (hilo de
     * trabajo) se bloquean aquí mientras la sesión esté pausada. Cancelar
     * siempre despierta.
     */
    fun gate() {
        while (pausedFlag.get() && !cancelFlag.get()) {
            try {
                Thread.sleep(250)
            } catch (_: InterruptedException) {
                return
            }
        }
    }

    /** v1.4.1: publica el resultado de un escaneo de fondo para el informe completo. */
    fun publishExternal(summary: ScanSummary, detections: List<DetectionEntity>, items: List<ScanItemResult>) {
        if (_ui.value.running) return // no pisar un escaneo manual en curso
        _ui.value = ScanUiState(
            summary = summary,
            lastDetections = detections.take(50),
            lastItems = items.take(500)
        )
    }

    /** v1.4.1: sin resultado en memoria (proceso reiniciado): último análisis del historial. */
    suspend fun loadLatestFromHistory() {
        if (_ui.value.running || _ui.value.summary != null) return
        runCatching {
            val repo = ServiceLocator.historyRepository
            val latest = repo.latestSession().first() ?: return
            val dets = repo.detectionsForSession(latest.id).first()
            // el informe lista las apps analizadas desde la tabla guardada del historial
            val savedItems = repo.scannedAppsForSession(latest.id).first().map { a ->
                val det = if (a.verdict == 1) listOf(
                    Detection(a.packageName, a.label, "", "", EngineIds.CLAMAV, "", Severity.MEDIUM)
                ) else emptyList()
                ScanItemResult(
                    target = AppTarget(a.packageName, a.label, emptyList()),
                    sha256 = null,
                    detections = det,
                    error = null,
                    reputationUnknown = a.verdict == 2,
                    notScanned = a.verdict == 3,
                    risk = when (a.risk) {
                        0 -> PermissionRisk(PermissionRisk.Level.LOW, emptyList())
                        1 -> PermissionRisk(PermissionRisk.Level.MEDIUM, emptyList())
                        2 -> PermissionRisk(PermissionRisk.Level.HIGH, emptyList())
                        else -> null
                    }
                )
            }
            if (_ui.value.running || _ui.value.summary != null) return
            _ui.value = ScanUiState(
                summary = ScanSummary(
                    apps = latest.appsScanned,
                    files = 0,
                    infected = dets.map { it.sha256.ifBlank { it.apkPath } }.distinct().size,
                    errors = 0,
                    durationMs = (latest.finishedAt - latest.startedAt).coerceAtLeast(0)
                ),
                lastDetections = dets.take(50),
                lastItems = savedItems.take(500)
            )
        }
    }

    /** Mensajes de estado (p. ej. "Shizuku no disponible") visibles en pantalla. */
    fun showMessage(text: String) = _ui.update { it.copy(message = text) }

    /** v1.4.2: quita el aviso «Primero descarga las bases» en cuanto ya hay bases. */
    fun clearNoDatabasesMessageIfReady(context: Context) {
        val m = _ui.value.message ?: return
        if (_ui.value.running) return
        if (m == context.getString(R.string.scan_no_databases) &&
            ServiceLocator.signatureRepository.hasDatabases()
        ) {
            _ui.update { it.copy(message = null) }
        }
    }

    private fun reset() {
        cancelFlag.set(false)
        pausedFlag.set(false)
        // v1.4.2 FIX: Pausar + Detener dejaba abortItems en true; el siguiente
        // escaneo arrancaba con todos los archivos "abortados" y se quedaba al 0%
        abortItems.set(false)
        cur = RunState()
        _ui.value = ScanUiState(running = true)
    }

    /** v1.4.2: true si el escaneo en curso es AUTOMÁTICO (programado, al cargar, al arrancar). */
    @Volatile private var autoRun: Boolean = false

    private fun begin(context: Context) {
        appCtx = context.applicationContext
        autoRun = false
        reset()
        // Servicio en primer plano: el escaneo sobrevive al cierre de la app
        runCatching {
            context.startForegroundService(Intent(context, ScanForegroundService::class.java))
        }
    }

    /**
     * FIX v1.1.12: guarda rápida SIN base de datos, ANTES de begin(). Antes se
     * arrancaba el servicio en primer plano (notificación "0 apps analizadas")
     * aunque el escaneo fuese a abortar, y con archivos .cvd presentes pero no
     * parseables la carga del índice podía tardar minutos: la notificación se
     * quedaba atascada en "0 apps analizadas" sin fase ni progreso.
     */
    private fun precheckDatabases(context: Context): Boolean {
        if (ServiceLocator.signatureRepository.hasDatabases()) return true
        _ui.update {
            it.copy(running = false, message = context.getString(R.string.scan_no_databases))
        }
        toastNoDatabases(context)
        return false
    }

    /**
     * v1.2.9: fin de la tirada. El resultado se notifica SIEMPRE al terminar
     * el escaneo (rápido, completo o avanzado): con amenazas va por
     * notifyDetections (con los botones de eliminar/lista blanca) y sin
     * amenazas por notifyScanClean; al tocar la notificación se abre el
     * informe completo (v1.3.0: pantalla del informe). Antes la notificación
     * de progreso desaparecía al parar el servicio y no quedaba nada.
     *
     * v1.3.0: cierra la SESIÓN del historial — los escaneos manuales ahora
     * también aparecen en Historial (antes solo share/programado/tiempo real).
     */
    private suspend fun finish(
        context: Context,
        summary: ScanSummary?,
        detections: List<DetectionEntity> = emptyList(),
        items: List<ScanItemResult> = emptyList(),
        sessionId: Long = 0L,
        cancelled: Boolean = false
    ) {
        _ui.update {
            it.copy(
                running = false,
                summary = summary ?: it.summary,
                lastDetections = detections.take(50),
                lastItems = items.take(500)
            )
        }
        if (sessionId > 0L && summary != null) {
            runCatching {
                ServiceLocator.historyRepository.finishSession(
                    sessionId, summary.apps, detections.size, cancelled
                )
            }
        }
        if (summary == null) return
        // v1.3.3: con la app EN PRIMER PLANO el resultado NO va a la barra de
        // notificaciones (el usuario ya ve el informe en pantalla); solo se
        // publica si AntiV está en segundo plano o cerrada.
        val appForeground = (context.applicationContext as? com.antiv.app.AntiVApp)
            ?.isAppForeground() == true
        // v1.4.2: un escaneo AUTOMÁTICO con amenazas avisa siempre (aunque la app esté
        // abierta); el MANUAL con la app abierta ya muestra el informe en pantalla.
        val notifier = ServiceLocator.notifier
        // v1.4.2: DETENER. Escaneo AUTOMATICO detenido: ningun aviso de informe.
        // Escaneo MANUAL detenido: aviso de informe PARCIAL (hasta donde llego
        // y lo encontrado) cuando la app no esta en primer plano.
        if (cancelled) {
            if (autoRun) return
            val appOpen = (context.applicationContext as? com.antiv.app.AntiVApp)?.isAppOpen() == true
            if (stoppedFromNotification && !appOpen) {
                val st = _ui.value
                notifier.notifyScanStopped(
                    scanned = if (st.done > 0) st.done else summary.apps + summary.files,
                    total = st.total,
                    threats = detections.size
                )
            }
            return
        }
        if (appForeground && !(autoRun && detections.isNotEmpty())) return
        if (detections.isNotEmpty()) {
            // v1.2.9: separa apps (packageName real) de archivos ("archivo"
            // es la etiqueta que usa addFileDetection para los ficheros);
            // packageName es nullable en la entidad
            val packages = detections.mapNotNull { it.packageName }
                .filter { it.isNotBlank() && it != "archivo" }
                .distinct().take(50)
            val files = detections
                .filter { it.packageName == "archivo" && it.apkPath.isNotBlank() }
                .map { it.apkPath }.distinct().take(50)
            val hashes = detections.map { it.sha256 }
                .filter { it.isNotBlank() }.distinct().take(50)
            val labels = hashes.map { h ->
                detections.firstOrNull { it.sha256 == h }?.let { d ->
                    d.appLabel.ifBlank { d.apkPath.substringAfterLast('/') }
                }.orEmpty()
            }
            val lines = detections.take(5).map { "${it.appLabel} — ${it.signature}" }
            notifier.notifyDetections(
                summary.infected,
                detections.size,
                lines,
                files = files,
                packages = packages,
                hashes = hashes,
                labels = labels
            )
        } else {
            // v1.4.2: sin amenazas, solo el escaneo MANUAL muestra informe/aviso
            if (!autoRun) notifier.notifyScanClean(summary.apps)
        }
    }

    private fun fail(context: Context) = _ui.update {
        it.copy(running = false, message = context.getString(R.string.common_error))
    }

    private fun stop(context: Context, message: String? = null) = _ui.update {
        it.copy(running = false, message = message ?: it.message)
    }

    private fun toastNoDatabases(context: Context) {
        Handler(Looper.getMainLooper()).post {
            Toast.makeText(
                context,
                context.getString(R.string.scan_no_databases),
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private suspend fun indexReady(context: Context): Boolean {
        // Con archivos .cvd presentes, la carga puede ser costosa: tope de 90 s
        // para no dejar la sesión (ni la notificación) colgada indefinidamente
        return try {
            kotlinx.coroutines.withTimeout(90_000) {
                val index = ServiceLocator.signatureRepository.currentIndex()
                index != null && !index.isEmpty
            }
        } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
            showMessage(context.getString(com.antiv.app.R.string.scan_db_load_failed))
            false
        }
    }

    private fun addFileDetection(
        detections: MutableList<DetectionEntity>,
        path: String,
        sha256: String,
        signatures: List<String>
    ) {
        val now = System.currentTimeMillis()
        synchronized(detections) {
            signatures.forEach { signature ->
                detections.add(
                    DetectionEntity(
                        packageName = "archivo",
                        appLabel = path.substringAfterLast('/'),
                        apkPath = path,
                        sha256 = sha256,
                        engine = EngineIds.CLAMAV,
                        signature = signature,
                        severity = Severity.forSignature(signature).name,
                        detectedAt = now
                    )
                )
            }
        }
    }

    /**
     * v1.3.0: guarda las detecciones ASOCIADAS a la sesión del historial
     * (antes se insertaban sin sessionId y no aparecían en Historial).
     */
    private suspend fun saveDetectionsAndTimestamp(
        context: Context,
        sessionId: Long,
        detections: List<DetectionEntity>
    ) {
        if (detections.isNotEmpty()) {
            if (sessionId > 0L) {
                val history = ServiceLocator.historyRepository
                detections.forEach { d ->
                    runCatching {
                        history.addDetection(
                            sessionId = sessionId,
                            packageName = d.packageName,
                            appLabel = d.appLabel,
                            apkPath = d.apkPath,
                            sha256 = d.sha256,
                            engine = d.engine,
                            signature = d.signature,
                            severity = d.severity,
                            verdictAt = d.verdictAt,
                            verdictSource = d.verdictSource
                        )
                    }
                }
            } else {
                ServiceLocator.database.detectionDao().insertAll(detections)
            }
        }
        context.getSharedPreferences("antiv_state", Context.MODE_PRIVATE)
            .edit().putLong("antiv_last_scan_at", System.currentTimeMillis()).apply()
    }

    // ------------------------------------------------------------------ rápido

    fun startQuick(appContext: Context) {
        if (!precheckDatabases(appContext)) return
        begin(appContext)
        val st = cur!!
        scanJob = scope.launch {
            val detections = st.detections
            try {
                // v1.3.5: feedback mientras carga el motor de firmas (también
                // en el análisis rápido)
                _ui.update { it.copy(phase = appContext.getString(R.string.scan_phase_preparing)) }
                if (!indexReady(appContext)) {
                    toastNoDatabases(appContext)
                    stop(appContext)
                    return@launch
                }
                _ui.update { it.copy(phase = appContext.getString(R.string.scan_phase_apps)) }
                val targets = AppInventory.installedApps(appContext)
                    .filterNot { it.packageName == appContext.packageName }
                _ui.update { it.copy(total = targets.size) }
                // v1.3.0: sesión del historial para el escaneo manual
                val sessionId = runCatching {
                    ServiceLocator.historyRepository.startSession(SessionTypes.MANUAL)
                }.getOrDefault(0L).also { st.sessionId = it }
                // v1.2.9: duración para el informe completo
                val startedMs = System.currentTimeMillis().also { st.startedMs = it }
                var infected = 0
                var errors = 0
                // v1.3.0: resultado por app para el informe completo
                val itemResults = st.items
                // v1.3.3: apps REALMENTE analizadas (el informe y la
                // notificación deben contar lo escaneado, no el total del
                // inventario: al Detener a mitad, el informe mostraba todas)
                var apps = 0
                val scanner = ServiceLocator.createHybridScanner()
                val online = HybridScanner.OnlineRun(ServiceLocator.settingsRepository.onlineConfig())
                scanner.scanApps(
                    targets = targets,
                    online = online,
                    onProgress = { scanned, _, name ->
                        gate()
                        _ui.update { it.copy(done = scanned, current = name) }
                    },
                    isCancelled = { cancelFlag.get() || st.finalized.get() || abortItems.get() },
                    isHardCancelled = { cancelFlag.get() || st.finalized.get() },
                    onPausePark = { gate() },
                    onItemResult = { result ->
                        itemResults.add(result)
                        apps++
                        st.apps = apps
                        if (result.isDetected) { infected++; st.infected = infected }
                        result.error?.let { errors++; st.errors = errors }
                        result.detections.forEach { detection ->
                            synchronized(detections) {
                                detections.add(
                                    DetectionEntity(
                                        packageName = detection.packageName,
                                        appLabel = detection.appLabel,
                                        apkPath = detection.apkPath,
                                        sha256 = detection.sha256,
                                        engine = detection.engine,
                                        signature = detection.signature,
                                        severity = detection.severity.name,
                                        detectedAt = System.currentTimeMillis(),
                                        verdictAt = detection.provenance?.atMs ?: 0,
                                        verdictSource = detection.provenance?.source?.name ?: ""
                                    )
                                )
                            }
                        }
                    }
                )
                complete(appContext, st, cancelFlag.get())
            } catch (_: Throwable) {
                if (!st.finalized.get()) fail(appContext)
            }
        }
    }

    // ---------------------------------------------------------------- completo

    fun startFull(appContext: Context, sessionType: String = SessionTypes.MANUAL): Job? {
        // v1.4.1: nunca dos completos a la vez (manual + al cargar, o dos cargas)
        if (scanJob?.isActive == true || _ui.value.running) return null
        if (!ScanGate.tryAcquire()) {
            showMessage(appContext.getString(R.string.scan_already_running))
            return null
        }
        if (!precheckDatabases(appContext)) { ScanGate.release(); return null }
        begin(appContext)
        autoRun = sessionType != SessionTypes.MANUAL
        val st = cur!!
        scanJob = scope.launch {
            val detections = st.detections
            try {
                // v1.3.5: feedback mientras carga el motor de firmas — la
                // primera carga de main.cvd + daily.cvd puede tardar decenas
                // de segundos y antes la pantalla quedaba muda
                _ui.update { it.copy(phase = appContext.getString(R.string.scan_phase_preparing)) }
                if (!indexReady(appContext)) {
                    toastNoDatabases(appContext)
                    stop(appContext)
                    return@launch
                }
                val scanner = ServiceLocator.createHybridScanner()
                val advanced = ServiceLocator.createAdvancedScanner()
                var apps = 0
                var files = 0
                var infected = 0
                var errors = 0
                // v1.2.9: duración para el informe completo
                val startedMs = System.currentTimeMillis().also { st.startedMs = it }
                // v1.3.0: sesión del historial + resultado por app
                val sessionId = runCatching {
                    ServiceLocator.historyRepository.startSession(sessionType)
                }.getOrDefault(0L).also { st.sessionId = it }
                val itemResults = st.items

                // Fase 1: apps instaladas — ARRANCA ENSEGUIDA (v1.3.5). El
                // inventario de archivos de v1.3.4 ahora corre EN PARALELO
                // durante el escaneo de apps: antes se recorría TODO el
                // sistema de archivos antes de analizar nada y el arranque
                // tardaba demasiado.
                val targets = AppInventory.installedApps(appContext)
                    .filterNot { it.packageName == appContext.packageName }
                _ui.update {
                    it.copy(
                        phase = appContext.getString(R.string.scan_phase_apps),
                        total = targets.size,
                        countsMixed = true
                    )
                }
                val inventory = scope.async {
                    val system = runCatching {
                        advanced.collectFiles(
                            AdvancedScanner.SYSTEM_DIRS,
                            isCancelled = { gate(); cancelFlag.get() || st.finalized.get() }
                        )
                    }.getOrDefault(emptyList())
                    val storage = if (
                        !cancelFlag.get() &&
                        AdvancedScanner.hasAllFilesAccess(android.os.Build.VERSION.SDK_INT)
                    ) {
                        runCatching {
                            advanced.collectFiles(
                                listOf(AdvancedScanner.sharedStorageDir()),
                                isCancelled = { gate(); cancelFlag.get() || st.finalized.get() }
                            )
                        }.getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                    system to storage
                }
                // En cuanto el inventario esté listo (normalmente en segundos,
                // mientras las apps siguen analizándose) la barra pasa a
                // mostrar el TOTAL REAL: apps + archivos
                scope.launch {
                    val (system, storage) = runCatching { inventory.await() }
                        .getOrDefault(emptyList<File>() to emptyList())
                    if (!cancelFlag.get()) {
                        _ui.update { it.copy(total = targets.size + system.size + storage.size) }
                    }
                }
                val online = HybridScanner.OnlineRun(ServiceLocator.settingsRepository.onlineConfig())
                scanner.scanApps(
                    targets = targets,
                    online = online,
                    onProgress = { scanned, _, name ->
                        gate()
                        _ui.update { it.copy(done = scanned, current = name) }
                    },
                    isCancelled = { cancelFlag.get() || st.finalized.get() || abortItems.get() },
                    isHardCancelled = { cancelFlag.get() || st.finalized.get() },
                    onPausePark = { gate() },
                    onItemResult = { result ->
                        itemResults.add(result)
                        apps++
                        st.apps = apps
                        if (result.isDetected) { infected++; st.infected = infected }
                        result.error?.let { errors++; st.errors = errors }
                        result.detections.forEach { detection ->
                            synchronized(detections) {
                                detections.add(
                                    DetectionEntity(
                                        packageName = detection.packageName,
                                        appLabel = detection.appLabel,
                                        apkPath = detection.apkPath,
                                        sha256 = detection.sha256,
                                        engine = detection.engine,
                                        signature = detection.signature,
                                        severity = detection.severity.name,
                                        detectedAt = System.currentTimeMillis(),
                                        verdictAt = detection.provenance?.atMs ?: 0,
                                        verdictSource = detection.provenance?.source?.name ?: ""
                                    )
                                )
                            }
                        }
                    }
                )

                // v1.3.5: espera al inventario lanzado en paralelo (normalmente
                // ya está: el escaneo de apps dura minutos y el inventario
                // segundos). Los nombres originales se conservan para las
                // fases 2 y 3, que siguen con done continuo y total combinado.
                val (systemFiles, storageFiles) = runCatching { inventory.await() }
                    .getOrDefault(emptyList<File>() to emptyList())

                // Fase 2: archivos del sistema legibles — done CONTINÚA desde
                // las apps (v1.3.4), sin reiniciar ni cambiar el total
                var systemScanned = 0
                if (!cancelFlag.get()) {
                    _ui.update { it.copy(phase = appContext.getString(R.string.scan_phase_system), done = apps) }
                    systemScanned = advanced.scanFiles(
                        files = systemFiles,
                        onProgress = { scanned, _, name ->
                            gate()
                            st.files = scanned
                            _ui.update { it.copy(done = apps + scanned, current = name) }
                        },
                        isCancelled = { cancelFlag.get() || st.finalized.get() || abortItems.get() },
                    isHardCancelled = { cancelFlag.get() || st.finalized.get() },
                    onPausePark = { gate() },
                        onDetections = { path, sha256, signatures ->
                            if (signatures.isNotEmpty()) { infected++; st.infected = infected }
                            addFileDetection(detections, path, sha256, signatures)
                        }
                    )
                    files += systemScanned
                }

                // Fase 3: almacenamiento compartido (con "todos los archivos")
                if (!cancelFlag.get() && AdvancedScanner.hasAllFilesAccess(android.os.Build.VERSION.SDK_INT)) {
                    _ui.update { it.copy(phase = appContext.getString(R.string.scan_phase_storage), done = apps + systemScanned) }
                    files += advanced.scanFiles(
                        files = storageFiles,
                        onProgress = { scanned, _, name ->
                            gate()
                            st.files = systemScanned + scanned
                            _ui.update { it.copy(done = apps + systemScanned + scanned, current = name) }
                        },
                        isCancelled = { cancelFlag.get() || st.finalized.get() || abortItems.get() },
                    isHardCancelled = { cancelFlag.get() || st.finalized.get() },
                    onPausePark = { gate() },
                        onDetections = { path, sha256, signatures ->
                            if (signatures.isNotEmpty()) { infected++; st.infected = infected }
                            addFileDetection(detections, path, sha256, signatures)
                        }
                    )
                }

                st.files = files
                complete(appContext, st, cancelFlag.get())
            } catch (_: Throwable) {
                if (!st.finalized.get()) fail(appContext)
            }
        }
        scanJob?.invokeOnCompletion { ScanGate.release() }
        return scanJob
    }

    // ----------------------------------------------------------- privilegiado

    /**
     * Escaneo avanzado con root: comprueba la disponibilidad de `su` (con
     * timeout, para no quedarse colgado esperando el diálogo del gestor) y
     * SIEMPRE restablece `running` si no hay root — antes la UI quedaba
     * pillada al 0% para siempre.
     */
    fun startRootScan(appContext: Context) {
        if (!precheckDatabases(appContext)) return
        begin(appContext)
        val st = cur!!
        scanJob = scope.launch {
            try {
                // FIX v1.1.15: el probe de root VA PRIMERO — así el diálogo
                // de Magisk sale inmediatamente al pulsar, no tras la carga
                // de bases (que con .cvd grandes podía tardar 90 s)
                _ui.update {
                    it.copy(phase = appContext.getString(R.string.scan_root_confirming))
                }
                val probe = PrivilegedAvailability.rootProbe()
                if (!probe.available) {
                    _ui.update {
                        it.copy(
                            running = false,
                            message = appContext.getString(
                                R.string.priv_root_unavailable_fmt, probe.detail
                            )
                        )
                    }
                    return@launch
                }
                if (!indexReady(appContext)) {
                    toastNoDatabases(appContext)
                    stop(appContext)
                    return@launch
                }
                runPrivileged(appContext, RootRunner(), st)
            } catch (_: Throwable) {
                if (!st.finalized.get()) fail(appContext)
            }
        }
    }

    /** Escaneo privilegiado con un runner ya autenticado (Shizuku/Dhizuku). */
    fun startPrivilegedScan(appContext: Context, runner: PrivilegedRunner) {
        if (!precheckDatabases(appContext)) return
        begin(appContext)
        val st = cur!!
        scanJob = scope.launch {
            try {
                if (!indexReady(appContext)) {
                    toastNoDatabases(appContext)
                    stop(appContext)
                    return@launch
                }
                runPrivileged(appContext, runner, st)
            } catch (_: Throwable) {
                if (!st.finalized.get()) fail(appContext)
            }
        }
    }

    private suspend fun runPrivileged(appContext: Context, runner: PrivilegedRunner, st: RunState) {
        val detections = st.detections
        try {
            _ui.update { it.copy(phase = appContext.getString(R.string.scan_phase_privileged), countsMixed = true) }
            val advanced = ServiceLocator.createAdvancedScanner()
            var files = 0
            var infected = 0
            // v1.3.3: apps realmente analizadas en el escaneo privilegiado
            var privApps = 0
            // v1.2.9: duración para el informe completo
            val startedMs = System.currentTimeMillis().also { st.startedMs = it }
            // v1.3.0: sesión del historial para el escaneo avanzado
            val sessionId = runCatching {
                ServiceLocator.historyRepository.startSession(SessionTypes.MANUAL)
            }.getOrDefault(0L).also { st.sessionId = it }
            files += advanced.scanPrivileged(
                runner = runner,
                onApps = { st.apps = it },
                onProgress = { scanned, scannedTotal, name ->
                    gate()
                    st.files = scanned
                    _ui.update { it.copy(done = scanned, total = scannedTotal, current = name) }
                },
                isCancelled = { cancelFlag.get() || st.finalized.get() || abortItems.get() },
                    isHardCancelled = { cancelFlag.get() || st.finalized.get() },
                    onPausePark = { gate() },
                onDetections = { path, sha256, signatures ->
                    if (signatures.isNotEmpty()) { infected++; st.infected = infected }
                    addFileDetection(detections, path, sha256, signatures)
                }
            ).let { stats ->
                // v1.3.3: los APK de apps instaladas (bajo /data/app) cuentan
                // como apps analizadas — antes el informe y la notificación
                // decían SIEMPRE "0 apps analizadas" en root/Shizuku/Dhizuku,
                // incluso al Detener o Pausar+Detener
                privApps = stats.apps
                st.apps = privApps
                stats.files
            }
            st.files = files
            complete(appContext, st, cancelFlag.get())
        } catch (_: Throwable) {
            if (!st.finalized.get()) fail(appContext)
        }
    }
}
