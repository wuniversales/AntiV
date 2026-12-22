package com.antiv.app.engine

import android.content.Context
import com.antiv.app.data.db.SessionTypes
import com.antiv.app.data.history.HistoryRepository
import com.antiv.app.data.settings.SettingsRepository
import com.antiv.app.data.signatures.SignatureRepository
import com.antiv.app.notifications.Notifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Controlador central de escaneos:
 *  - escaneos manuales desde la UI (estado observable);
 *  - escaneos programados y en tiempo real (llamados desde los workers);
 *  - persistencia en historial y notificación de detecciones.
 */
class ScanController(
    private val appContext: Context,
    private val scanner: HybridScanner,
    private val history: HistoryRepository,
    private val settingsRepository: SettingsRepository,
    private val notifier: Notifier,
    private val externalScope: kotlinx.coroutines.CoroutineScope,
    private val signatureRepository: com.antiv.app.data.signatures.SignatureRepository
) {

    data class UiState(
        val running: Boolean = false,
        val scanned: Int = 0,
        val total: Int = 0,
        val currentLabel: String = "",
        val detections: Int = 0,
        val cancelled: Boolean = false,
        val finished: Boolean = false,
        val items: List<ScanItemResult> = emptyList()
    )

    private val _uiState = MutableStateFlow(UiState())
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    private var manualJob: Job? = null
    private val manualCancelled = AtomicBoolean(false)

    /** Escaneo manual desde la interfaz. */
    fun startManualScan() {
        if (_uiState.value.running) return
        manualCancelled.set(false)
        manualJob = externalScope.launch {
            executeScan(
                type = SessionTypes.MANUAL,
                targets = InstalledAppsProvider.installedApps(appContext),
                updateUi = true,
                cancelFlag = manualCancelled
            )
        }
    }

    fun cancelManualScan() {
        if (_uiState.value.running) {
            manualCancelled.set(true)
            manualJob?.cancel()
        }
    }

    private val shareCancelled = AtomicBoolean(false)

    /**
     * FIX v1.1.16: análisis de archivos compartidos (Compartir → AntiV).
     * Reutiliza executeScan: mismas bases, historial (sesión SHARE) y
     * notificación de detecciones; el resultado viaja por uiState.
     */
    fun startShareScan(targets: List<AppTarget>) {
        if (_uiState.value.running) return
        shareCancelled.set(false)
        manualJob = externalScope.launch {
            executeScan(
                type = SessionTypes.SHARE,
                targets = targets,
                updateUi = true,
                cancelFlag = shareCancelled
            )
        }
    }

    fun cancelShareScan() {
        if (_uiState.value.running) {
            shareCancelled.set(true)
            manualJob?.cancel()
        }
    }

    /** Escaneo programado (días/hora elegidos por el usuario). */
    suspend fun runScheduledScan(): ScanRunSummary = executeScan(
        type = SessionTypes.SCHEDULED,
        targets = InstalledAppsProvider.installedApps(appContext),
        updateUi = false,
        cancelFlag = AtomicBoolean(false)
    )

    /** Escaneo en tiempo real de una app recién instalada o actualizada. */
    suspend fun runRealtimeScan(target: AppTarget): ScanRunSummary = runRealtimeScan(listOf(target))

    /** v1.4.1: varios archivos de una pasada = UNA sesión, UN informe y UNA notificación. */
    suspend fun runRealtimeScan(targets: List<AppTarget>): ScanRunSummary = executeScan(
        type = SessionTypes.REALTIME,
        targets = targets,
        updateUi = false,
        cancelFlag = AtomicBoolean(false)
    )

    private suspend fun executeScan(
        type: String,
        targets: List<AppTarget>,
        updateUi: Boolean,
        cancelFlag: AtomicBoolean
    ): ScanRunSummary {
        // FIX v1.1.12: SIN bases no se escanea ni se publica la notificación de
        // progreso. Antes el escaneo programado/en tiempo real publicaba
        // "AntiV está escaneando · 0 apps analizadas" y luego se quedaba
        // minutos atascado cargando un índice que no podía construirse (o
        // recorriendo apps sin firmas con las que no podía detectar nada).
        val settings = settingsRepository.settings.first()
        val cfg = settingsRepository.onlineConfig()
        // v1.4.0: modo de escaneo. Offline exige bases; Online no las necesita;
        // Ambos usa bases si las hay y, si no, solo la nube (si hay motores).
        val hasDbs = signatureRepository.hasDatabases()
        val realtimeOffline = type == SessionTypes.REALTIME && !cfg.realtimeOnline
        val effectiveMode = if (realtimeOffline) "offline" else cfg.scanMode
        val cloudPossible = cfg.anyEngine && effectiveMode != "offline"
        val canScan = when (effectiveMode) {
            "online" -> cloudPossible
            "offline" -> hasDbs
            else -> hasDbs || cloudPossible
        }
        if (!canScan) {
            return ScanRunSummary(
                appsScanned = 0,
                detections = 0,
                sessionId = 0,
                error = ERR_NO_DATABASES
            )
        }
        val onlineRun = HybridScanner.OnlineRun(
            cfg.copy(scanMode = effectiveMode),
            isShare = type == SessionTypes.SHARE
        )
        if (updateUi) {
            _uiState.value = UiState(running = true, total = targets.size)
        } else if (type == SessionTypes.SCHEDULED) {
            notifier.notifyScanProgress(0)
        }

        var sessionId = 0L
        val runStartedMs = System.currentTimeMillis()
        var apps = 0
        var detections = 0
        // v1.2.5: archivos infectados (hashes distintos) para la notificación
        val infectedFiles = LinkedHashSet<String>()
        val detectionLines = ArrayList<String>()
        // v1.2.7: datos de los BOTONES de la notificación — archivos reales
        // (sin paquete) y apps instaladas (paquete), más hash→etiqueta para
        // la lista blanca. Límite de 50 por extra (Binder).
        val notifFiles = LinkedHashSet<String>()
        val notifPackages = LinkedHashSet<String>()
        val notifHashes = LinkedHashSet<String>()
        val notifLabels = LinkedHashMap<String, String>()
        val riskLabels = ArrayList<String>()
        // v1.4.1: apps analizadas (también limpias) para el detalle del historial
        val scannedItems = ArrayList<ScanItemResult>()

        try {
            sessionId = history.startSession(type)
            scanner.scanApps(
                targets = targets,
                online = onlineRun,
                onProgress = { scanned, total, current ->
                    if (updateUi) {
                        _uiState.update { it.copy(scanned = scanned, total = total, currentLabel = current) }
                    } else {
                        notifier.notifyScanProgress(scanned)
                    }
                },
                isCancelled = { cancelFlag.get() },
                onItemResult = { result ->
                    apps++
                    // v1.2.3: los hashes presentes en la lista blanca se omiten
                    // (no se cuentan, no se guardan y la app aparece limpia)
                    val effective = if (result.detections.isEmpty()) {
                        result
                    } else {
                        val trustedKept = result.detections.filter {
                            !history.isTrusted(it.sha256)
                        }
                        if (trustedKept.size == result.detections.size) {
                            result
                        } else {
                            result.copy(detections = trustedKept)
                        }
                    }
                    if (effective.isDetected) {
                        for (detection in effective.detections) {
                            history.addDetection(
                                sessionId = sessionId,
                                packageName = detection.packageName,
                                appLabel = detection.appLabel,
                                apkPath = detection.apkPath,
                                sha256 = detection.sha256,
                                engine = detection.engine,
                                signature = detection.signature,
                                severity = detection.severity.name,
                                verdictAt = detection.provenance?.atMs ?: 0,
                                verdictSource = detection.provenance?.source?.name ?: ""
                            )
                            detections++
                            // v1.2.5: cuenta de ARCHIVOS infectados (no de
                            // detecciones): mismo hash = mismo archivo
                            infectedFiles += detection.sha256.ifBlank { detection.apkPath }
                            if (detectionLines.size < 5) {
                                detectionLines += "${detection.appLabel} — ${detection.signature}"
                            }
                            // v1.2.7: separa apps (packageName) de archivos
                            // reales (sin paquete) para los botones, y guarda
                            // el hash con una etiqueta visible para la
                            // lista blanca
                            if (!detection.packageName.isNullOrBlank()) {
                                notifPackages += detection.packageName
                            } else if (detection.apkPath.isNotBlank()) {
                                notifFiles += detection.apkPath
                            }
                            if (detection.sha256.isNotBlank()) {
                                notifHashes += detection.sha256
                                notifLabels[detection.sha256] =
                                    detection.appLabel.ifBlank {
                                        detection.apkPath.substringAfterLast('/')
                                    }
                            }
                        }
                    }
                    if (scannedItems.size < 2000) scannedItems += effective
                    if (type == SessionTypes.REALTIME && !effective.isDetected &&
                        effective.risk?.level == PermissionRisk.Level.HIGH
                    ) {
                        riskLabels += effective.target.label
                    }
                    if (updateUi) {
                        _uiState.update { it.copy(items = it.items + effective, detections = detections) }
                    }
                }
            )
            history.saveScannedApps(sessionId, scannedItems, effectiveMode)
            history.finishSession(sessionId, apps, detections, cancelled = false)
            // v1.4.1: el informe completo lee ScanSession; los escaneos de fondo (descargas,
            // tiempo real, programado, compartir) no lo rellenaban y salía «no hay análisis
            // reciente» al tocar la notificación
            runCatching {
                val now = System.currentTimeMillis()
                val dets = scannedItems.flatMap { it.detections }.map { d ->
                    com.antiv.app.data.db.DetectionEntity(
                        sessionId = sessionId,
                        packageName = d.packageName?.takeIf { it.isNotBlank() } ?: "archivo",
                        appLabel = d.appLabel,
                        apkPath = d.apkPath,
                        sha256 = d.sha256,
                        engine = d.engine,
                        signature = d.signature,
                        severity = d.severity.name,
                        detectedAt = now,
                        verdictAt = d.provenance?.atMs ?: 0,
                        verdictSource = d.provenance?.source?.name ?: ""
                    )
                }
                ScanSession.publishExternal(
                    ScanSummary(
                        apps = apps,
                        files = 0,
                        infected = infectedFiles.size,
                        errors = scannedItems.count { it.error != null },
                        durationMs = now - runStartedMs
                    ),
                    dets,
                    scannedItems.toList()
                )
            }
            if (detections > 0) {
                // v1.2.5: la notificación avisa primero de los ARCHIVOS
                // infectados y después del total de amenazas
                notifier.notifyDetections(
                    infectedFiles.size,
                    detections,
                    detectionLines,
                    files = notifFiles.take(50),
                    packages = notifPackages.take(50),
                    hashes = notifHashes.take(50),
                    labels = notifHashes.take(50).map { notifLabels[it].orEmpty() }
                )
            } else {
                // v1.2.9: FIX — el if exterior (detections > 0) impedía
                // llegar al else, y la notificación limpiaba el progreso sin
                // dejar el resultado. Ahora SIEMPRE queda un informe: con
                // amenazas (botones) o limpio; al tocarla se abre el
                // informe completo (pestaña Escanear)
                // v1.4.2: sin amenazas, solo los escaneos iniciados por el usuario
                // (manual / compartir) avisan; programado y tiempo real no
                if (type == SessionTypes.MANUAL || type == SessionTypes.SHARE) {
                    notifier.notifyScanClean(apps)
                }
            }
            notifier.clearScanProgress()
            if (settings.permissionRiskEnabled) {
                riskLabels.take(3).forEach { notifier.notifyRisk(it) }
            }
            if (updateUi) {
                _uiState.update {
                    it.copy(
                        running = false,
                        finished = true,
                        scanned = apps,
                        total = apps,
                        detections = detections,
                        currentLabel = ""
                    )
                }
            }
            return ScanRunSummary(appsScanned = apps, detections = detections, sessionId = sessionId)
        } catch (c: CancellationException) {
            withContext(NonCancellable) {
                if (sessionId > 0) {
                    history.saveScannedApps(sessionId, scannedItems, effectiveMode)
                    history.finishSession(sessionId, apps, detections, cancelled = true)
                }
                notifier.clearScanProgress()
            }
            if (updateUi) {
                _uiState.update { it.copy(running = false, finished = true, cancelled = true, currentLabel = "") }
            }
            return ScanRunSummary(appsScanned = apps, detections = detections, sessionId = sessionId, cancelled = true)
        } catch (t: Throwable) {
            withContext(NonCancellable) {
                if (sessionId > 0) history.finishSession(sessionId, apps, detections, cancelled = true)
                notifier.clearScanProgress()
            }
            if (updateUi) {
                _uiState.update { it.copy(running = false, finished = true, currentLabel = "") }
            }
            return ScanRunSummary(
                appsScanned = apps,
                detections = detections,
                sessionId = sessionId,
                error = t.message ?: t.javaClass.simpleName
            )
        }
    }
}

/** Error de guardia: no hay bases de firmas descargadas (uso desde workers). */
const val ERR_NO_DATABASES = "sin bases de firmas"
