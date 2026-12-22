package com.antiv.app.engine

import com.antiv.app.data.db.EngineIds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * Escáner híbrido con el motor Kotlin de firmas ClamAV:
 *  - hashes md5/sha1/sha256 del APK y de cada entrada interna contra las bases;
 *  - firmas hexadecimales (.ndb/.db) con pre-filtro de 3 bytes;
 *  - consulta los motores online opcionales (Koodous, VirusTotal);
 *  - respeta la lista de confianza (hash en allowlist).
 */
class HybridScanner(
    private val indexProvider: () -> SignatureIndex?,
    private val isTrusted: suspend (sha256: String) -> Boolean
) {

    /** Motores online de una tirada de escaneo, con estado de rate-limit compartido.
     * v1.2.5: uploadFiles=true solo en los análisis de archivos compartidos →
     * permite ENVIAR el archivo a VirusTotal (≤ 32 MB) cuando no hay registro. */
    class OnlineRun(val config: OnlineConfig, val isShare: Boolean = false) {
        /** v1.4.0: subida del archivo completo según el ajuste (en Ambos/Online). */
        val uploadFiles: Boolean get() = config.uploadFull && config.scanMode != "offline"
        val cloud: com.antiv.app.online.CloudScanner? by lazy {
            val c = com.antiv.app.online.CloudScanner(config, com.antiv.app.ServiceLocator.cloudCache, uploadFiles)
            if (c.hasEngines) c else null
        }
    }

    /** Escanea en paralelo una lista de apps.
     *  v1.3.3: el análisis de cada app comprueba la cancelación en sus
     *  puntos pesados (motor local y motores online) para que "Detener"
     *  responda al instante y no espere a que terminen las descargas/red. */
    suspend fun scanApps(
        targets: List<AppTarget>,
        online: OnlineRun?,
        onProgress: suspend (scanned: Int, total: Int, current: String) -> Unit,
        isCancelled: () -> Boolean,
        onItemResult: suspend (ScanItemResult) -> Unit,
        // v1.4.2: solo la cancelación REAL descarta una app; el aborto por
        // Pausar la aparca y la rehace desde cero al Continuar
        isHardCancelled: () -> Boolean = isCancelled,
        onPausePark: (() -> Unit)? = null
    ) {
        val semaphore = Semaphore(PARALLEL_SCANS)
        val completed = AtomicInteger(0)
        coroutineScope {
            for (target in targets) {
                launch {
                    semaphore.withPermit {
                        while (true) {
                            if (isHardCancelled()) return@withPermit
                            // Pausa activa: aparca ANTES de empezar la app
                            if (onPausePark != null && isCancelled()) onPausePark()
                            if (isHardCancelled()) return@withPermit
                            val result = scanApp(target, online, isCancelled)
                            if (result != null) {
                                onItemResult(result)
                                val done = completed.incrementAndGet()
                                onProgress(done, targets.size, target.label)
                                break
                            }
                            // null: cancel real o aborto por pausa
                            if (isHardCancelled() || onPausePark == null) return@withPermit
                            onPausePark() // abortada por Pausar: espera y rehace
                        }
                    }
                }
            }
        }
    }

    /**
     * Analiza una app completa y devuelve el resultado consolidado, o null si
     * la sesión se canceló en algún punto de control (v1.3.3).
     */
    suspend fun scanApp(
        target: AppTarget,
        online: OnlineRun?,
        isCancelled: () -> Boolean = { false }
    ): ScanItemResult? = withContext(Dispatchers.Default) {
        val mode = online?.config?.scanMode ?: "offline"
        val cloud = if (online != null && mode != "offline") online.cloud else null
        val wantLocal = mode != "online"
        val index = if (wantLocal) indexProvider() else null
        val hasLocal = index != null && !index.isEmpty
        if (wantLocal && !hasLocal && cloud == null) {
            return@withContext ScanItemResult(target, null, emptyList(), "no-databases")
        }
        if (!wantLocal && cloud == null) {
            return@withContext ScanItemResult(target, null, emptyList(), "no-engines")
        }
        val mainApk = target.apkPaths.firstOrNull()
            ?: return@withContext ScanItemResult(target, null, emptyList(), "no-apk")

        val sha256 = ApkAnalyzer.quickSha256(File(mainApk))
        if (sha256 != null && isTrusted(sha256)) {
            return@withContext ScanItemResult(target, sha256, emptyList(), null)
        }
        if (isCancelled()) return@withContext null

        val detections = ArrayList<Detection>()
        // v1.4.2: resultado por motor para el informe detallado
        val engineResults = ArrayList<EngineOutcome>()
        fun collect(hits: List<ApkAnalyzer.RawHit>, engine: String) {
            for (hit in hits) {
                if (detections.size >= MAX_DETECTIONS_PER_APP) return
                detections += Detection(
                    packageName = target.packageName,
                    appLabel = target.label,
                    apkPath = mainApk,
                    sha256 = sha256 ?: "",
                    engine = engine,
                    signature = hit.signature,
                    severity = Severity.forSignature(hit.signature)
                )
            }
        }

        // Motor local: hashes + firmas (incluye los split APK)
        var localError: String? = null
        if (hasLocal) {
            val analyzer = ApkAnalyzer(index!!)
            val hits = ArrayList<ApkAnalyzer.RawHit>()
            for (apkPath in target.apkPaths) {
                if (isCancelled()) return@withContext null
                // RONDA 2: el Outcome se miraba nunca; un error de lectura
                // salía como «limpio». Ahora se propaga.
                val outcome = analyzer.scanApk(
                    apkPath, isCancelled,
                    if (target.hashOnly) PERSONAL_MAX_UNCOMPRESSED else Long.MAX_VALUE
                ) { hit -> hits += hit }
                if (outcome.error != null && outcome.error != "cancelled" && localError == null) {
                    localError = outcome.error
                }
            }
            // Indicadores extra por paquete (Echap/Amnesty/iRepair):
            // stalkerware conocido aunque el APK haya cambiado de hash
            index.lookupPackage(target.packageName)?.let { signature ->
                hits += ApkAnalyzer.RawHit(signature, EngineIds.CLAMAV)
            }
            collect(hits.distinctBy { it.signature }, EngineIds.CLAMAV)
            val localDets = detections.filter { it.engine == EngineIds.CLAMAV }
            engineResults += EngineOutcome(
                "ClamAV",
                when {
                    localDets.isNotEmpty() -> EngineOutcome.Kind.DETECTED
                    localError != null -> EngineOutcome.Kind.FAILED
                    else -> EngineOutcome.Kind.CLEAN
                },
                localDets.firstOrNull()?.signature ?: (localError ?: "")
            )
        }
        if (isCancelled()) return@withContext null

        var notes: List<OnlineNote> = emptyList()
        var unknown = false
        var cloudAsked = false
        // La nube solo se consulta si el motor local no detectó nada; las apps
        // del sistema no se consultan salvo al compartir archivos (cupos).
        val skipSystem = target.isSystem && online?.isShare != true
        if (cloud != null && sha256 != null && detections.isEmpty() && !skipSystem) {
            cloudAsked = true
            // v1.4.1: el archivo llega siempre si existe; CloudScanner decide
            // qué motores pueden subirlo (los de clave nunca ven hashOnly)
            val r = cloud.check(
                sha256, File(mainApk), target.hashOnly, isCancelled,
                label = target.label, packageName = target.packageName
            )
                ?: return@withContext if (isCancelled()) null else
                    ScanItemResult(target, sha256, detections, null, notes, reputationUnknown = !hasLocal, notScanned = !hasLocal)
            notes = r.notes
            engineResults += r.engines
            if (r.detection != null && r.detectionEngine != null) {
                detections += cloud.toDetection(
                    r.detection, r.detectionEngine, target.packageName, target.label,
                    mainApk, sha256, r.provenance
                )
            }
            unknown = r.reputationUnknown
        }
        // Sin motor local ni respuesta de la nube (p. ej. app del sistema en modo online): no analizada
        val notScanned = detections.isEmpty() &&
            ((!hasLocal && !cloudAsked) || (localError != null && !cloudAsked))
        ScanItemResult(
            target, sha256, detections,
            if (detections.isEmpty()) localError else null, notes,
            reputationUnknown = unknown && detections.isEmpty(),
            notScanned = notScanned,
            risk = PermissionRiskAnalyzer.assess(target),
            engineResults = engineResults
        )
    }

    companion object {
        const val MAX_DETECTIONS_PER_APP = 20
        /** tope de contenido descomprimido por archivo personal (zip) */
        const val PERSONAL_MAX_UNCOMPRESSED = 300L * 1024 * 1024
        const val PARALLEL_SCANS = 2
        // v1.2.5: límite de la API gratuita de VirusTotal para subir archivos
        const val MAX_UPLOAD_BYTES = 32L * 1024 * 1024
    }
}
