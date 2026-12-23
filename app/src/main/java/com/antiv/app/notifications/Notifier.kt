package com.antiv.app.notifications

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.antiv.app.MainActivity
import com.antiv.app.R
import com.antiv.app.service.ScanForegroundService
import com.antiv.app.util.Formatters
import com.antiv.app.work.UpdateCancelReceiver

/** Canales y notificaciones de AntiV (escaneos, amenazas, actualizaciones). */
class Notifier(private val context: Context) {

    init {
        createChannels()
    }

    private fun createChannels() {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val scans = NotificationChannel(
            CHANNEL_SCANS,
            context.getString(R.string.notif_channel_scans),
            NotificationManager.IMPORTANCE_LOW
        ).apply { description = context.getString(R.string.notif_channel_scans_desc) }
        val detections = NotificationChannel(
            CHANNEL_DETECTIONS,
            context.getString(R.string.notif_channel_detections),
            NotificationManager.IMPORTANCE_HIGH
        ).apply { description = context.getString(R.string.notif_channel_detections_desc) }
        val updates = NotificationChannel(
            CHANNEL_UPDATES,
            context.getString(R.string.notif_channel_updates),
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply { description = context.getString(R.string.notif_channel_updates_desc) }
        // v1.4.2: canal de la notificación fija con importancia POR DEFECTO (sale en la sección
        // normal, no en "Silenciadas") pero sin sonido, sin vibración y sin aviso emergente.
        // Un canal ya creado no puede cambiar de importancia: se crea uno nuevo (v2) y se
        // borra el antiguo ("antiv_status", de b63).
        val status = NotificationChannel(
            CHANNEL_STATUS,
            context.getString(R.string.status_channel),
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            description = context.getString(R.string.status_channel_desc)
            setShowBadge(false)
            setSound(null, null)
            enableVibration(false)
            enableLights(false)
        }
        runCatching { manager.deleteNotificationChannel("antiv_status") }
        // v1.4.2: el canal silencioso "antiv_status_quiet" se elimina con la
        // opción de ocultar el icono; se borra si ya existía en el dispositivo
        runCatching { manager.deleteNotificationChannel(CHANNEL_STATUS_QUIET) }
        manager.createNotificationChannels(listOf(scans, detections, updates, status))
    }

    /** Notificación de progreso (también usada por los workers en primer plano).
     *  v1.3.2: con [total] > 0 el texto muestra el avance sobre el total de
     *  apps del dispositivo ("Escaneando X de N apps…"). */
    fun scanProgressNotification(scanned: Int, paused: Boolean = false, total: Int = 0): Notification {
        if (persistentMode) return statusNotification()
        return legacyScanProgress(scanned, paused, total)
    }

    /**
     * v1.4.7: lo mismo, pero para startForeground: reutiliza el objeto de estado
     * mientras el contenido no cambie, para no desplegar la tarjeta al empezar
     * un escaneo.
     */
    fun scanForegroundNotification(scanned: Int, paused: Boolean = false, total: Int = 0): Notification {
        if (persistentMode) return statusForegroundNotification()
        return legacyScanProgress(scanned, paused, total)
    }

    private fun legacyScanProgress(scanned: Int, paused: Boolean, total: Int): Notification =
        NotificationCompat.Builder(context, CHANNEL_SCANS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_scan_title))
            // FIX v1.1.15: el texto refleja la pausa, no solo el botón
            .setContentText(
                run {
                    // v1.4.2: "apps" si el contador es solo apps; "elementos"
                    // cuando mezcla apps y archivos (completo/privilegiado)
                    val items = com.antiv.app.engine.ScanSession.ui.value.countsMixed
                    if (paused) {
                        if (total > 0) {
                            context.getString(
                                if (items) R.string.notif_scan_paused_total_items_fmt
                                else R.string.notif_scan_paused_total_fmt,
                                scanned.toString(), total.toString()
                            )
                        } else {
                            context.getString(
                                if (items) R.string.notif_scan_paused_items_fmt
                                else R.string.notif_scan_paused_fmt, scanned
                            )
                        }
                    } else {
                        if (total > 0) {
                            context.getString(
                                if (items) R.string.notif_scan_text_total_items_fmt
                                else R.string.notif_scan_text_total_fmt, scanned, total
                            )
                        } else {
                            context.getString(
                                if (items) R.string.notif_scan_text_items_fmt
                                else R.string.notif_scan_text_fmt, scanned
                            )
                        }
                    }
                }
            )
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(0, 0, true)
            // FIX v1.1.13: acción "Detener" en la notificación del sistema
            .addAction(0, context.getString(R.string.scan_stop), stopScanIntent())
            // FIX v1.1.14: acción Pausar/Continuar según el estado de la sesión
            .addAction(
                0,
                context.getString(if (paused) R.string.scan_resume else R.string.scan_pause),
                pauseScanIntent(paused)
            )
            .build()

    private fun pauseScanIntent(paused: Boolean): PendingIntent = PendingIntent.getService(
        context,
        if (paused) 1004 else 1003,
        Intent(context, ScanForegroundService::class.java)
            .setAction(
                if (paused) ScanForegroundService.ACTION_RESUME_SCAN
                else ScanForegroundService.ACTION_PAUSE_SCAN
            ),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    /** v1.4.2: Pausar / Seguir de la descarga de bases desde la notificacion. */
    private fun updatePauseIntent(paused: Boolean): PendingIntent = PendingIntent.getBroadcast(
        context,
        if (paused) 1005 else 1004,
        Intent(context, com.antiv.app.work.UpdatePauseReceiver::class.java)
            .setAction(
                if (paused) com.antiv.app.work.UpdatePauseReceiver.ACTION_RESUME
                else com.antiv.app.work.UpdatePauseReceiver.ACTION_PAUSE
            ),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    private fun stopScanIntent(): PendingIntent = PendingIntent.getService(
        context,
        1001,
        Intent(context, ScanForegroundService::class.java)
            .setAction(ScanForegroundService.ACTION_STOP_SCAN),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    /**
     * Notificación de descarga de bases con progreso real (v1.1.13): antes el
     * worker usaba la de escaneo ("AntiV está escaneando · 0 apps") y nunca se
     * actualizaba, así que la descarga era invisible.
     */
    fun updateProgressNotification(
        file: String?,
        done: Long,
        total: Long
    ): Notification {
        if (persistentMode) return statusNotification()
        val text = when {
            file == null -> context.getString(R.string.updates_waiting)
            total > 0 -> context.getString(
                R.string.update_progress_file_fmt,
                file,
                Formatters.bytes(done),
                Formatters.bytes(total)
            )
            else -> context.getString(
                R.string.update_progress_unknown_fmt,
                file,
                Formatters.bytes(done)
            )
        }
        val stopIntent = PendingIntent.getBroadcast(
            context,
            1002,
            Intent(context, UpdateCancelReceiver::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(context, CHANNEL_UPDATES)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_update_progress_title))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(
                if (total > 0) 100 else 0,
                if (total > 0) ((done * 100) / total).toInt().coerceIn(0, 100) else 0,
                total <= 0
            )
            .addAction(0, context.getString(R.string.scan_stop), stopIntent)
            .build()
    }

    fun notifyUpdateProgress(file: String?, done: Long, total: Long) {
        if (persistentMode) { refreshStatus(); return }
        notify(ID_UPDATE_PROGRESS, updateProgressNotification(file, done, total))
    }

    fun clearUpdateProgress() {
        if (persistentMode) { refreshStatus(); return }
        try {
            NotificationManagerCompat.from(context).cancel(ID_UPDATE_PROGRESS)
        } catch (_: SecurityException) {
        }
    }

    /** Descarga detenida por el usuario: aviso discreto, sin error. */
    fun notifyUpdateCancelled() {
        clearUpdateProgress()
        val notification = NotificationCompat.Builder(context, CHANNEL_UPDATES)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.update_cancelled))
            .setContentIntent(contentIntent())
            .setAutoCancel(true)
            .build()
        notify(ID_UPDATE_FAIL, notification)
    }

    fun notifyScanProgress(scanned: Int, paused: Boolean = false, total: Int = 0) {
        if (persistentMode) { refreshStatus(); return }
        notify(ID_SCAN_PROGRESS, legacyScanProgress(scanned, paused, total))
    }

    fun clearScanProgress() {
        if (persistentMode) { refreshStatus(); return }
        try {
            NotificationManagerCompat.from(context).cancel(ID_SCAN_PROGRESS)
        } catch (_: SecurityException) {
        }
    }

    /**
     * v1.2.5: aviso de detecciones — primero el número de ARCHIVOS infectados
     * (hashes distintos) y después la cantidad total de amenazas, en la MISMA
     * notificación (título: "N archivos infectados · M amenazas").
     */
    /**
     * v1.2.6: título con PLURALES correctos por idioma — "1 archivo infectado ·
     * 2 amenazas" (singular incluido). Primero archivos infectados, después
     * amenazas, en la MISMA notificación.
     *
     * v1.2.7: al TOCAR la notificación se abre el informe completo (pestaña
     * Escanear, extra "antiv_tab") y se añaden BOTONES de acción:
     *  - solo archivos → "Eliminar archivo(s)" (+ lista blanca si hay hashes),
     *  - solo apps → "Eliminar aplicación(es)" (+ lista blanca),
     *  - mezcla de apps y archivos → SOLO "Añadir a la lista blanca"
     *    (la eliminación mixta es ambigua).
     * `files` son rutas reales de archivos, `packages` paquetes de apps
     * instaladas, y `hashes`/`labels` alimentan la lista blanca.
     */
    fun notifyDetections(
        infectedFiles: Int,
        threats: Int,
        lines: List<String>,
        files: List<String> = emptyList(),
        packages: List<String> = emptyList(),
        hashes: List<String> = emptyList(),
        labels: List<String> = emptyList()
    ) {
        val filesPart = context.resources.getQuantityString(
            R.plurals.notif_infected_files, infectedFiles, infectedFiles
        )
        val threatsPart = context.resources.getQuantityString(
            R.plurals.notif_threats, threats, threats
        )
        val style = NotificationCompat.BigTextStyle()
            .bigText(lines.take(5).joinToString("\n"))
        val builder = NotificationCompat.Builder(context, CHANNEL_DETECTIONS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("$filesPart · $threatsPart")
            .setContentText(lines.firstOrNull() ?: context.getString(R.string.notif_channel_detections))
            .setStyle(style)
            // v1.2.7: el toque abre el INFORME COMPLETO
            // (v1.3.0: pantalla propia del informe, antes pestaña Escanear)
            .setContentIntent(
                PendingIntent.getActivity(
                    context,
                    1,
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                        .putExtra("antiv_tab", "scan_report"),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
            .setAutoCancel(true)

        val onlyFiles = packages.isEmpty() && files.isNotEmpty()
        val onlyApps = files.isEmpty() && packages.isNotEmpty()
        if (onlyFiles) {
            builder.addAction(
                0,
                context.getString(
                    if (files.size == 1) {
                        R.string.notif_action_delete_file
                    } else {
                        R.string.notif_action_delete_files
                    }
                ),
                actionPi(
                    DetectionActionReceiver.ACTION_DELETE_FILES,
                    files, packages, hashes, labels, 100
                )
            )
        }
        if (onlyApps) {
            builder.addAction(
                0,
                context.getString(
                    if (packages.size == 1) {
                        R.string.notif_action_delete_app
                    } else {
                        R.string.notif_action_delete_apps
                    }
                ),
                actionPi(
                    DetectionActionReceiver.ACTION_DELETE_PACKAGES,
                    files, packages, hashes, labels, 101
                )
            )
        }
        if (hashes.isNotEmpty()) {
            builder.addAction(
                0,
                context.getString(R.string.notif_action_whitelist),
                actionPi(
                    DetectionActionReceiver.ACTION_WHITELIST,
                    files, packages, hashes, labels, 102
                )
            )
        }
        notify(ID_DETECTIONS, builder.build())
    }

    /**
     * v1.2.8: informe del escaneo SIN amenazas. El resultado se muestra
     * SIEMPRE al terminar: con amenazas va por notifyDetections (con los
     * botones de eliminar/lista blanca) y limpio por aquí; en ambos casos
     * tocar la notificación abre el informe completo (pestaña Escanear).
     */
    fun notifyScanClean(scanned: Int) {
        // v1.4.2: con la notificación persistente, un escaneo limpio no genera aviso aparte
        if (persistentMode) { refreshStatus(); return }
        val appsPart = context.resources.getQuantityString(
            R.plurals.notif_scanned_apps, scanned, scanned
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_DETECTIONS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_scan_result_title))
            .setContentText("$appsPart · " + context.getString(R.string.notif_scan_clean))
            .setContentIntent(
                PendingIntent.getActivity(
                    context,
                    1,
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                        .putExtra("antiv_tab", "scan_report"),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
            .setAutoCancel(true)
            .build()
        notify(ID_DETECTIONS, notification)
    }

    /** v1.4.2: informe PARCIAL de un escaneo manual detenido por el usuario. */
    fun notifyScanStopped(scanned: Int, total: Int, threats: Int) {
        val progress = if (total > scanned) {
            context.getString(R.string.notif_scan_stopped_progress_fmt, scanned, total)
        } else {
            context.getString(R.string.notif_scan_stopped_count_fmt, scanned)
        }
        val found = if (threats > 0) {
            context.getString(R.string.notif_scan_stopped_threats_fmt, threats)
        } else {
            context.getString(R.string.notif_scan_clean)
        }
        val notification = NotificationCompat.Builder(context, CHANNEL_DETECTIONS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_scan_stopped_title))
            .setContentText("$progress · $found")
            .setStyle(NotificationCompat.BigTextStyle().bigText("$progress\n$found"))
            .setContentIntent(
                PendingIntent.getActivity(
                    context,
                    1,
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                        .putExtra("antiv_tab", "scan_report"),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
            .setAutoCancel(true)
            .build()
        notify(ID_DETECTIONS, notification)
    }

    /** v1.4.0: aviso de permisos de riesgo (no es una detección de virus). */
    fun notifyRisk(appLabel: String) {
        val notification = NotificationCompat.Builder(context, CHANNEL_DETECTIONS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_risk_title))
            .setContentText(context.getString(R.string.notif_risk_text_fmt, appLabel))
            .setContentIntent(contentIntent())
            .setAutoCancel(true)
            .build()
        notify(ID_RISK_BASE + (appLabel.hashCode() and 0xFF), notification)
    }

    /** PendingIntent de un botón de la notificación (receiver explícito). */
    private fun actionPi(
        action: String,
        files: List<String>,
        packages: List<String>,
        hashes: List<String>,
        labels: List<String>,
        requestCode: Int
    ): PendingIntent {
        val intent = Intent(context, DetectionActionReceiver::class.java)
            .setAction(action)
            .putStringArrayListExtra(DetectionActionReceiver.EXTRA_FILES, ArrayList(files))
            .putStringArrayListExtra(DetectionActionReceiver.EXTRA_PACKAGES, ArrayList(packages))
            .putStringArrayListExtra(DetectionActionReceiver.EXTRA_HASHES, ArrayList(hashes))
            .putStringArrayListExtra(DetectionActionReceiver.EXTRA_LABELS, ArrayList(labels))
        return PendingIntent.getBroadcast(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    /**
     * v1.4.2: al terminar una actualizacion manual, el aviso va DENTRO de la
     * notificacion fija (unos segundos y vuelve sola al estado normal) en vez
     * de una notificacion aparte. Si la notificacion fija esta desactivada se
     * mantiene el aviso suelto, que si no el usuario no se entera.
     */
    fun updateFinished(signatureCount: String) {
        if (!persistentMode) {
            notifyUpdateSuccess(signatureCount)
            return
        }
        statusUpdateDoneText = signatureCount
        statusUpdateDoneUntil = System.currentTimeMillis() + UPDATE_DONE_MS
        runCatching { refreshStatus() }
        val h = android.os.Handler(android.os.Looper.getMainLooper())
        h.postDelayed({ runCatching { refreshStatus() } }, UPDATE_DONE_MS + 600)
    }

    fun notifyUpdateSuccess(signatureCount: String) {
        val notification = NotificationCompat.Builder(context, CHANNEL_UPDATES)
            .setSmallIcon(R.drawable.ic_notification)
            // v1.4.2: emoticono de informacion delante del titulo ("ℹ️ Bases de datos actualizadas")
            .setContentTitle("ℹ️ " + context.getString(R.string.notif_update_ok_title))
            .setContentText(context.getString(R.string.notif_update_ok_text_fmt, signatureCount))
            .setContentIntent(contentIntent())
            .setAutoCancel(true)
            .build()
        notify(ID_UPDATE_OK, notification)
    }

    fun notifyUpdateFailure(message: String) {
        val notification = NotificationCompat.Builder(context, CHANNEL_UPDATES)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notif_update_fail_title))
            .setContentText(context.getString(R.string.notif_update_fail_text_fmt, message))
            .setContentIntent(contentIntent())
            .setAutoCancel(true)
            .build()
        notify(ID_UPDATE_FAIL, notification)
    }

    // ---- v1.4.2: notificación persistente de estado -------------------------

    /** Con la opción activa, TODO el progreso (escaneo/descarga) se muestra en la notificación fija. */
    @Volatile var persistentMode: Boolean = false

    /** Último estado conocido de protecciones y detecciones pendientes (lo publica StatusService). */
    @Volatile var statusPending: Int = 0

    /** v1.4.2: hasta cuando la notificacion fija muestra "Base de datos actualizada". */
    @Volatile var statusUpdateDoneUntil: Long = 0L

    /** v1.4.2: firmas cargadas que se muestran tras una actualizacion manual. */
    @Volatile var statusUpdateDoneText: String = ""
    @Volatile var statusRealtime: Boolean = true
    @Volatile var statusUrl: Boolean = false
    @Volatile var statusFirewall: Boolean = false

    /**
     * Primer plano de un servicio VPN (cortafuegos / filtro URL / túnel compartido).
     * Con la notificación persistente activa usa la notificación única; si no, la suya.
     */
    /**
     * v1.4.6: cuando la notificacion fija esta activa, TODOS los servicios que
     * pasan a primer plano publican la MISMA notificacion de estado. Antes cada
     * uno construia un objeto nuevo con el mismo id, y eso republica la tarjeta
     * (Android la muestra desplegada si la cortina esta abierta). Ahora, si el
     * contenido no ha cambiado, se reutiliza exactamente el mismo objeto.
     */
    fun foregroundFor(service: android.app.Service, ownId: Int, own: Notification) {
        if (!persistentMode) {
            // v1.4.7: cada servicio vuelve a su notificacion propia
            statusOwner = null
            statusOwnerNotification = null
            service.startForeground(ownId, own)
            return
        }
        val toPost = statusForegroundNotification()
        val owner = service.javaClass.name
        // v1.4.7: si este servicio ya tiene en primer plano EXACTAMENTE esta
        // notificacion, no se vuelve a llamar. Cada republicacion con la
        // cortina abierta hace que Android la muestre desplegada.
        if (statusOwner == owner && statusOwnerNotification === toPost) return
        service.startForeground(ID_STATUS, toPost)
        statusOwner = owner
        statusOwnerNotification = toPost
        // v1.4.7: si el servicio venia publicando la suya (la del cortafuegos),
        // se retira: en la cortina tiene que quedar UNA sola tarjeta.
        if (ownId != ID_STATUS) runCatching {
            NotificationManagerCompat.from(context).cancel(ownId)
        }
    }

    /**
     * v1.4.7: notificacion de estado para startForeground. Devuelve el MISMO
     * objeto mientras el contenido no cambie, para que republicarla no la
     * despliegue.
     */
    fun statusForegroundNotification(): Notification {
        val built = statusNotification()
        val reuse = pendingStatusSignature == lastStatusSignature && lastStatusNotification != null
        return if (reuse) {
            lastStatusNotification!!
        } else {
            lastStatusSignature = pendingStatusSignature
            lastStatusNotification = built
            built
        }
    }

    /** Al parar un servicio que compartía el ID, Android puede retirar la notificación: se repinta. */
    fun refreshStatusSoon() {
        if (!persistentMode) return
        val h = android.os.Handler(android.os.Looper.getMainLooper())
        h.postDelayed({ refreshStatus() }, 600)
        h.postDelayed({ refreshStatus() }, 2500)
    }

    fun scanForegroundId(): Int = if (persistentMode) ID_STATUS else ID_SCAN_PROGRESS
    fun updateForegroundId(): Int = if (persistentMode) ID_STATUS else ID_UPDATE_PROGRESS

    /** v1.4.6: firma del ultimo contenido publicado (para no repetir avisos). */
    @Volatile private var lastStatusSignature: String = ""
    @Volatile private var pendingStatusSignature: String = ""
    /** v1.4.6: la MISMA notificacion se reutiliza si el contenido no cambia. */
    @Volatile private var lastStatusNotification: Notification? = null
    /** v1.4.7: servicio que tiene ahora mismo la notificacion de estado en primer plano. */
    @Volatile private var statusOwner: String? = null
    /** v1.4.7: objeto que el sistema esta mostrando con el id de estado. */
    @Volatile private var statusOwnerNotification: Notification? = null

    /**
     * Reconstruye y publica la notificación fija con el estado actual.
     *
     * v1.4.6: si el contenido no ha cambiado NO se vuelve a publicar. Cada
     * republicación con la cortina abierta hace que Android muestre la
     * notificación desplegada, y al abrir la app se republicaba siempre (dos
     * veces, a los 600 ms y a los 2,5 s), asi que se desplegaba sola.
     */
    fun refreshStatus() {
        if (!persistentMode) return
        runCatching {
            val built = statusNotification()
            if (pendingStatusSignature != lastStatusSignature) {
                lastStatusSignature = pendingStatusSignature
                lastStatusNotification = built
                statusOwnerNotification = built
                notify(ID_STATUS, built)
            }
        }
    }

    @Volatile var statusFrame: Int = 0

    /** Icono pequeño según el estado: radar (escaneo) y/o círculo giratorio (descarga).
     *  alert: 2 = amenaza pendiente (insignia rellena con "!"), 1 = sin protección
     *  (insignia de anillo con "!"), 0 = normal. La alerta tiene prioridad sobre la
     *  animación: con alerta el icono queda fijo. */
    private fun statusIconRes(scanning: Boolean, updating: Boolean, alert: Int = 0): Int {
        if (alert == 2) return R.drawable.ic_st_alert_threat
        if (alert == 3) return R.drawable.ic_st_alert_off
        if (alert == 1) return R.drawable.ic_st_alert_warn
        // v1.4.8: icono quieto (antes giraba con statusFrame)
        val f = 0
        val s = if (scanning) 1 + (f % 3) else 0
        val u = if (updating) 1 + (f % 4) else 0
        return STATUS_ICONS[s][u]
    }

    fun statusNotification(): Notification {
        val scan = com.antiv.app.engine.ScanSession.ui.value
        val upd = com.antiv.app.engine.UpdateSession.ui.value
        val attention = statusPending > 0
        // v1.4.2: sin amenazas pero con TODAS las protecciones apagadas = "Sin protección"
        val unprotected = !attention && !statusRealtime && !statusUrl && !statusFirewall
        // v1.4.2: alguna proteccion apagada pero no todas = "Proteccion parcial"
        val partial = !attention && !unprotected &&
            (!statusRealtime || !statusUrl || !statusFirewall)
        // v1.4.2: el estado va SOLO en el escudo y en el color; el titulo va
        // limpio, sin emoticonos delante.
        val title = context.getString(
            if (attention) R.string.home_status_attention
            else if (unprotected) R.string.home_status_unprotected
            else if (partial) R.string.home_status_partial
            else R.string.home_status_protected
        )
        val subtitle = context.getString(
            if (attention) R.string.home_status_subtitle_attention
            else if (unprotected) R.string.home_status_subtitle_unprotected
            else if (partial) R.string.home_status_subtitle_partial
            else R.string.home_status_subtitle_protected,
            statusPending
        )
        // v1.4.2: punto de color delante del titulo (el icono de la cabecera lo
        // pone Android y no se puede cambiar por estado)
        val stateDot = when {
            attention || unprotected -> "\uD83D\uDD34 "   // rojo
            partial -> "\uD83D\uDFE0 "                    // naranja
            else -> "\uD83D\uDFE2 "                       // verde
        }
        // v1.4.2: color y escudo del estado, los mismos de la tarjeta de Inicio
        val stateColor = if (attention || unprotected) COLOR_OFF
        else if (partial) COLOR_PARTIAL else COLOR_OK
        val stateIcon = if (attention || unprotected) R.drawable.ic_state_off
        else if (partial) R.drawable.ic_state_partial else R.drawable.ic_state_ok
        // v1.4.2: la notificacion fija hace tambien de aviso de actualizacion
        // (ya no se publica una notificacion aparte de "Bases de datos").
        val showingDone = statusUpdateDoneUntil > System.currentTimeMillis()
        // v1.4.2: si escaneo y actualizacion coinciden, el titulo es el estado y
        // cada tarea va en su linea (antes el titulo saltaba a "Actualizando"
        // y escondia el escaneo).
        val bothTasks = scan.running && upd.running
        // Solo actualizando (sin escaneo a la vez): la notificación muestra
        // únicamente la fila inferior de progreso. Antes el mismo texto salía
        // como título, como subtítulo con el % y otra vez en esa fila, con la
        // lista de protecciones en medio.
        val updateOnly = StatusNotificationLayout.showOnlyUpdateLine(
            scanRunning = scan.running,
            updateRunning = upd.running,
            updatePaused = upd.paused
        )
        val shownTitle: String
        val shownSubtitle: String
        if (bothTasks) {
            shownTitle = stateDot + title
            shownSubtitle = subtitle
        } else if (upd.running) {
            shownTitle = context.getString(R.string.status_update_db_title)
            shownSubtitle = if (upd.overallPercent >= 0) {
                context.getString(R.string.status_update_db_pct_fmt, upd.overallPercent)
            } else {
                context.getString(R.string.status_updating)
            }
        } else if (upd.paused) {
            shownTitle = context.getString(R.string.status_update_db_paused)
            shownSubtitle = if (upd.overallPercent >= 0) {
                context.getString(R.string.status_update_db_pct_fmt, upd.overallPercent)
            } else {
                context.getString(R.string.status_updating)
            }
        } else if (showingDone) {
            shownTitle = "\u2139\ufe0f " + context.getString(R.string.status_update_db_done_title)
            shownSubtitle = context.getString(R.string.notif_update_ok_text_fmt, statusUpdateDoneText)
        } else {
            shownTitle = stateDot + title
            shownSubtitle = subtitle
        }
        fun mark(on: Boolean) = if (on) "✅" else "❌"
        val rt = context.getString(R.string.status_realtime)
        val ur = context.getString(R.string.status_url)
        val fw = context.getString(R.string.status_firewall)
        // v1.3.43: contraída con el estado DELANTE de cada nombre y los
        // separadores justos ("✅ Tiempo real·❌ URL·✅ Cortafuegos"): así el
        // estado del cortafuegos se ve sin desplegar y la línea entra entera
        val flags = "${mark(statusRealtime)} $rt·${mark(statusUrl)} $ur·${mark(statusFirewall)} $fw"
        // Desplegada: una protección por línea
        val flagsLines = "${mark(statusRealtime)} $rt\n${mark(statusUrl)} $ur\n${mark(statusFirewall)} $fw"

        val lines = ArrayList<String>()
        lines += subtitle
        var scanLine: String? = null
        if (scan.running) {
            scanLine = "🔍 " + run {
                // v1.4.2: "apps" solo si el contador es de apps; si mezcla
                // archivos (completo/root), "elementos"
                val items = scan.countsMixed
                if (scan.paused) {
                    if (scan.total > 0) context.getString(
                        if (items) R.string.notif_scan_paused_total_items_fmt
                        else R.string.notif_scan_paused_total_fmt,
                        scan.done.toString(), scan.total.toString()
                    ) else context.getString(
                        if (items) R.string.notif_scan_paused_items_fmt
                        else R.string.notif_scan_paused_fmt, scan.done
                    )
                } else {
                    if (scan.total > 0) context.getString(
                        if (items) R.string.notif_scan_text_total_items_fmt
                        else R.string.notif_scan_text_total_fmt, scan.done, scan.total
                    ) else context.getString(
                        if (items) R.string.notif_scan_text_items_fmt
                        else R.string.notif_scan_text_fmt, scan.done
                    )
                }
            }
            lines += scanLine
        }
        var updLine: String? = null
        if (upd.running || upd.paused) {
            updLine = (if (upd.paused) "⏸️ " else "🔄 ") + if (upd.overallPercent >= 0) {
                context.getString(R.string.status_update_db_pct_fmt, upd.overallPercent)
            } else {
                context.getString(R.string.status_updating)
            }
            lines += updLine
        }
        lines += flagsLines
        if (updateOnly) {
            lines.clear()
            updLine?.let { lines += it }
        }

        // v1.4.2: el icono es SIEMPRE visible (la opción de ocultarlo se
        // eliminó: Android no permite quitar el icono de un FGS y el
        // transparente dejaba un hueco en la barra)
        val builder = NotificationCompat.Builder(context, CHANNEL_STATUS)
            .setSmallIcon(
                statusIconRes(
                    scan.running, upd.running,
                    if (attention) 2 else if (unprotected) 3 else if (partial) 1 else 0
                )
            )
            // v1.4.2: el escudo del estado va a la IZQUIERDA (dentro del diseno
            // propio), no como icono grande a la derecha, que quedaba pegado al
            // desplegable. La fila sigue tenida con el color del estado.
            .setColor(stateColor)
            .setColorized(true)
            // Sin diseño propio (o si falla), tampoco se triplica: sin título
            // y solo la línea de actualización como texto.
            .setContentTitle(if (updateOnly) "" else shownTitle)
            .setContentText(if (updateOnly) updLine else scanLine ?: updLine ?: flags)
            .setStyle(NotificationCompat.BigTextStyle().bigText(lines.joinToString("\n")))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            // v1.4.2: lo más arriba posible (Android decide el orden final)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setSortKey("0")
            .setSilent(true)
            .setContentIntent(contentIntent())
            // v1.4.2: si el sistema permite deslizarla (Android 13+ y algunas
            // capas), se republica al instante vía StatusRepostReceiver
            .setDeleteIntent(
                PendingIntent.getBroadcast(
                    context, 1003,
                    Intent(context, com.antiv.app.service.StatusRepostReceiver::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
        // Una sola barra con el progreso COMBINADO: media de los % de las tareas activas
        // (escaneo y/o descarga). Si ninguna tiene dato, barra indeterminada.
        val parts = ArrayList<Int>()
        if (scan.running && scan.total > 0) {
            parts += ((scan.done.coerceIn(0, scan.total) * 100L) / scan.total).toInt()
        }
        if (upd.running && upd.overallPercent >= 0) parts += upd.overallPercent
        // v1.4.6: fuera del runCatching para poder firmarlo abajo
        val total = if (parts.isNotEmpty()) parts.average().toInt().coerceIn(0, 100) else -1
        // v1.4.2: diseno propio siempre (barras por tarea). OJO: la cabecera de
        // la notificacion (icono de la app + nombre) la dibuja el sistema y no se
        // puede sustituir; por eso el diseno NO lleva escudo propio: saldrian dos.
        runCatching {
                val big = android.widget.RemoteViews(context.packageName, R.layout.notif_status_big)
                big.setTextViewText(R.id.st_title, shownTitle)
                big.setTextViewText(R.id.st_subtitle, shownSubtitle)
                big.setTextViewText(R.id.st_flags, flagsLines)
                val headerVisibility =
                    if (updateOnly) android.view.View.GONE else android.view.View.VISIBLE
                big.setViewVisibility(R.id.st_title, headerVisibility)
                big.setViewVisibility(R.id.st_subtitle, headerVisibility)
                big.setViewVisibility(R.id.st_flags, headerVisibility)
                if (scan.running) {
                    big.setViewVisibility(R.id.st_scan_row, android.view.View.VISIBLE)
                    big.setTextViewText(R.id.st_scan_text, scanLine ?: "")
                    if (scan.total > 0) {
                        big.setProgressBar(R.id.st_scan_bar, 100, ((scan.done.coerceIn(0, scan.total) * 100L) / scan.total).toInt(), false)
                    } else big.setProgressBar(R.id.st_scan_bar, 100, 0, true)
                } else big.setViewVisibility(R.id.st_scan_row, android.view.View.GONE)
                if (upd.running || updateOnly) {
                    big.setViewVisibility(R.id.st_upd_row, android.view.View.VISIBLE)
                    big.setTextViewText(R.id.st_upd_text, updLine ?: "")
                    if (upd.overallPercent >= 0) big.setProgressBar(R.id.st_upd_bar, 100, upd.overallPercent, false)
                    else big.setProgressBar(R.id.st_upd_bar, 100, 0, upd.running)
                } else big.setViewVisibility(R.id.st_upd_row, android.view.View.GONE)
                // v1.4.2: la barra TOTAL solo tiene sentido con DOS tareas a la vez
                big.setViewVisibility(
                    R.id.st_total_row,
                    if (scan.running && upd.running) android.view.View.VISIBLE else android.view.View.GONE
                )
                big.setTextViewText(
                    R.id.st_total_text,
                    if (total >= 0) context.getString(R.string.status_total_fmt, total)
                    else context.getString(R.string.status_total)
                )
                if (total >= 0) big.setProgressBar(R.id.st_total_bar, 100, total, false)
                else big.setProgressBar(R.id.st_total_bar, 100, 0, true)
                // Contraída: diseño propio con la barra TOTAL. No se usa setProgress: la barra
                // estándar de Android se dibuja también bajo el diseño propio desplegado y
                // salía duplicada.
                val small = android.widget.RemoteViews(context.packageName, R.layout.notif_status_small)
                small.setTextViewText(R.id.ss_title, shownTitle)
                small.setViewVisibility(
                    R.id.ss_title,
                    if (updateOnly) android.view.View.GONE else android.view.View.VISIBLE
                )
                small.setTextViewText(
                    R.id.ss_text,
                    if (updateOnly) updLine ?: "" else scanLine ?: updLine ?: flags
                )
                // v1.4.6: la barra solo si hay una tarea en marcha. Antes se
                // ponia en modo indeterminado cuando no habia nada, y quedaba
                // una barra de "cargando" que no terminaba nunca.
                if (!scan.running && !upd.running && !updateOnly) {
                    small.setViewVisibility(R.id.ss_bar, android.view.View.GONE)
                } else {
                    small.setViewVisibility(R.id.ss_bar, android.view.View.VISIBLE)
                    if (total >= 0) small.setProgressBar(R.id.ss_bar, 100, total, false)
                    else if (updateOnly && upd.overallPercent >= 0) {
                        small.setProgressBar(R.id.ss_bar, 100, upd.overallPercent, false)
                    } else small.setProgressBar(R.id.ss_bar, 100, 0, !updateOnly || upd.running)
                }
                builder.setCustomContentView(small)
                builder.setCustomBigContentView(big)
        }
        if (bothTasks) {
            // v1.4.2: dos tareas a la vez. Cada accion dice de que es, y el
            // Detener final para las dos (Android solo muestra tres).
            builder.addAction(
                0,
                context.getString(
                    if (scan.paused) R.string.status_act_resume_scan else R.string.status_act_pause_scan
                ),
                pauseScanIntent(scan.paused)
            )
            builder.addAction(
                0,
                context.getString(
                    if (upd.paused) R.string.status_act_resume_update else R.string.status_act_pause_update
                ),
                updatePauseIntent(upd.paused)
            )
            builder.addAction(
                0,
                context.getString(R.string.status_act_stop_all),
                PendingIntent.getBroadcast(
                    context, 1006,
                    Intent(context, com.antiv.app.work.StopAllReceiver::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
        } else if (scan.running) {
            builder.addAction(0, context.getString(R.string.status_stop_scan), stopScanIntent())
            builder.addAction(
                0,
                context.getString(if (scan.paused) R.string.status_resume_scan else R.string.status_pause_scan),
                pauseScanIntent(scan.paused)
            )
        }
        if (!bothTasks && (upd.running || upd.paused)) {
            // v1.4.2: mismas acciones que el escaneo: pausar/seguir y detener
            builder.addAction(
                0,
                context.getString(if (upd.paused) R.string.status_resume_scan else R.string.status_pause_scan),
                updatePauseIntent(upd.paused)
            )
            builder.addAction(
                0,
                context.getString(R.string.status_stop_update),
                PendingIntent.getBroadcast(
                    context, 1002,
                    Intent(context, UpdateCancelReceiver::class.java),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
        }
        // v1.4.6: firma de lo que se ve. Incluye el fotograma de la animacion
        // solo cuando hay una tarea en marcha, para que el icono siga girando.
        pendingStatusSignature = buildString {
            append(shownTitle).append('|').append(scanLine ?: updLine ?: flags)
            append('|').append(total).append('|').append(stateColor)
            append('|').append(scan.running).append('|').append(upd.running)
            append('|').append(updateOnly).append('|').append(updLine)
            // v1.4.8: fuera el fotograma. Republicar cada segundo para animar el
            // icono desplegaba la tarjeta sola mientras habia un escaneo o una
            // descarga; el usuario prefiere el icono quieto.
        }
        return builder.build()
    }

    private fun contentIntent(): PendingIntent = PendingIntent.getActivity(
        context,
        0,
        Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    private fun notify(id: Int, notification: Notification) {
        val manager = NotificationManagerCompat.from(context)
        if (!manager.areNotificationsEnabled()) return
        try {
            manager.notify(id, notification)
        } catch (_: SecurityException) {
            // POST_NOTIFICATIONS denegado: sin notificaciones, el escaneo continúa
        }
    }

    companion object {
        private val STATUS_ICONS = arrayOf(
            arrayOf(R.drawable.ic_notification, R.drawable.ic_st_0_1, R.drawable.ic_st_0_2, R.drawable.ic_st_0_3, R.drawable.ic_st_0_4),
            arrayOf(R.drawable.ic_st_1_0, R.drawable.ic_st_1_1, R.drawable.ic_st_1_2, R.drawable.ic_st_1_3, R.drawable.ic_st_1_4),
            arrayOf(R.drawable.ic_st_2_0, R.drawable.ic_st_2_1, R.drawable.ic_st_2_2, R.drawable.ic_st_2_3, R.drawable.ic_st_2_4),
            arrayOf(R.drawable.ic_st_3_0, R.drawable.ic_st_3_1, R.drawable.ic_st_3_2, R.drawable.ic_st_3_3, R.drawable.ic_st_3_4)
        )
        /** v1.4.2: colores del estado (los mismos de la tarjeta de Inicio). */
        private const val COLOR_OK = 0xFF1F7A4D.toInt()
        private const val COLOR_PARTIAL = 0xFF8A5A00.toInt()
        private const val COLOR_OFF = 0xFF8C2B2B.toInt()

        /** v1.4.2: cuanto tiempo se queda "Base de datos actualizada" en la notificacion fija. */
        private const val UPDATE_DONE_MS = 8000L
        const val CHANNEL_SCANS = "antiv_scans"
        const val CHANNEL_DETECTIONS = "antiv_detections"
        const val CHANNEL_UPDATES = "antiv_updates"
        const val CHANNEL_STATUS = "antiv_status_v2"
        const val CHANNEL_STATUS_QUIET = "antiv_status_quiet"
        const val ID_STATUS = 15

        const val ID_SCAN_PROGRESS = 10
        const val ID_DETECTIONS = 11
        const val ID_RISK_BASE = 200
        const val ID_UPDATE_OK = 12
        const val ID_UPDATE_FAIL = 13
        const val ID_UPDATE_PROGRESS = 14
    }
}
