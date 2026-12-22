package com.antiv.app.notifications

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.core.app.NotificationManagerCompat
import com.antiv.app.R
import com.antiv.app.ServiceLocator
import kotlinx.coroutines.runBlocking
import java.io.File

/**
 * v1.2.7: receiver de los BOTONES de la notificación de detecciones.
 *
 *  - "Eliminar archivo(s)": borra del almacenamiento los archivos detectados
 *    que NO son apps instaladas y los marca como borrados en el historial.
 *  - "Eliminar aplicación(es)": Android no permite desinstalar en silencio
 *    sin Shizuku/Dhizuku, así que abre el diálogo de desinstalación del
 *    sistema para cada paquete (confirmación del usuario, una a una).
 *  - "Añadir a la lista blanca": marca cada hash como confiado (mismo efecto
 *    que la acción de la pantalla de resultados; las detecciones futuras del
 *    mismo hash se omiten).
 *
 * En los tres casos cancela la notificación para que no queden acciones
 * obsoletas. La mezcla de apps y archivos solo ofrece la lista blanca (la
 * eliminación mixta es ambigua), igual que pide el informe.
 */
class DetectionActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val pending = goAsync()
        Thread {
            try {
                when (intent.action) {
                    ACTION_DELETE_FILES -> deleteFiles(context, intent)
                    ACTION_DELETE_PACKAGES -> requestUninstall(context, intent)
                    ACTION_WHITELIST -> whitelist(context, intent)
                }
            } finally {
                pending.finish()
            }
        }.start()
    }

    /** Borra los archivos detectados (rutas reales del almacenamiento). */
    private fun deleteFiles(context: Context, intent: Intent) {
        val files = intent.getStringArrayListExtra(EXTRA_FILES).orEmpty()
        val hashes = intent.getStringArrayListExtra(EXTRA_HASHES).orEmpty()
        var deleted = 0
        files.forEachIndexed { index, path ->
            val ok = runCatching { File(path).delete() }.getOrDefault(false)
            if (ok) {
                deleted++
                hashes.getOrNull(index)?.takeIf { it.isNotBlank() }?.let { sha ->
                    runBlocking { ServiceLocator.historyRepository.markShaDeleted(sha) }
                }
            }
        }
        if (deleted > 0 || files.isNotEmpty()) {
            val res = context.resources
            val msg = res.getQuantityString(R.plurals.notif_deleted_files, deleted, deleted)
            val text = if (deleted == files.size) {
                msg
            } else {
                msg + " · " + context.getString(R.string.notif_delete_failed_fmt, files.size - deleted)
            }
            toast(context, text)
        }
        cancelDetections(context)
    }

    /** Abre el diálogo de desinstalación del sistema para cada app detectada. */
    private fun requestUninstall(context: Context, intent: Intent) {
        val packages = intent.getStringArrayListExtra(EXTRA_PACKAGES).orEmpty()
        packages.forEach { pkg ->
            runCatching {
                context.startActivity(
                    Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }
        }
        if (packages.isNotEmpty()) {
            toast(context, context.getString(R.string.notif_uninstall_hint))
        }
        cancelDetections(context)
    }

    /** Añade cada hash detectado a la lista blanca (como la UI de resultados). */
    private fun whitelist(context: Context, intent: Intent) {
        val hashes = intent.getStringArrayListExtra(EXTRA_HASHES).orEmpty()
        val labels = intent.getStringArrayListExtra(EXTRA_LABELS).orEmpty()
        var trusted = 0
        hashes.forEachIndexed { index, sha ->
            if (sha.isNotBlank()) {
                runBlocking {
                    ServiceLocator.historyRepository.trust(sha, labels.getOrNull(index).orEmpty())
                    ServiceLocator.historyRepository.markShaTrusted(sha)
                }
                trusted++
            }
        }
        if (trusted > 0) {
            toast(context, context.resources.getQuantityString(R.plurals.notif_whitelisted, trusted, trusted))
        }
        cancelDetections(context)
    }

    /** RONDA 2: Toast desde hilo sin Looper lanzaba excepción y la
     *  notificación nunca se cancelaba. Siempre en el hilo principal. */
    private fun toast(context: Context, text: String) {
        Handler(Looper.getMainLooper()).post {
            runCatching { Toast.makeText(context, text, Toast.LENGTH_LONG).show() }
        }
    }

    private fun cancelDetections(context: Context) {
        runCatching {
            NotificationManagerCompat.from(context).cancel(Notifier.ID_DETECTIONS)
        }
    }

    companion object {
        const val ACTION_DELETE_FILES = "com.antiv.app.action.DELETE_DETECTED_FILES"
        const val ACTION_DELETE_PACKAGES = "com.antiv.app.action.DELETE_DETECTED_PACKAGES"
        const val ACTION_WHITELIST = "com.antiv.app.action.WHITELIST_DETECTED"

        const val EXTRA_FILES = "files"
        const val EXTRA_PACKAGES = "packages"
        const val EXTRA_HASHES = "hashes"
        const val EXTRA_LABELS = "labels"
    }
}
