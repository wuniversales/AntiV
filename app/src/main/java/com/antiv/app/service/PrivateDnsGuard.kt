package com.antiv.app.service

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.engine.RootRunner
import com.antiv.app.engine.ShizukuRunner

/**
 * v1.4.1: DNS privado de Android (Ajustes > Red > DNS privado).
 *
 * Con DNS privado activo, Android cifra las consultas (DoT, puerto 853) y se
 * salta el filtro de AntiV. Leer los ajustes NO necesita permisos
 * (Settings.Global es legible); cambiarlos exige WRITE_SECURE_SETTINGS, que
 * solo se obtiene con root, Shizuku o `adb shell pm grant`.
 *
 * Mientras la protección está activa y el usuario lo permite, se pone el DNS
 * privado en "off" y se guarda el valor original en disco (SharedPreferences)
 * para restaurarlo al apagar la protección, y también si el proceso muere
 * (AntiVApp.onCreate comprueba la marca pendiente).
 */
object PrivateDnsGuard {
    private const val PREFS = "antiv_private_dns"
    private const val K_AUTO = "auto_adjust"
    private const val K_PENDING = "pending"
    private const val K_MODE = "orig_mode"
    private const val K_SPEC = "orig_spec"

    data class State(val mode: String, val host: String)

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    // v1.4.1: ya no es una opción — apagado, el filtro no funcionaría. Se
    // ajusta SIEMPRE en segundo plano (se restaura al apagar la protección).
    fun autoAdjust(ctx: Context): Boolean = true
    fun setAutoAdjust(ctx: Context, v: Boolean) { /* sin efecto: siempre activo */ }

    /** Ajuste VIVO del sistema (sin permisos). mode: off / opportunistic / hostname. */
    fun live(ctx: Context): State = runCatching {
        State(
            Settings.Global.getString(ctx.contentResolver, "private_dns_mode").orEmpty(),
            Settings.Global.getString(ctx.contentResolver, "private_dns_specifier").orEmpty()
        )
    }.getOrDefault(State("", ""))

    /** Ajuste del USUARIO: el guardado si AntiV lo cambió, si no el vivo. */
    fun userSetting(ctx: Context): State {
        val p = prefs(ctx)
        return if (p.getBoolean(K_PENDING, false)) {
            State(p.getString(K_MODE, "").orEmpty(), p.getString(K_SPEC, "").orEmpty())
        } else live(ctx)
    }

    /** Host DoT del DNS privado del usuario (modo hostname), o null. */
    fun userHost(ctx: Context): String? =
        userSetting(ctx).takeIf { it.mode == "hostname" && it.host.isNotBlank() }?.host

    /** ¿El DNS privado hace que el DNS se salte el filtro AHORA? (aviso). */
    fun bypassesFilter(ctx: Context): Boolean {
        val m = live(ctx).mode
        return m == "hostname"
    }

    fun hasSecureSettingsPermission(ctx: Context): Boolean =
        ctx.checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS") == PackageManager.PERMISSION_GRANTED

    private fun write(ctx: Context, mode: String, spec: String?, viaRoot: Boolean): Boolean {
        // 1) permiso directo (concedido por adb)
        if (hasSecureSettingsPermission(ctx)) {
            val ok = runCatching {
                Settings.Global.putString(ctx.contentResolver, "private_dns_mode", mode)
                if (spec != null) Settings.Global.putString(ctx.contentResolver, "private_dns_specifier", spec)
                true
            }.getOrDefault(false)
            if (ok && live(ctx).mode == mode) return true
        }
        // 2) shell privilegiado (root o Shizuku; Dhizuku no sirve: no es shell)
        // Dhizuku no sirve: no ejecuta como shell ni expone ese ajuste global
        val runner = when {
            PrivilegedAvailability.shizukuGranted() -> ShizukuRunner()
            viaRoot -> RootRunner()
            else -> return false
        }
        val cmd = buildString {
            append("settings put global private_dns_mode ").append(mode)
            if (spec != null) append(" && settings put global private_dns_specifier '").append(spec.replace("'", "")).append("'")
        }
        runCatching { runner.runCommand(cmd) }
        return live(ctx).mode == mode
    }

    /** Pone el DNS privado en "off" (guardando el original). true = aplicado. */
    fun applyOff(ctx: Context, viaRoot: Boolean): Boolean {
        val cur = live(ctx)
        if (cur.mode == "off") return true
        val p = prefs(ctx)
        if (!p.getBoolean(K_PENDING, false)) {
            // commit() síncrono: la marca debe estar en disco ANTES de cambiar el ajuste
            p.edit().putBoolean(K_PENDING, true).putString(K_MODE, cur.mode).putString(K_SPEC, cur.host).commit()
        }
        val ok = write(ctx, "off", null, viaRoot)
        if (!ok) p.edit().putBoolean(K_PENDING, false).apply()
        return ok
    }

    /** Restaura el valor original, si AntiV lo había cambiado. */
    fun restore(ctx: Context, viaRoot: Boolean = true) {
        val p = prefs(ctx)
        if (!p.getBoolean(K_PENDING, false)) return
        val mode = p.getString(K_MODE, "").orEmpty().ifBlank { "opportunistic" }
        val spec = p.getString(K_SPEC, "").orEmpty()
        val ok = write(ctx, mode, if (mode == "hostname" && spec.isNotBlank()) spec else null, viaRoot)
        // Si no se pudo restaurar se conserva la marca para reintentar al abrir la app
        if (ok) p.edit().putBoolean(K_PENDING, false).apply()
    }

    fun hasPending(ctx: Context): Boolean = prefs(ctx).getBoolean(K_PENDING, false)

    /** Abre el ajuste de DNS privado (en Android TV puede no existir: cae a Ajustes). */
    fun openSettingsIntents(): List<Intent> = listOf(
        Intent("android.settings.PRIVATE_DNS_SETTINGS"),
        Intent(Settings.ACTION_WIRELESS_SETTINGS),
        Intent(Settings.ACTION_SETTINGS)
    ).map { it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK) }
}
