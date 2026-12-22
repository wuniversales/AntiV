package com.antiv.app.data.settings

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import com.antiv.app.data.firewall.FirewallRepository

private val Context.antivDataStore by preferencesDataStore(name = "antiv_settings")

/** Resultado de importar una copia: nº de ajustes y si el archivo traía el cortafuegos/filtro de URL ACTIVADOS. */
data class BackupImportResult(val count: Int, val firewallWasOn: Boolean, val urlFilterWasOn: Boolean,
    /** La copia traía el bloqueo de app activado pero este dispositivo no tiene bloqueo de pantalla: queda desactivado. */
    val lockSkipped: Boolean = false,
    /** Bloqueo de app activado en la copia y posible aquí: la UI pregunta Sí/No. */
    val lockWasOn: Boolean = false)

/** Tema de la aplicación. */
enum class ThemeMode { SYSTEM, LIGHT, DARK }

/** Idioma de la interfaz (null = idioma del sistema). */
enum class LanguageOption(val code: String?) {
    SYSTEM(null), ENGLISH("en"), SPANISH("es"), FRENCH("fr"), GERMAN("de"), PORTUGUESE("pt");

    companion object {
        fun fromCode(code: String?): LanguageOption = entries.firstOrNull { it.code == code } ?: SYSTEM
    }
}

/** Opciones de una base extra, las mismas que ClamAV: activar,
 *  frecuencia, solo Wi-Fi y solo cargando. Desactivada por defecto. */
data class ExtraDbSettings(
    val enabled: Boolean = false,
    val intervalHours: Int = 24,
    val wifiOnly: Boolean = false,
    val chargingOnly: Boolean = false
)

/**
 * Ajustes de AntiV, persistidos en DataStore.
 *
 * Valores por defecto:
 *  - Protección en tiempo real: activada.
 *  - Escaneo programado: sin días seleccionados (el usuario elige días y hora).
 *  - Actualización de bases: cada 3 h (v1.1.0), solo con el dispositivo cargando (por defecto ACTIVA).
 *  - Bloqueo de app: desactivado (por defecto).
 */
data class AppSettings(
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val language: LanguageOption = LanguageOption.SYSTEM,
    val realtimeEnabled: Boolean = true,
    val scheduledScanDays: Set<Int> = setOf(1), // DayOfWeek.value: 1=lunes … 7=domingo
    val scheduledScanHour: Int = 9,
    val scheduledScanMinute: Int = 0,
    val scheduledScanOnlyCharging: Boolean = false,
    val autoScanEnabled: Boolean = false, // interruptor maestro del escaneo programado
    val scanOnBoot: Boolean = false,
    // FIX v1.1.21: arranque automático del antivirus al iniciar el sistema
    val bootStart: Boolean = true,
    // v1.4.2: notificación persistente de estado (protecciones + escaneo/actualización)
    val persistentNotification: Boolean = true,
    val clamavEnabled: Boolean = true,
    // FIX v1.1.16: por defecto la actualización automática corre CADA 24 HORAS
    // y ya no exige estar cargando (3, 6, 12, 24, 72, 168 y 0 = solo manual)
    val dbUpdateIntervalHours: Int = 24,
    val dbUpdateOnlyCharging: Boolean = false,
    // FIX v1.1.14: actualizaciones automáticas solo en Wi-Fi (apagado por defecto)
    val dbUpdateOnlyWifi: Boolean = false,
    val customDbUrl: String = "",
    /** Compartir bases originales firmadas entre dispositivos por LAN (opt-in). */
    val lanShareEnabled: Boolean = false,
    val echapDb: ExtraDbSettings = ExtraDbSettings(),
    val amnestyDb: ExtraDbSettings = ExtraDbSettings(),
    val irepairDb: ExtraDbSettings = ExtraDbSettings(),
    val esetDb: ExtraDbSettings = ExtraDbSettings(),
    val koodousEnabled: Boolean = false,
    val koodousToken: String = "",
    val virusTotalEnabled: Boolean = false,
    val virusTotalApiKey: String = "",
    // v1.4.0: más motores en la nube, modo de escaneo y protección en tiempo real
    val metaDefenderEnabled: Boolean = false,
    val metaDefenderKey: String = "",
    val kasperskyEnabled: Boolean = false,
    val kasperskyKey: String = "",
    val malwareBazaarEnabled: Boolean = false,
    val malwareBazaarKey: String = "",
    val safeBrowsingEnabled: Boolean = false,
    val safeBrowsingKey: String = "",
    // v1.4.1: motores sin clave API (NordVPN solo hash, ON por defecto; el
    // resto sube el archivo completo, OFF por defecto)
    val nordVpnEnabled: Boolean = true,
    val jottiEnabled: Boolean = false,
    val drWebEnabled: Boolean = false,
    val clamAvOnlineEnabled: Boolean = false,
    val securezzEnabled: Boolean = false,
    val securezzEmail: String = "",
    val securezzPass: String = "",
    /** "both" (por defecto) | "offline" | "online" */
    val scanMode: String = "both",
    /**
     * Subir el archivo completo si ningún motor tiene el hash.
     * Opt-in: APAGADO por defecto (privacidad). Solo se sube si el usuario
     * lo activa expresamente en Ajustes, tras el aviso de qué se envía y a
     * qué motores. Quien ya lo tuviera activado a mano conserva su elección
     * (el valor guardado en DataStore manda sobre este defecto).
     */
    val uploadFullFile: Boolean = false,
    /** Consulta en línea al instalar/actualizar una app (tiempo real) */
    val realtimeOnlineCheck: Boolean = true,
    /** Vigilar la carpeta Descargas en busca de APK nuevos */
    val downloadWatch: Boolean = true,
    /** Aviso de riesgo por permisos (separado de "virus") */
    val permissionRiskEnabled: Boolean = false, // v1.4.1: apagado por defecto, el usuario lo activa
    val appLockEnabled: Boolean = false,
    /** "task" (al cerrar desde recientes), "1", "5", "15" (minutos) o "always". */
    val appLockMode: String = "task",
    // Estado del último intento de actualización (contador de reintento en UI)
    val lastUpdateError: String = "",
    val updateRetryAt: Long = 0,
    // "Escanear al cargar el dispositivo"
    val scanOnCharge: Boolean = false,
    val lastChargeScanAt: Long = 0,
    // Protección activa de URL (VPN local o shell privilegiado)
    val urlFilterEnabled: Boolean = false,
    // v1.2.6: "auto" (Automático) es el modo por defecto de la protección de
    // URLs: iptables por root si está disponible, si no VPN local
    val urlFilterMode: String = "auto",
    val urlFilterPorn: Boolean = false,
    val urlFilterCustomUrls: Set<String> = emptySet(),
    val urlFilterWhitelist: Set<String> = emptySet(),
    // FIX v1.1.14: lista negra — dominios que SIEMPRE se bloquean
    val urlFilterBlacklist: Set<String> = emptySet(),
    val urlFilterDomainsCount: Long = 0,
    val urlFilterLastUpdate: Long = 0,
    val urlFilterBaseUpdate: Long = 0,
    val urlFilterPornUpdate: Long = 0,
    /** v1.4.1: "light" (OISD small / nsfw-small, como antes) o "strict" (big / nsfw). */
    val urlFilterAdsLevel: String = "light",
    val urlFilterPornLevel: String = "light",
    // FIX v1.2.0: "Bloquear anuncios" pasa a ser un filtro INDEPENDIENTE
    // (antes era el interruptor maestro y al apagarlo moría todo el filtrado
    // aunque la pornografía estuviera encendida)
    val urlFilterAds: Boolean = true,
    // FIX v1.2.0: endpoint DoH personalizado del upstream cifrado
    val urlDohEndpoint: String = "",
    // v1.2.7: tipo del upstream DNS cifrado — "doh" (HTTPS, RFC 8484) o
    // "dot" (TLS directo al host:puerto, RFC 7766)
    val urlDnsServerType: String = "system",
    val urlDotEndpoint: String = "",
    // Cortafuegos (v1.2.0): reglas por app persistidas codificadas
    // v1.2.1: el método de bloqueo por defecto pasa a ser "auto" (Automático)
    val firewallEnabled: Boolean = false,
    val firewallMode: String = "auto",
    // v1.4.1: técnica concreta (ajustes avanzados): auto | iptables | connmgr | npm
    val firewallTechnique: String = "auto",
    val firewallPolicy: String = "allow",
    val firewallScreenOff: Boolean = false,
    val firewallLan: Boolean = false,
    /** v1.4.2: OFF (defecto) = LAN bloqueada para TODAS las apps; ON = chip "Red local" por app */
    val firewallLanPick: Boolean = false,
    /** v1.4.0: control de entrantes LAN por app («Servidor»), solo iptables */
    val firewallServerControl: Boolean = false,
    // v1.3.44: compartir datos (punto de acceso) — encendido por defecto
    val firewallTether: Boolean = true,
    /** v1.3.37: ON (defecto) = fila+filtro «Acceso Bluetooth» en el Cortafuegos */
    val firewallBtPick: Boolean = false,
    /** v1.3.37: ON (defecto) = fila+filtro «Ubicación» en el Cortafuegos */
    val firewallLocPick: Boolean = false,
    val firewallRules: Set<String> = emptySet(),
    // v1.2.3: retención del historial (0 = ilimitado en ambos)
    val historyMaxEntries: Int = 0,
    val historyExpiryDays: Int = 0
)

class SettingsRepository(private val context: Context) {

    private val migrationScope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO
    )

    init {
        // Migra el idioma al espejo de SharedPreferences (una vez)
        migrationScope.launch {
            runCatching {
                val tag = settings.first().language.code ?: ""
                context.getSharedPreferences("antiv_state", Context.MODE_PRIVATE)
                    .edit().putString("language_tag", tag).apply()
            }
        }
    }

    // ===== Copia de seguridad (v1.4.1) ===================================
    /** Clave exportable: nombre, tipo (string/boolean/int/long/stringSet) y si es secreta. */
    private class BackupKey(val name: String, val kind: String, val secret: Boolean)

    // Se excluyen estados efímeros y los interruptores que ARRANCAN servicios
    // (firewall_enabled, url_filter_enabled) y el bloqueo de app (este último se
    // activa solo si hay bloqueo de pantalla): importar no
    // debe activar nada sin que el usuario lo haga.
    private val backupKeys = listOf(
        BackupKey("theme_mode", "string", false),
        BackupKey("app_lock_mode", "string", false),
        BackupKey("language", "string", false),
        BackupKey("realtime_enabled", "boolean", false),
        BackupKey("scheduled_scan_days", "stringSet", false),
        BackupKey("scheduled_scan_hour", "int", false),
        BackupKey("scheduled_scan_minute", "int", false),
        BackupKey("scheduled_scan_charging_only", "boolean", false),
        BackupKey("auto_scan_enabled", "boolean", false),
        BackupKey("scan_on_boot", "boolean", false),
        BackupKey("boot_start", "boolean", false),
        BackupKey("persistent_notification", "boolean", false),
        BackupKey("scan_on_charge_enabled", "boolean", false),
        BackupKey("url_filter_mode", "string", false),
        BackupKey("url_filter_porn", "boolean", false),
        BackupKey("url_filter_custom_urls", "stringSet", false),
        BackupKey("url_filter_whitelist", "stringSet", false),
        BackupKey("url_filter_blacklist", "stringSet", false),
        BackupKey("url_filter_ads", "boolean", false),
        BackupKey("url_filter_ads_level", "string", false),
        BackupKey("url_filter_porn_level", "string", false),
        BackupKey("url_doh_endpoint", "string", false),
        BackupKey("url_dns_server_type", "string", false),
        BackupKey("url_dot_endpoint", "string", false),
        BackupKey("firewall_mode", "string", false),
        BackupKey("firewall_technique", "string", false),
        BackupKey("firewall_policy", "string", false),
        BackupKey("firewall_screen_off", "boolean", false),
        BackupKey("firewall_lan", "boolean", false),
        BackupKey("firewall_lan_pick", "boolean", false),
        BackupKey("firewall_server_control", "boolean", false),
        BackupKey("firewall_tether", "boolean", false),
        BackupKey("firewall_bt_pick", "boolean", false),
        BackupKey("firewall_loc_pick", "boolean", false),
        BackupKey("firewall_rules", "stringSet", false),
        BackupKey("history_max_entries", "int", false),
        BackupKey("history_expiry_days", "int", false),
        BackupKey("clamav_enabled", "boolean", false),
        BackupKey("db_update_interval_hours", "int", false),
        BackupKey("db_update_charging_only", "boolean", false),
        BackupKey("db_update_wifi_only", "boolean", false),
        BackupKey("custom_db_url", "string", false),
        BackupKey("extra_echap_enabled", "boolean", false),
        BackupKey("extra_echap_interval_hours", "int", false),
        BackupKey("extra_echap_wifi_only", "boolean", false),
        BackupKey("extra_echap_charging_only", "boolean", false),
        BackupKey("extra_amnesty_enabled", "boolean", false),
        BackupKey("extra_amnesty_interval_hours", "int", false),
        BackupKey("extra_amnesty_wifi_only", "boolean", false),
        BackupKey("extra_amnesty_charging_only", "boolean", false),
        BackupKey("extra_irepair_enabled", "boolean", false),
        BackupKey("extra_irepair_interval_hours", "int", false),
        BackupKey("extra_irepair_wifi_only", "boolean", false),
        BackupKey("extra_irepair_charging_only", "boolean", false),
        BackupKey("extra_eset_enabled", "boolean", false),
        BackupKey("extra_eset_interval_hours", "int", false),
        BackupKey("extra_eset_wifi_only", "boolean", false),
        BackupKey("extra_eset_charging_only", "boolean", false),
        BackupKey("koodous_enabled", "boolean", false),
        BackupKey("koodous_token", "string", true),
        BackupKey("virustotal_enabled", "boolean", false),
        BackupKey("virustotal_api_key", "string", true),
        BackupKey("metadefender_enabled", "boolean", false),
        BackupKey("metadefender_key", "string", true),
        BackupKey("kaspersky_enabled", "boolean", false),
        BackupKey("kaspersky_key", "string", true),
        BackupKey("malwarebazaar_enabled", "boolean", false),
        BackupKey("malwarebazaar_key", "string", true),
        BackupKey("safebrowsing_key", "string", true),
        BackupKey("safebrowsing_enabled", "boolean", false),
        // RONDA 2: faltaban los motores sin clave; NordVPN viene ON por
        // defecto y al restaurar volvía a enviar hashes sin avisar
        BackupKey("nordvpn_enabled", "boolean", false),
        BackupKey("jotti_enabled", "boolean", false),
        BackupKey("drweb_enabled", "boolean", false),
        BackupKey("clamavonline_enabled", "boolean", false),
        BackupKey("securezz_enabled", "boolean", false),
        BackupKey("securezz_email", "string", true),
        BackupKey("securezz_pass", "string", true),
        BackupKey("scan_mode", "string", false),
        BackupKey("upload_full_file", "boolean", false),
        BackupKey("realtime_online_check", "boolean", false),
        BackupKey("download_watch", "boolean", false),
        BackupKey("permission_risk", "boolean", false),
    )

    private fun backupDefault(k: BackupKey): Any = when (k.name) {
        "realtime_enabled", "boot_start", "persistent_notification",
        "url_filter_ads", "firewall_tether", "clamav_enabled",
        "nordvpn_enabled", "realtime_online_check", "download_watch" -> true
        "theme_mode", "language" -> "SYSTEM"
        "app_lock_mode" -> "task"
        "scan_mode" -> "both"
        "url_filter_mode", "firewall_mode", "firewall_technique" -> "auto"
        "url_filter_ads_level", "url_filter_porn_level" -> "light"
        "url_dns_server_type" -> "system"
        "firewall_policy" -> "allow"
        "scheduled_scan_hour" -> 9
        "db_update_interval_hours", "extra_echap_interval_hours",
        "extra_amnesty_interval_hours", "extra_irepair_interval_hours",
        "extra_eset_interval_hours" -> 24
        "scheduled_scan_days" -> org.json.JSONArray(listOf("1"))
        else -> when (k.kind) {
            "boolean" -> false
            "int" -> 0
            "long" -> 0L
            "stringSet" -> org.json.JSONArray()
            else -> ""
        }
    }

    /** JSON con todos los ajustes exportables; las claves API van EN CLARO (se cifra el archivo después). */
    suspend fun exportBackupJson(): String {
        val prefs = context.antivDataStore.data.first()
        val values = org.json.JSONObject()
        for (k in backupKeys) {
            val v: Any? = when (k.kind) {
                "string" -> prefs[stringPreferencesKey(k.name)]
                    ?.let { if (k.secret) SecretBox.decrypt(it) else it }
                "boolean" -> prefs[booleanPreferencesKey(k.name)]
                "int" -> prefs[intPreferencesKey(k.name)]
                "long" -> prefs[longPreferencesKey(k.name)]
                "stringSet" -> prefs[stringSetPreferencesKey(k.name)]
                    ?.let { org.json.JSONArray(it.toList()) }
                else -> null
            }
            // RONDA 2: exportar el valor EFECTIVO (con defecto si la clave
            // no existe). Antes importar era fusionar: un upload_full_file
            // activado en destino sobrevivía a una copia con el defecto off.
            values.put(k.name, v ?: backupDefault(k))
        }
        return org.json.JSONObject()
            .put("app", "AntiV")
            .put("schema", 1)
            .put(
                "flags",
                org.json.JSONObject()
                    .put("firewall", prefs[Keys.firewallEnabled] ?: false)
                    .put("urlFilter", prefs[Keys.urlFilterEnabled] ?: false)
                    .put("appLock", prefs[Keys.appLock] ?: false)
            )
            .put("values", values)
            .toString()
    }

    /** Aplica un JSON de copia (NO activa servicios: devuelve si venían activados). Lanza si el formato no es válido. */
    suspend fun importBackupJson(json: String): BackupImportResult {
        val root = org.json.JSONObject(json)
        if (root.optString("app") != "AntiV") throw IllegalArgumentException("not-antiv")
        val schema = root.optInt("schema", 0)
        if (schema < 1) throw IllegalArgumentException("bad-schema")
        if (schema > 1) throw IllegalArgumentException("newer-schema")
        val values = root.getJSONObject("values")
        var count = 0
        context.antivDataStore.edit { prefs ->
            for (k in backupKeys) {
                if (!values.has(k.name)) continue
                runCatching {
                    when (k.kind) {
                        "string" -> {
                            val raw = values.getString(k.name)
                            prefs[stringPreferencesKey(k.name)] =
                                if (k.secret) SecretBox.encrypt(raw) else raw
                        }
                        "boolean" -> prefs[booleanPreferencesKey(k.name)] = values.getBoolean(k.name)
                        "int" -> prefs[intPreferencesKey(k.name)] = when (k.name) {
                            "scheduled_scan_hour" -> values.getInt(k.name).coerceIn(0, 23)
                            "scheduled_scan_minute" -> values.getInt(k.name).coerceIn(0, 59)
                            "db_update_interval_hours" ->
                                values.getInt(k.name).takeIf { it in setOf(0, 3, 6, 12, 24, 72, 168) } ?: 24
                            else -> values.getInt(k.name).coerceAtLeast(0)
                        }
                        "long" -> prefs[longPreferencesKey(k.name)] = values.getLong(k.name)
                        "stringSet" -> {
                            val a = values.getJSONArray(k.name)
                            prefs[stringSetPreferencesKey(k.name)] =
                                (0 until a.length()).map { a.getString(it) }.toSet()
                        }
                    }
                    count++
                }
            }
        }
        val flags = root.optJSONObject("flags")
        // Bloqueo de app: NO se activa solo; la UI pregunta Sí/No si el
        // dispositivo tiene bloqueo de pantalla. Si no lo tiene, queda
        // desactivado (lockSkipped) para no dejar al usuario fuera.
        var lockSkipped = false
        var lockWasOn = false
        if (flags?.optBoolean("appLock", false) == true) {
            if (com.antiv.app.security.DeviceCredential.isDeviceSecure(context)) lockWasOn = true
            else lockSkipped = true
        }
        return BackupImportResult(
            count,
            flags?.optBoolean("firewall", false) ?: false,
            flags?.optBoolean("urlFilter", false) ?: false,
            lockSkipped,
            lockWasOn
        )
    }

    private object Keys {
        val theme = stringPreferencesKey("theme_mode")
        val language = stringPreferencesKey("language")
        val realtime = booleanPreferencesKey("realtime_enabled")
        val scanDays = stringSetPreferencesKey("scheduled_scan_days")
        val scanHour = intPreferencesKey("scheduled_scan_hour")
        val scanMinute = intPreferencesKey("scheduled_scan_minute")
        val scanChargingOnly = booleanPreferencesKey("scheduled_scan_charging_only")
        val autoScan = booleanPreferencesKey("auto_scan_enabled")
        val scanOnBoot = booleanPreferencesKey("scan_on_boot")
        val bootStart = booleanPreferencesKey("boot_start")
        val persistentNotification = booleanPreferencesKey("persistent_notification")
        val scanOnCharge = booleanPreferencesKey("scan_on_charge_enabled")
        val lastChargeScanAt = longPreferencesKey("last_charge_scan_at")
        val lastUpdateError = stringPreferencesKey("last_update_error")
        val updateRetryAt = longPreferencesKey("update_retry_at")
        val urlFilterEnabled = booleanPreferencesKey("url_filter_enabled")
        val urlFilterMode = stringPreferencesKey("url_filter_mode")
        val urlFilterPorn = booleanPreferencesKey("url_filter_porn")
        val urlFilterCustomUrls = stringSetPreferencesKey("url_filter_custom_urls")
        val urlFilterWhitelist = stringSetPreferencesKey("url_filter_whitelist")
        val urlFilterBlacklist = stringSetPreferencesKey("url_filter_blacklist")
        val urlFilterDomainsCount = longPreferencesKey("url_filter_domains_count")
        val urlFilterLastUpdate = longPreferencesKey("url_filter_last_update")
        val urlFilterBaseUpdate = longPreferencesKey("url_filter_base_update")
        val urlFilterPornUpdate = longPreferencesKey("url_filter_porn_update")
        val urlFilterAdsLevel = stringPreferencesKey("url_filter_ads_level")
        val urlFilterPornLevel = stringPreferencesKey("url_filter_porn_level")
        val urlFilterAds = booleanPreferencesKey("url_filter_ads")
        val urlDohEndpoint = stringPreferencesKey("url_doh_endpoint")
        val urlDnsServerType = stringPreferencesKey("url_dns_server_type")
        val urlDotEndpoint = stringPreferencesKey("url_dot_endpoint")
        val firewallEnabled = booleanPreferencesKey("firewall_enabled")
        val firewallMode = stringPreferencesKey("firewall_mode")
        val firewallTechnique = stringPreferencesKey("firewall_technique")
        val firewallPolicy = stringPreferencesKey("firewall_policy")
        val firewallScreenOff = booleanPreferencesKey("firewall_screen_off")
        val firewallLan = booleanPreferencesKey("firewall_lan")
        val firewallLanPick = booleanPreferencesKey("firewall_lan_pick")
        val firewallLanMigrated = booleanPreferencesKey("firewall_lan_migrated")
        val firewallLanNotice = booleanPreferencesKey("firewall_lan_notice")
        val firewallServerControl = booleanPreferencesKey("firewall_server_control")
        val firewallTether = booleanPreferencesKey("firewall_tether")
        val firewallBtPick = booleanPreferencesKey("firewall_bt_pick")
        val firewallLocPick = booleanPreferencesKey("firewall_loc_pick")
        val firewallRules = stringSetPreferencesKey("firewall_rules")
        val historyMaxEntries = intPreferencesKey("history_max_entries")
        val historyExpiryDays = intPreferencesKey("history_expiry_days")
        val clamavEnabled = booleanPreferencesKey("clamav_enabled")
        val dbInterval = intPreferencesKey("db_update_interval_hours")
        val dbChargingOnly = booleanPreferencesKey("db_update_charging_only")
        val dbWifiOnly = booleanPreferencesKey("db_update_wifi_only")
        val customDbUrl = stringPreferencesKey("custom_db_url")
        val lanShareEnabled = booleanPreferencesKey("lan_share_enabled")
        fun extraEnabled(id: String) = booleanPreferencesKey("extra_${id}_enabled")
        fun extraInterval(id: String) = intPreferencesKey("extra_${id}_interval_hours")
        fun extraWifi(id: String) = booleanPreferencesKey("extra_${id}_wifi_only")
        fun extraCharging(id: String) = booleanPreferencesKey("extra_${id}_charging_only")
        val koodousEnabled = booleanPreferencesKey("koodous_enabled")
        val koodousToken = stringPreferencesKey("koodous_token")
        val vtEnabled = booleanPreferencesKey("virustotal_enabled")
        val vtKey = stringPreferencesKey("virustotal_api_key")
        val mdEnabled = booleanPreferencesKey("metadefender_enabled")
        val mdKey = stringPreferencesKey("metadefender_key")
        val kasEnabled = booleanPreferencesKey("kaspersky_enabled")
        val kasKey = stringPreferencesKey("kaspersky_key")
        val mbEnabled = booleanPreferencesKey("malwarebazaar_enabled")
        val mbKey = stringPreferencesKey("malwarebazaar_key")
        val sbKey = stringPreferencesKey("safebrowsing_key")
        val sbEnabled = booleanPreferencesKey("safebrowsing_enabled")
        val nordVpnEnabled = booleanPreferencesKey("nordvpn_enabled")
        val jottiEnabled = booleanPreferencesKey("jotti_enabled")
        val drWebEnabled = booleanPreferencesKey("drweb_enabled")
        val clamAvOnlineEnabled = booleanPreferencesKey("clamavonline_enabled")
        val securezzEnabled = booleanPreferencesKey("securezz_enabled")
        val securezzEmail = stringPreferencesKey("securezz_email")
        val securezzPass = stringPreferencesKey("securezz_pass")
        val scanMode = stringPreferencesKey("scan_mode")
        val uploadFull = booleanPreferencesKey("upload_full_file")
        val rtOnline = booleanPreferencesKey("realtime_online_check")
        val dlWatch = booleanPreferencesKey("download_watch")
        val permRisk = booleanPreferencesKey("permission_risk")
        val appLock = booleanPreferencesKey("app_lock_enabled")
        val appLockMode = stringPreferencesKey("app_lock_mode")
    }

    /**
     * FIX v1.1.2 "la app no abre": el flujo era una val que tocaba el delegado
     * de DataStore EN EL CONSTRUCTOR, y SettingsRepository se construye desde
     * AntiVApp.attachBaseContext(), donde `context.applicationContext` aún no
     * existe → NullPointerException al arrancar. Con `lazy` el delegado se
     * evalúa en la primera recolección (ya con el contexto completo).
     */
    val settings: Flow<AppSettings> by lazy {
        context.antivDataStore.data.map { prefs ->
        fun extraDb(id: String) = ExtraDbSettings(
            enabled = prefs[Keys.extraEnabled(id)] ?: false,
            intervalHours = prefs[Keys.extraInterval(id)] ?: 24,
            wifiOnly = prefs[Keys.extraWifi(id)] ?: false,
            chargingOnly = prefs[Keys.extraCharging(id)] ?: false
        )
        AppSettings(
            themeMode = prefs[Keys.theme]?.let { mode ->
                runCatching { ThemeMode.valueOf(mode) }.getOrNull()
            } ?: ThemeMode.SYSTEM,
            language = prefs[Keys.language]?.let { option ->
                runCatching { LanguageOption.valueOf(option) }.getOrNull()
            } ?: LanguageOption.SYSTEM,
            realtimeEnabled = prefs[Keys.realtime] ?: true,
            // Por defecto solo lunes; nunca vacío (un escaneo programado sin día no tiene sentido)
            scheduledScanDays = (prefs[Keys.scanDays] ?: setOf("1"))
                .mapNotNull { it.toIntOrNull() }.filter { it in 1..7 }.toSet()
                .ifEmpty { setOf(1) },
            scheduledScanHour = (prefs[Keys.scanHour] ?: 9).coerceIn(0, 23),
            scheduledScanMinute = (prefs[Keys.scanMinute] ?: 0).coerceIn(0, 59),
            scheduledScanOnlyCharging = prefs[Keys.scanChargingOnly] ?: false,
            autoScanEnabled = prefs[Keys.autoScan] ?: false,
            scanOnBoot = prefs[Keys.scanOnBoot] ?: false,
            bootStart = prefs[Keys.bootStart] ?: true,
            persistentNotification = prefs[Keys.persistentNotification] ?: true,
            scanOnCharge = prefs[Keys.scanOnCharge] ?: false,
            lastChargeScanAt = prefs[Keys.lastChargeScanAt] ?: 0L,
            clamavEnabled = prefs[Keys.clamavEnabled] ?: true,
            dbUpdateIntervalHours = prefs[Keys.dbInterval] ?: 24,
            dbUpdateOnlyCharging = prefs[Keys.dbChargingOnly] ?: false,
            dbUpdateOnlyWifi = prefs[Keys.dbWifiOnly] ?: false,
            customDbUrl = prefs[Keys.customDbUrl] ?: "",
            lanShareEnabled = prefs[Keys.lanShareEnabled] ?: false,
            echapDb = extraDb("echap"),
            amnestyDb = extraDb("amnesty"),
            irepairDb = extraDb("irepair"),
            esetDb = extraDb("eset"),
            koodousEnabled = prefs[Keys.koodousEnabled] ?: false,
            koodousToken = SecretBox.decrypt(prefs[Keys.koodousToken] ?: ""),
            virusTotalEnabled = prefs[Keys.vtEnabled] ?: false,
            virusTotalApiKey = SecretBox.decrypt(prefs[Keys.vtKey] ?: ""),
            metaDefenderEnabled = prefs[Keys.mdEnabled] ?: false,
            metaDefenderKey = SecretBox.decrypt(prefs[Keys.mdKey] ?: ""),
            kasperskyEnabled = prefs[Keys.kasEnabled] ?: false,
            kasperskyKey = SecretBox.decrypt(prefs[Keys.kasKey] ?: ""),
            malwareBazaarEnabled = prefs[Keys.mbEnabled] ?: false,
            malwareBazaarKey = SecretBox.decrypt(prefs[Keys.mbKey] ?: ""),
            safeBrowsingEnabled = prefs[Keys.sbEnabled] ?: false,
            safeBrowsingKey = SecretBox.decrypt(prefs[Keys.sbKey] ?: ""),
            nordVpnEnabled = prefs[Keys.nordVpnEnabled] ?: true,
            jottiEnabled = prefs[Keys.jottiEnabled] ?: false,
            drWebEnabled = prefs[Keys.drWebEnabled] ?: false,
            clamAvOnlineEnabled = prefs[Keys.clamAvOnlineEnabled] ?: false,
            securezzEnabled = prefs[Keys.securezzEnabled] ?: false,
            securezzEmail = SecretBox.decrypt(prefs[Keys.securezzEmail] ?: ""),
            securezzPass = SecretBox.decrypt(prefs[Keys.securezzPass] ?: ""),
            scanMode = prefs[Keys.scanMode] ?: "both",
            // Opt-in: sin valor guardado = apagado. Si el usuario lo activó
            // expresamente, la clave existe y su elección se respeta; quien
            // nunca lo tocó deja de subir archivos al actualizar.
            uploadFullFile = prefs[Keys.uploadFull] ?: false,
            realtimeOnlineCheck = prefs[Keys.rtOnline] ?: true,
            downloadWatch = prefs[Keys.dlWatch] ?: true,
            permissionRiskEnabled = prefs[Keys.permRisk] ?: false,
            appLockEnabled = prefs[Keys.appLock] ?: false,
            appLockMode = prefs[Keys.appLockMode] ?: "task",
            lastUpdateError = prefs[Keys.lastUpdateError] ?: "",
            updateRetryAt = prefs[Keys.updateRetryAt] ?: 0L,
            urlFilterEnabled = prefs[Keys.urlFilterEnabled] ?: false,
            urlFilterMode = prefs[Keys.urlFilterMode] ?: "auto",
            urlFilterPorn = prefs[Keys.urlFilterPorn] ?: false,
            urlFilterCustomUrls = prefs[Keys.urlFilterCustomUrls] ?: emptySet(),
            urlFilterWhitelist = prefs[Keys.urlFilterWhitelist] ?: emptySet(),
            urlFilterBlacklist = prefs[Keys.urlFilterBlacklist] ?: emptySet(),
            urlFilterDomainsCount = prefs[Keys.urlFilterDomainsCount] ?: 0L,
            urlFilterLastUpdate = prefs[Keys.urlFilterLastUpdate] ?: 0L,
            urlFilterBaseUpdate = prefs[Keys.urlFilterBaseUpdate] ?: 0L,
            urlFilterPornUpdate = prefs[Keys.urlFilterPornUpdate] ?: 0L,
            urlFilterAdsLevel = prefs[Keys.urlFilterAdsLevel] ?: "light",
            urlFilterPornLevel = prefs[Keys.urlFilterPornLevel] ?: "light",
            urlFilterAds = prefs[Keys.urlFilterAds] ?: true,
            urlDohEndpoint = prefs[Keys.urlDohEndpoint] ?: "",
            urlDnsServerType = prefs[Keys.urlDnsServerType] ?: "system",
            urlDotEndpoint = prefs[Keys.urlDotEndpoint] ?: "",
            firewallEnabled = prefs[Keys.firewallEnabled] ?: false,
            // v1.4.1: migración — los antiguos modos "connmgr"/"npm" pasan a
            // "policy" (sin root, sin VPN) con esa técnica
            firewallMode = (prefs[Keys.firewallMode] ?: "auto").let {
                if (it == "connmgr" || it == "npm") "policy" else it
            },
            firewallTechnique = prefs[Keys.firewallTechnique]
                ?: (prefs[Keys.firewallMode]?.takeIf { it == "connmgr" || it == "npm" } ?: "auto"),
            // v1.3.2: la opción "Bloquear todo por defecto" (POLICY_BLOCK) se
            // eliminó de Ajustes; los usuarios que la tenían activada vuelven
            // a "permitir por defecto" y ninguna pantalla puede reactivarla
            firewallPolicy = prefs[Keys.firewallPolicy]
                ?.takeUnless { it == FirewallRepository.POLICY_BLOCK } ?: "allow",
            firewallScreenOff = prefs[Keys.firewallScreenOff] ?: false,
            firewallLan = prefs[Keys.firewallLan] ?: false,
            firewallLanPick = prefs[Keys.firewallLanPick] ?: false,
            firewallServerControl = prefs[Keys.firewallServerControl] ?: false,
            firewallTether = prefs[Keys.firewallTether] ?: true,
            firewallBtPick = prefs[Keys.firewallBtPick] ?: false,
            firewallLocPick = prefs[Keys.firewallLocPick] ?: false,
            firewallRules = prefs[Keys.firewallRules] ?: emptySet(),
            historyMaxEntries = prefs[Keys.historyMaxEntries] ?: 0,
            historyExpiryDays = prefs[Keys.historyExpiryDays] ?: 0
        )
        }
    }

    fun settingsBlocking(): AppSettings = runBlocking { settings.first() }

    /**
     * Etiqueta de idioma para LocaleHelper (null = seguir al sistema).
     * Lee primero el espejo en SharedPreferences (disponible también desde
     * attachBaseContext, sin DataStore ni applicationContext).
     */
    fun languageTagBlocking(): String? {
        val sp = context.getSharedPreferences("antiv_state", Context.MODE_PRIVATE)
        if (sp.contains("language_tag")) {
            return sp.getString("language_tag", "")?.ifBlank { null }
        }
        // Primera lectura tras instalar: intenta migrar del DataStore; en
        // attachBaseContext puede fallar (sin applicationContext) y entonces
        // se usa el idioma del sistema hasta que la migración rellene el espejo.
        return runCatching { settingsBlocking().language.code }.getOrNull()
    }

    suspend fun setThemeMode(mode: ThemeMode) = context.antivDataStore.edit { it[Keys.theme] = mode.name }
    suspend fun setLanguage(option: LanguageOption) {
        context.antivDataStore.edit { it[Keys.language] = option.name }
        // Espejo síncrono para attachBaseContext
        context.getSharedPreferences("antiv_state", Context.MODE_PRIVATE)
            .edit().putString("language_tag", option.code ?: "").apply()
    }
    suspend fun setRealtimeEnabled(enabled: Boolean) = context.antivDataStore.edit { it[Keys.realtime] = enabled }

    suspend fun setScheduledScanDays(days: Set<Int>) {
        // nunca se guarda un conjunto vacío
        val safe = days.filter { it in 1..7 }.toSet().ifEmpty { setOf(1) }
        context.antivDataStore.edit { it[Keys.scanDays] = safe.map(Int::toString).toSet() }
    }

    suspend fun setScheduledScanTime(hour: Int, minute: Int) = context.antivDataStore.edit {
        it[Keys.scanHour] = hour
        it[Keys.scanMinute] = minute
    }

    suspend fun setAutoScanEnabled(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.autoScan] = enabled }

    suspend fun setScanOnBoot(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.scanOnBoot] = enabled }

    suspend fun setPersistentNotification(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.persistentNotification] = enabled }

    suspend fun setBootStart(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.bootStart] = enabled }

    suspend fun setScanOnCharge(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.scanOnCharge] = enabled }

    suspend fun setLastChargeScanAt(timestampMs: Long) =
        context.antivDataStore.edit { it[Keys.lastChargeScanAt] = timestampMs }

    suspend fun setUrlFilterEnabled(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.urlFilterEnabled] = enabled }

    suspend fun setLanShareEnabled(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.lanShareEnabled] = enabled }

    suspend fun setExtraDb(id: String, value: ExtraDbSettings) =
        context.antivDataStore.edit {
            it[Keys.extraEnabled(id)] = value.enabled
            it[Keys.extraInterval(id)] = value.intervalHours
            it[Keys.extraWifi(id)] = value.wifiOnly
            it[Keys.extraCharging(id)] = value.chargingOnly
        }

    suspend fun setUrlFilterAdsLevel(level: String) =
        context.antivDataStore.edit { it[Keys.urlFilterAdsLevel] = level }

    suspend fun setUrlFilterPornLevel(level: String) =
        context.antivDataStore.edit { it[Keys.urlFilterPornLevel] = level }

    suspend fun setUrlFilterPorn(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.urlFilterPorn] = enabled }

    suspend fun setUrlFilterCustomUrls(urls: Set<String>) =
        context.antivDataStore.edit { it[Keys.urlFilterCustomUrls] = urls }

    /** Guarda el resultado de la última descarga de listas de filtros. */
    suspend fun setUrlFilterMeta(
        domainsCount: Long,
        lastUpdateMs: Long,
        baseUpdateMs: Long,
        pornUpdateMs: Long
    ) = context.antivDataStore.edit {
        it[Keys.urlFilterDomainsCount] = domainsCount
        it[Keys.urlFilterLastUpdate] = lastUpdateMs
        it[Keys.urlFilterBaseUpdate] = baseUpdateMs
        it[Keys.urlFilterPornUpdate] = pornUpdateMs
    }

    suspend fun setUrlFilterMode(mode: String) =
        context.antivDataStore.edit { it[Keys.urlFilterMode] = mode }

    /** FIX v1.2.0: interruptor independiente del filtro de anuncios. */
    suspend fun setUrlFilterAds(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.urlFilterAds] = enabled }

    /** FIX v1.2.0: endpoint DoH personalizado (vacío = automáticos). */
    suspend fun setUrlDohEndpoint(endpoint: String) =
        context.antivDataStore.edit { it[Keys.urlDohEndpoint] = endpoint.trim() }

    /** v1.2.7: tipo de servidor DNS ("doh" o "dot"). */
    suspend fun setUrlDnsServerType(type: String) =
        context.antivDataStore.edit {
            it[Keys.urlDnsServerType] = when (type) { "dot" -> "dot"; "system" -> "system"; else -> "doh" }
        }

    /** v1.2.7: servidor DoT personalizado, host o host:puerto (vacío = auto). */
    suspend fun setUrlDotEndpoint(endpoint: String) =
        context.antivDataStore.edit { it[Keys.urlDotEndpoint] = endpoint.trim() }

    // ===== Cortafuegos (v1.2.0) =========================================

    suspend fun setFirewallEnabled(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallEnabled] = enabled }

    suspend fun setFirewallMode(mode: String) =
        context.antivDataStore.edit { it[Keys.firewallMode] = mode }

    suspend fun setFirewallTechnique(technique: String) =
        context.antivDataStore.edit { it[Keys.firewallTechnique] = technique }

    suspend fun setFirewallPolicy(policy: String) =
        context.antivDataStore.edit { it[Keys.firewallPolicy] = policy }

    suspend fun setFirewallScreenOff(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallScreenOff] = enabled }

    suspend fun setFirewallLan(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallLan] = enabled }

    suspend fun setFirewallLanPick(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallLanPick] = enabled }

    suspend fun setFirewallBtPick(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallBtPick] = enabled }

    suspend fun setFirewallLocPick(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallLocPick] = enabled }

    /** v1.4.2: migra el viejo interruptor "Bloquear red local (LAN)" al nuevo modelo,
     *  donde la LAN queda bloqueada para todas las apps salvo las elegidas con el chip.
     *  Nunca cambia el comportamiento sin avisar: quien tenia el bloqueo apagado
     *  (LAN permitida) recibe un aviso una sola vez. */
    suspend fun migrateFirewallLanIfNeeded() {
        context.antivDataStore.edit { prefs ->
            if (prefs[Keys.firewallLanMigrated] == true) return@edit
            when (prefs[Keys.firewallLan]) {
                null -> prefs[Keys.firewallLan] = true
                false -> {
                    prefs[Keys.firewallLan] = true
                    prefs[Keys.firewallLanNotice] = true
                }
                else -> { /* ya bloqueada: mismo comportamiento, sin aviso */ }
            }
            prefs[Keys.firewallLanMigrated] = true
        }
    }

    /** true una sola vez si hay que mostrar el aviso de la migracion LAN */
    suspend fun consumeFirewallLanNotice(): Boolean {
        var show = false
        context.antivDataStore.edit { prefs ->
            show = prefs[Keys.firewallLanNotice] == true
            if (show) prefs[Keys.firewallLanNotice] = false
        }
        return show
    }


    /** Reglas por app (codificadas pkg|uid|wifi|mobile|etiqueta). */
    suspend fun setFirewallRules(rules: Set<String>) =
        context.antivDataStore.edit { it[Keys.firewallRules] = rules }

    suspend fun setUrlFilterWhitelist(domains: Set<String>) =
        context.antivDataStore.edit { it[Keys.urlFilterWhitelist] = domains }

    suspend fun setUrlFilterBlacklist(domains: Set<String>) =
        context.antivDataStore.edit { it[Keys.urlFilterBlacklist] = domains }

    /** Guarda (o limpia, con null) el estado del último fallo de actualización. */
    suspend fun setUpdateErrorState(message: String?, retryAtMs: Long) =
        context.antivDataStore.edit {
            if (message == null) {
                it.remove(Keys.lastUpdateError)
                it.remove(Keys.updateRetryAt)
            } else {
                it[Keys.lastUpdateError] = message
                it[Keys.updateRetryAt] = retryAtMs
            }
        }

    suspend fun setScheduledScanOnlyCharging(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.scanChargingOnly] = enabled }

    suspend fun setClamavEnabled(enabled: Boolean) = context.antivDataStore.edit { it[Keys.clamavEnabled] = enabled }

    suspend fun setDbUpdateIntervalHours(hours: Int) = context.antivDataStore.edit { it[Keys.dbInterval] = hours }

    suspend fun setDbUpdateOnlyCharging(enabled: Boolean) = context.antivDataStore.edit { it[Keys.dbChargingOnly] = enabled }

    suspend fun setDbUpdateOnlyWifi(enabled: Boolean) = context.antivDataStore.edit { it[Keys.dbWifiOnly] = enabled }

    suspend fun setCustomDbUrl(url: String) = context.antivDataStore.edit { it[Keys.customDbUrl] = url.trim() }

    suspend fun setKoodous(enabled: Boolean, token: String) = context.antivDataStore.edit {
        it[Keys.koodousEnabled] = enabled
        it[Keys.koodousToken] = SecretBox.encrypt(token.trim())
    }

    suspend fun setMetaDefender(enabled: Boolean, key: String) = context.antivDataStore.edit {
        it[Keys.mdEnabled] = enabled
        it[Keys.mdKey] = SecretBox.encrypt(key.trim())
    }

    suspend fun setKaspersky(enabled: Boolean, key: String) = context.antivDataStore.edit {
        it[Keys.kasEnabled] = enabled
        it[Keys.kasKey] = SecretBox.encrypt(key.trim())
    }

    suspend fun setMalwareBazaar(enabled: Boolean, key: String) = context.antivDataStore.edit {
        it[Keys.mbEnabled] = enabled
        it[Keys.mbKey] = SecretBox.encrypt(key.trim())
    }

    // v1.4.1: motores sin clave API
    suspend fun setNordVpn(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.nordVpnEnabled] = enabled }

    suspend fun setJotti(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.jottiEnabled] = enabled }

    suspend fun setDrWeb(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.drWebEnabled] = enabled }

    suspend fun setClamAvOnline(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.clamAvOnlineEnabled] = enabled }

    suspend fun setSecureZZ(enabled: Boolean) =
        context.antivDataStore.edit { it[Keys.securezzEnabled] = enabled }

    suspend fun setSecureZZLogin(email: String, pass: String) = context.antivDataStore.edit {
        it[Keys.securezzEmail] = SecretBox.encrypt(email.trim())
        it[Keys.securezzPass] = SecretBox.encrypt(pass)
    }

    suspend fun setSafeBrowsing(enabled: Boolean, key: String) = context.antivDataStore.edit {
        it[Keys.sbEnabled] = enabled
        it[Keys.sbKey] = SecretBox.encrypt(key.trim())
    }

    suspend fun setFirewallServerControl(on: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallServerControl] = on }

    suspend fun setFirewallTether(on: Boolean) =
        context.antivDataStore.edit { it[Keys.firewallTether] = on }

    suspend fun setScanMode(mode: String) = context.antivDataStore.edit { it[Keys.scanMode] = mode }
    suspend fun setUploadFullFile(on: Boolean) = context.antivDataStore.edit { it[Keys.uploadFull] = on }
    suspend fun setRealtimeOnlineCheck(on: Boolean) = context.antivDataStore.edit { it[Keys.rtOnline] = on }
    suspend fun setDownloadWatch(on: Boolean) = context.antivDataStore.edit { it[Keys.dlWatch] = on }
    suspend fun setPermissionRisk(on: Boolean) = context.antivDataStore.edit { it[Keys.permRisk] = on }

    suspend fun setVirusTotal(enabled: Boolean, apiKey: String) = context.antivDataStore.edit {
        it[Keys.vtEnabled] = enabled
        it[Keys.vtKey] = SecretBox.encrypt(apiKey.trim())
    }

    suspend fun setAppLockMode(mode: String) {
        context.getSharedPreferences("antiv_state", Context.MODE_PRIVATE)
            .edit().putString("app_lock_mode", mode).apply()
        context.antivDataStore.edit { it[Keys.appLockMode] = mode }
    }

    /** Lectura síncrona (espejo en SharedPreferences) para el gestor de bloqueo. */
    fun appLockModeBlocking(): String =
        context.getSharedPreferences("antiv_state", Context.MODE_PRIVATE)
            .getString("app_lock_mode", "task") ?: "task"

    suspend fun setAppLockEnabled(enabled: Boolean) = context.antivDataStore.edit { it[Keys.appLock] = enabled }

    /** v1.2.3: número máximo de sesiones de historial a conservar (0 = ilimitado). */
    suspend fun setHistoryMaxEntries(entries: Int) =
        context.antivDataStore.edit { it[Keys.historyMaxEntries] = entries }

    /** v1.2.3: caducidad del historial en días (0 = ilimitado). */
    suspend fun setHistoryExpiryDays(days: Int) =
        context.antivDataStore.edit { it[Keys.historyExpiryDays] = days }

    /** Configuración de los motores online opcionales para el escáner. */
    suspend fun onlineConfig(): com.antiv.app.engine.OnlineConfig {
        val c = settings.first()
        // v1.4.0: un servicio sin clave no se usa; con clave se usa
        return com.antiv.app.engine.OnlineConfig(
            koodousEnabled = c.koodousEnabled && c.koodousToken.isNotBlank(),
            koodousToken = c.koodousToken,
            virusTotalEnabled = c.virusTotalEnabled && c.virusTotalApiKey.isNotBlank(),
            virusTotalApiKey = c.virusTotalApiKey,
            metaDefenderEnabled = c.metaDefenderEnabled && c.metaDefenderKey.isNotBlank(),
            metaDefenderKey = c.metaDefenderKey,
            kasperskyEnabled = c.kasperskyEnabled && c.kasperskyKey.isNotBlank(),
            kasperskyKey = c.kasperskyKey,
            malwareBazaarEnabled = c.malwareBazaarEnabled && c.malwareBazaarKey.isNotBlank(),
            malwareBazaarKey = c.malwareBazaarKey,
            nordVpnEnabled = c.nordVpnEnabled,
            jottiEnabled = c.jottiEnabled,
            drWebEnabled = c.drWebEnabled,
            clamAvOnlineEnabled = c.clamAvOnlineEnabled,
            securezzEnabled = c.securezzEnabled,
            securezzEmail = c.securezzEmail,
            securezzPass = c.securezzPass,
            scanMode = c.scanMode,
            uploadFull = c.uploadFullFile,
            realtimeOnline = c.realtimeOnlineCheck
        )
    }
}
