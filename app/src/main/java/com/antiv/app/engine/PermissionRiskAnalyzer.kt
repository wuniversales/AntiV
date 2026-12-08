package com.antiv.app.engine

/**
 * Riesgo por permisos (v1.4.0). NO es una detección de virus: solo resume
 * permisos sensibles que la app solicita. Las apps del sistema no se evalúan.
 * Los motivos son nombres de recurso de cadena (risk_r_*).
 */
object PermissionRiskAnalyzer {
    private fun has(p: Set<String>, vararg names: String) = names.any { "android.permission.$it" in p }

    fun assess(target: AppTarget): PermissionRisk? {
        if (target.isSystem) return null
        val p = target.requestedPermissions.toSet()
        if (p.isEmpty()) return null
        val sms = has(p, "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH")
        val acc = has(p, "BIND_ACCESSIBILITY_SERVICE")
        val overlay = has(p, "SYSTEM_ALERT_WINDOW")
        val install = has(p, "REQUEST_INSTALL_PACKAGES", "INSTALL_PACKAGES")
        val admin = has(p, "BIND_DEVICE_ADMIN")
        val allFiles = has(p, "MANAGE_EXTERNAL_STORAGE")
        val bgLoc = has(p, "ACCESS_BACKGROUND_LOCATION")
        val calls = has(p, "READ_CALL_LOG", "CALL_PHONE", "PROCESS_OUTGOING_CALLS", "ANSWER_PHONE_CALLS")
        val micCam = has(p, "RECORD_AUDIO") && has(p, "CAMERA")
        val reasons = ArrayList<String>()
        if (sms) reasons += "risk_r_sms"
        if (acc) reasons += "risk_r_accessibility"
        if (overlay) reasons += "risk_r_overlay"
        if (install) reasons += "risk_r_install"
        if (admin) reasons += "risk_r_admin"
        if (allFiles) reasons += "risk_r_allfiles"
        if (bgLoc) reasons += "risk_r_bgloc"
        if (calls) reasons += "risk_r_calls"
        if (micCam) reasons += "risk_r_mic_cam"
        if (reasons.isEmpty()) return null
        // Combinaciones típicas de malware bancario/espía → ALTO
        val dangerousCombo = (sms && (acc || overlay || install)) || (acc && overlay) ||
            (acc && install) || admin && (sms || acc)
        val level = when {
            dangerousCombo || reasons.size >= 4 -> PermissionRisk.Level.HIGH
            reasons.size >= 2 || acc || sms || admin -> PermissionRisk.Level.MEDIUM
            else -> PermissionRisk.Level.LOW
        }
        return PermissionRisk(level, reasons.take(3))
    }
}
