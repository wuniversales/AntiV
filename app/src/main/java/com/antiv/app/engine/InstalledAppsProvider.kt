package com.antiv.app.engine

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

/** Enumera las apps instaladas y construye los objetivos de escaneo. */
object InstalledAppsProvider {

    fun installedApps(context: Context): List<AppTarget> {
        val pm = context.packageManager
        val self = context.packageName
        val flags = PackageManager.GET_META_DATA or PackageManager.GET_PERMISSIONS
        val infos = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(flags)
        }
        return infos.mapNotNull { info ->
            val app = info.applicationInfo ?: return@mapNotNull null
            if (info.packageName == self) return@mapNotNull null
            val paths = buildList {
                app.sourceDir?.let(::add)
                app.splitSourceDirs?.let { addAll(it) }
            }.filter { it.isNotBlank() }
            if (paths.isEmpty()) return@mapNotNull null
            val label = try {
                app.loadLabel(pm).toString()
            } catch (_: Exception) {
                info.packageName
            }
            AppTarget(
                packageName = info.packageName,
                label = label.ifBlank { info.packageName },
                apkPaths = paths,
                isSystem = isSystemApp(app.flags),
                requestedPermissions = info.requestedPermissions?.toList().orEmpty()
            )
        }.sortedBy { it.label.lowercase() }
    }

    private fun isSystemApp(flags: Int): Boolean =
        flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0 &&
            flags and android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP == 0

    /** Objetivo de una app concreta (protección en tiempo real). */
    fun targetFor(context: Context, packageName: String): AppTarget? {
        if (packageName == context.packageName) return null
        return try {
            val pm = context.packageManager
            val info = pm.getPackageInfo(packageName, PackageManager.GET_META_DATA or PackageManager.GET_PERMISSIONS)
            val app = info.applicationInfo ?: return null
            val paths = buildList {
                app.sourceDir?.let(::add)
                app.splitSourceDirs?.let { addAll(it) }
            }.filter { it.isNotBlank() }
            if (paths.isEmpty()) return null
            val label = try {
                app.loadLabel(pm).toString()
            } catch (_: Exception) {
                packageName
            }
            AppTarget(
                packageName, label.ifBlank { packageName }, paths,
                isSystem = isSystemApp(app.flags),
                requestedPermissions = info.requestedPermissions?.toList().orEmpty()
            )
        } catch (_: Exception) {
            null
        }
    }
}
