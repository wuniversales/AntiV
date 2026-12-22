package com.antiv.app.engine

/**
 * Validación defensiva de valores que acaban interpolados en órdenes de
 * shell privilegiada (root/Shizuku/Dhizuku). Los nombres de paquete reales
 * los impone Android ([a-zA-Z0-9._] con segmentos que empiezan por letra),
 * pero una regla importada de una copia de seguridad o un dato corrupto no
 * debe poder convertirse en inyección de comandos con privilegios.
 */
object ShellSafety {

    private val PACKAGE_NAME = Regex(
        "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$"
    )

    /** true si [pkg] tiene forma de nombre de paquete Android válido. */
    fun isValidPackageName(pkg: String): Boolean =
        pkg.length in 3..255 && PACKAGE_NAME.matches(pkg)
}
