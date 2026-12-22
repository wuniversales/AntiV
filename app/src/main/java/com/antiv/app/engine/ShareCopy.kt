package com.antiv.app.engine

import java.io.File
import java.io.InputStream
import java.io.OutputStream

/**
 * RONDA 3: copia de archivos compartidos con topes. Antes «Compartir con
 * AntiV» copiaba en el hilo principal, sin límite de número ni tamaño:
 * un ACTION_SEND_MULTIPLE enorme (o un proveedor lento) dejaba la
 * actividad en ANR y podía llenar la caché.
 */
object ShareCopy {
    const val MAX_FILES = 20
    const val MAX_FILE_BYTES = 512L * 1024 * 1024
    const val MAX_TOTAL_BYTES = 1024L * 1024 * 1024

    /**
     * Copia [input] a [dest] abortando si supera [maxBytes]; devuelve los
     * bytes copiados o -1 si se pasó del tope (el parcial se borra).
     */
    fun copyLimited(input: InputStream, dest: File, maxBytes: Long): Long {
        var total = 0L
        val buffer = ByteArray(64 * 1024)
        dest.outputStream().use { output: OutputStream ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > maxBytes) {
                    output.flush()
                    dest.delete()
                    return -1
                }
                output.write(buffer, 0, read)
            }
        }
        return total
    }

    /** Lee como mucho [maxBytes]+1: el llamante detecta el exceso sin
     *  cargar un archivo gigante en memoria (importar copia, ronda 3). */
    fun readLimited(input: InputStream, maxBytes: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (out.size() <= maxBytes) {
            val read = input.read(buffer, 0, minOf(buffer.size, maxBytes + 1 - out.size()))
            if (read < 0) break
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }
}
