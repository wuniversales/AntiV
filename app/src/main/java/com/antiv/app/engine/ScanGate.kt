package com.antiv.app.engine

import java.util.concurrent.atomic.AtomicBoolean

/**
 * v1.4.1: exclusión mutua de escaneos largos: o corre el COMPLETO o corre el
 * RÁPIDO programado, nunca dos a la vez (programado, "al cargar" y manual).
 */
object ScanGate {
    private val busy = AtomicBoolean(false)
    fun tryAcquire(): Boolean = busy.compareAndSet(false, true)
    fun release() { busy.set(false) }
}
