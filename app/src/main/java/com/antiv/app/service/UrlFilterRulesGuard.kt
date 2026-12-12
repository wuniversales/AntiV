package com.antiv.app.service

import android.content.Context
import android.os.Process
import com.antiv.app.engine.PrivilegedAvailability
import com.antiv.app.engine.PrivilegedRunner
import com.antiv.app.engine.RootRunner

/**
 * v1.4.3: las reglas de iptables del filtro de URL, con marca en disco.
 *
 * PROBLEMA 1 (sin red al apagar): la regla que desvia TODO el DNS saliente al
 * resolutor propio solo se quitaba en el apagado limpio y solo si el servicio
 * seguia vivo recordandolo. Si el proceso moria, o el resolutor no arrancaba,
 * o quitar la regla fallaba, el telefono se quedaba sin DNS hasta reiniciar.
 * Ahora la marca vive en disco (se escribe ANTES de tocar nada y solo se borra
 * cuando se ha comprobado que la regla ya no esta), las copias duplicadas se
 * borran en bucle y al arrancar la app o el telefono se limpian los restos.
 *
 * PROBLEMA 2 (sin navegacion con el filtro puesto): la regla desviaba TAMBIEN
 * las consultas que el propio AntiV manda al DNS del sistema. El resolutor se
 * reenviaba las consultas a si mismo, se quedaba esperando una respuesta que
 * nunca llegaba (5 s por consulta, en un solo hilo) y el navegador acababa sin
 * resolver nada: «No hay conexion a Internet» y DNS_PROBE_POSSIBLE.
 * Ahora la regla va en una cadena propia (ANTIV_DNS) y EXCLUYE el uid de
 * AntiV, asi que sus consultas salen de verdad a la red.
 */
object UrlFilterRulesGuard {

    /** Puerto del resolutor local al que se redirige el DNS. */
    const val LOCAL_DNS_PORT = 5354

    private const val PREFS = "antiv_url_filter_rules"
    private const val K_PENDING = "pending"
    private const val CHAIN = "ANTIV_DNS"
    private const val COMMENT = "antiv_url_filter"
    private const val MARK = "ANTIV_URL_RULE"

    /** Las consultas de AntiV no se desvian: si no, se las manda a si mismo. */
    private fun ownerExclusion() = "-m owner ! --uid-owner ${Process.myUid()}"

    private fun newChainV4() = "iptables -w -t nat -N $CHAIN"
    private fun flushV4() = "iptables -w -t nat -F $CHAIN"
    private fun deleteChainV4() = "iptables -w -t nat -X $CHAIN"
    private fun fillV4() =
        "iptables -w -t nat -A $CHAIN -p udp --dport 53 ${ownerExclusion()} " +
            "-j REDIRECT --to-ports $LOCAL_DNS_PORT"
    private fun jumpCheckV4() = "iptables -w -t nat -C OUTPUT -j $CHAIN"
    private fun jumpAddV4() = "iptables -w -t nat -A OUTPUT -j $CHAIN"
    private fun jumpDelV4() = "iptables -w -t nat -D OUTPUT -j $CHAIN"

    private fun newChainV6() = "ip6tables -w -t nat -N $CHAIN"
    private fun flushV6() = "ip6tables -w -t nat -F $CHAIN"
    private fun deleteChainV6() = "ip6tables -w -t nat -X $CHAIN"
    private fun fillV6() =
        "ip6tables -w -t nat -A $CHAIN -p udp --dport 53 ${ownerExclusion()} " +
            "-j REDIRECT --to-ports $LOCAL_DNS_PORT"
    private fun jumpCheckV6() = "ip6tables -w -t nat -C OUTPUT -j $CHAIN"
    private fun jumpAddV6() = "ip6tables -w -t nat -A OUTPUT -j $CHAIN"
    private fun jumpDelV6() = "ip6tables -w -t nat -D OUTPUT -j $CHAIN"

    // Restos de versiones anteriores: regla suelta en OUTPUT con comentario
    // (v4 redirigia, v6 tiraba el DNS, que rompia la validacion de red).
    private const val OLD_V4_CHECK =
        "iptables -w -t nat -C OUTPUT -p udp --dport 53 -m comment --comment $COMMENT " +
            "-j REDIRECT --to-ports $LOCAL_DNS_PORT"
    private const val OLD_V4_DEL =
        "iptables -w -t nat -D OUTPUT -p udp --dport 53 -m comment --comment $COMMENT " +
            "-j REDIRECT --to-ports $LOCAL_DNS_PORT"
    private const val OLD_V6_CHECK =
        "ip6tables -w -t nat -C OUTPUT -p udp --dport 53 -m comment --comment $COMMENT -j DROP"
    private const val OLD_V6_DEL =
        "ip6tables -w -t nat -D OUTPUT -p udp --dport 53 -m comment --comment $COMMENT -j DROP"
    private const val OLD_V6_REDIR_CHECK =
        "ip6tables -w -t nat -C OUTPUT -p udp --dport 53 -m comment --comment $COMMENT " +
            "-j REDIRECT --to-ports $LOCAL_DNS_PORT"
    private const val OLD_V6_REDIR_DEL =
        "ip6tables -w -t nat -D OUTPUT -p udp --dport 53 -m comment --comment $COMMENT " +
            "-j REDIRECT --to-ports $LOCAL_DNS_PORT"

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** ¿Quedaron reglas por quitar de una sesion anterior? */
    fun isPending(ctx: Context): Boolean = prefs(ctx).getBoolean(K_PENDING, false)

    /** commit() sincrono: la marca tiene que estar en disco ANTES de tocar iptables. */
    private fun markPending(ctx: Context) {
        prefs(ctx).edit().putBoolean(K_PENDING, true).commit()
    }

    private fun clearPending(ctx: Context) {
        prefs(ctx).edit().putBoolean(K_PENDING, false).apply()
    }

    private fun has(runner: PrivilegedRunner, cmd: String): Boolean =
        runCatching { runner.runCommand("$cmd && echo $MARK")?.contains(MARK) == true }
            .getOrDefault(false)

    private fun run(runner: PrivilegedRunner, cmd: String) {
        runCatching { runner.runCommand(cmd) }
    }

    /** ¿Esta puesto el salto al resolutor propio? (comprobacion real, no de memoria). */
    fun isInstalled(runner: PrivilegedRunner): Boolean =
        has(runner, jumpCheckV4()) || has(runner, OLD_V4_CHECK)

    /**
     * Pone el salto y la regla (una sola): primero limpia restos o copias
     * duplicadas de intentos anteriores, y solo entonces la anade.
     */
    fun install(ctx: Context, runner: PrivilegedRunner): Boolean {
        markPending(ctx)
        removeAll(runner)
        // v4: cadena propia, regla dentro y salto desde OUTPUT
        run(runner, newChainV4())
        run(runner, flushV4())
        run(runner, fillV4())
        run(runner, jumpAddV4())
        val ok4 = has(runner, jumpCheckV4())
        // IPv6: best-effort (algunas ROM no tienen tabla nat en ip6tables)
        run(runner, newChainV6())
        run(runner, flushV6())
        run(runner, fillV6())
        run(runner, jumpAddV6())
        return ok4
    }

    /**
     * Quita TODAS las copias de la regla (bucle hasta que la comprobacion
     * falla), la cadena propia y los restos de versiones anteriores.
     * Devuelve true solo si ya no queda ninguna.
     */
    fun removeAll(runner: PrivilegedRunner): Boolean {
        var guard = 0
        while (guard < 20 && (has(runner, jumpCheckV4()) || has(runner, OLD_V4_CHECK))) {
            run(runner, jumpDelV4())
            run(runner, OLD_V4_DEL)
            guard++
        }
        run(runner, flushV4())
        run(runner, deleteChainV4())
        var guard6 = 0
        while (guard6 < 20 && (has(runner, jumpCheckV6()) || has(runner, OLD_V6_CHECK) ||
                has(runner, OLD_V6_REDIR_CHECK))
        ) {
            run(runner, jumpDelV6())
            run(runner, OLD_V6_DEL)
            run(runner, OLD_V6_REDIR_DEL)
            guard6++
        }
        run(runner, flushV6())
        run(runner, deleteChainV6())
        return !isInstalled(runner)
    }

    /** Quita las reglas y, solo si se ha verificado, borra la marca pendiente. */
    fun uninstall(ctx: Context, runner: PrivilegedRunner): Boolean {
        val ok = removeAll(runner)
        if (ok) clearPending(ctx)
        return ok
    }

    /**
     * Limpieza al arrancar la app o el telefono: si quedo marca de una sesion
     * anterior y el filtro no esta en marcha, se quitan los restos. Con el
     * filtro en marcha no se toca nada (el servicio las vuelve a poner el solo).
     */
    fun cleanOrphans(ctx: Context, enabled: Boolean) {
        if (!isPending(ctx) || enabled) return
        if (!runCatching { PrivilegedAvailability.rootAvailable() }.getOrDefault(false)) return
        runCatching { uninstall(ctx, RootRunner()) }
    }
}
