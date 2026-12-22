package com.antiv.app.data.lan

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.antiv.app.ServiceLocator
import com.antiv.app.data.ClamAvDbDownloader
import com.antiv.app.data.CvdArchive
import com.antiv.app.data.DatabaseFiles
import com.antiv.app.engine.CvdDsig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.security.SecureRandom
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

/**
 * Compartir bases originales firmadas entre dispositivos del usuario por
 * LAN. Ver el modelo de amenazas en [LanShareLogic]: el emisor no es de
 * confianza y el receptor verifica dsig/MD5/parseo/anti-retroceso y
 * confirma con rollback, igual que una descarga de internet.
 *
 * Transporte: descubrimiento mDNS/NSD (`_antiv-db._tcp`) + TLS mutuo con
 * pinning de la clave del par tras emparejar con código SAS confirmado
 * en ambas pantallas. Solo dispositivos emparejados pueden pedir el
 * manifiesto o archivos. El servidor vive mientras el proceso de la app
 * vive y el ajuste está activado (sin servicio en primer plano nuevo).
 */
object LanShareManager {

    private const val SERVICE_TYPE = "_antiv-db._tcp"
    private const val PREFS = "antiv_lan"
    private const val KEY_PAIRED = "paired_fingerprints"

    data class Peer(
        val name: String,
        val host: String,
        val port: Int,
        val fingerprint: String,
        val paired: Boolean
    )

    data class PendingPairing(
        val peerName: String,
        val peerFingerprint: String,
        val sas: String,
        val incoming: Boolean
    )

    data class UiState(
        val running: Boolean = false,
        val pairingOpen: Boolean = false,
        val peers: List<Peer> = emptyList(),
        val pendingPairing: PendingPairing? = null,
        val status: String = "",
        val busy: Boolean = false
    )

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var serverSocket: SSLServerSocket? = null
    private var serverJob: Job? = null
    private var nsdManager: NsdManager? = null
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private val pairingWindow = LanShareLogic.PairingWindow()
    @Volatile private var pairingDecision: CompletableDeferred<Boolean>? = null
    @Volatile private var appContext: Context? = null

    private fun deviceName(): String =
        LanShareLogic.sanitizeDeviceName(Build.MODEL ?: "AntiV")

    // ----- Emparejados (huellas fijadas) --------------------------------

    private fun pairedFingerprints(context: Context): Set<String> =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getStringSet(KEY_PAIRED, emptySet())?.toSet() ?: emptySet()

    private fun pinPeer(context: Context, fingerprint: String) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.edit()
            .putStringSet(KEY_PAIRED, pairedFingerprints(context) + fingerprint)
            .apply()
    }

    fun pairedCount(context: Context): Int = pairedFingerprints(context).size

    fun forgetPaired(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().remove(KEY_PAIRED).apply()
        setStatus("Dispositivos emparejados olvidados")
    }

    // ----- Arranque / parada ---------------------------------------------

    fun start(context: Context) {
        val app = context.applicationContext
        appContext = app
        if (serverJob?.isActive == true) return
        serverJob = scope.launch {
            runCatching { serve(app) }
                .onFailure { setStatus("LAN: ${it.message ?: "error del servidor"}") }
            _state.value = _state.value.copy(running = false)
        }
    }

    fun stop() {
        pairingWindow.close()
        runCatching { serverSocket?.close() }
        serverSocket = null
        serverJob?.cancel()
        serverJob = null
        stopDiscovery()
        registrationListener?.let { listener ->
            runCatching { nsdManager?.unregisterService(listener) }
        }
        registrationListener = null
        runCatching { multicastLock?.release() }
        multicastLock = null
        _state.value = UiState(status = _state.value.status)
    }

    private suspend fun serve(context: Context) {
        val ownFingerprint = LanIdentity.fingerprint()
        val sslContext = LanIdentity.sslContext { peerFingerprint ->
            peerFingerprint in pairedFingerprints(context) ||
                pairingWindow.isOpen(System.currentTimeMillis())
        }
        val socket = sslContext.serverSocketFactory.createServerSocket(0) as SSLServerSocket
        socket.needClientAuth = true
        socket.soTimeout = 0
        serverSocket = socket
        registerNsd(context, socket.localPort, ownFingerprint)
        _state.value = _state.value.copy(running = true)
        while (!socket.isClosed) {
            val client = runCatching { socket.accept() as SSLSocket }.getOrNull() ?: break
            // Una conexión cada vez: bases de cientos de MB y LAN doméstica
            runCatching { handleClient(context, client, ownFingerprint) }
            writerOutput = null
            runCatching { client.close() }
        }
    }

    private fun registerNsd(context: Context, port: Int, fingerprint: String) {
        val wifi = context.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        multicastLock = wifi?.createMulticastLock("antiv-lan")?.apply {
            setReferenceCounted(false)
            acquire()
        }
        val nsd = context.getSystemService(Context.NSD_SERVICE) as NsdManager
        nsdManager = nsd
        val info = NsdServiceInfo().apply {
            serviceName = "AntiV ${deviceName()}"
            serviceType = SERVICE_TYPE
            this.port = port
            setAttribute("fp", fingerprint)
            setAttribute("name", deviceName())
        }
        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {}
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                setStatus("LAN: no se pudo anunciar el servicio ($errorCode)")
            }
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        registrationListener = listener
        runCatching { nsd.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener) }
    }

    // ----- Descubrimiento --------------------------------------------------

    fun discover(context: Context) {
        val app = context.applicationContext
        appContext = app
        stopDiscovery()
        val nsd = app.getSystemService(Context.NSD_SERVICE) as NsdManager
        nsdManager = nsd
        val ownFingerprint = runCatching { LanIdentity.fingerprint() }.getOrNull()
        val found = LinkedHashMap<String, Peer>()
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {
                setStatus("Buscando dispositivos AntiV en la red local…")
            }
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (serviceInfo.serviceType.trimEnd('.') != SERVICE_TYPE) return
                @Suppress("DEPRECATION")
                nsd.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(info: NsdServiceInfo) {
                        val fingerprint = info.attributes["fp"]
                            ?.toString(Charsets.UTF_8)?.lowercase() ?: return
                        if (fingerprint == ownFingerprint) return
                        val host = info.host?.hostAddress ?: return
                        val name = info.attributes["name"]
                            ?.toString(Charsets.UTF_8) ?: info.serviceName
                        found[fingerprint] = Peer(
                            name = LanShareLogic.sanitizeDeviceName(name),
                            host = host,
                            port = info.port,
                            fingerprint = fingerprint,
                            paired = fingerprint in pairedFingerprints(app)
                        )
                        _state.value = _state.value.copy(peers = found.values.toList())
                    }
                })
            }
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                setStatus("LAN: no se pudo buscar dispositivos ($errorCode)")
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        discoveryListener = listener
        runCatching { nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener) }
        scope.launch {
            kotlinx.coroutines.delay(15_000)
            if (discoveryListener === listener) {
                stopDiscovery()
                if (_state.value.peers.isEmpty()) {
                    setStatus("Sin dispositivos AntiV en la red local")
                }
            }
        }
    }

    private fun stopDiscovery() {
        discoveryListener?.let { listener ->
            runCatching { nsdManager?.stopServiceDiscovery(listener) }
        }
        discoveryListener = null
    }

    // ----- Emparejamiento ----------------------------------------------------

    /** Abre la ventana para aceptar un emparejamiento entrante (5 min). */
    fun openPairingWindow() {
        pairingWindow.open(System.currentTimeMillis())
        _state.value = _state.value.copy(pairingOpen = true)
        setStatus("Emparejamiento abierto: en el otro dispositivo, busca y elige este")
        scope.launch {
            kotlinx.coroutines.delay(5 * 60_000L)
            if (!pairingWindow.isOpen(System.currentTimeMillis())) {
                _state.value = _state.value.copy(pairingOpen = false)
            }
        }
    }

    /** El usuario confirma (true) o rechaza (false) el SAS en pantalla. */
    fun confirmPairing(accepted: Boolean) {
        pairingDecision?.complete(accepted)
    }

    private suspend fun awaitPairingConfirmation(pending: PendingPairing): Boolean {
        val decision = CompletableDeferred<Boolean>()
        pairingDecision = decision
        _state.value = _state.value.copy(pendingPairing = pending)
        val accepted = withTimeoutOrNull(120_000) { decision.await() } ?: false
        pairingDecision = null
        _state.value = _state.value.copy(pendingPairing = null)
        return accepted
    }

    /** Inicia el emparejamiento con un par descubierto. */
    fun pairWith(context: Context, peer: Peer) {
        val app = context.applicationContext
        scope.launch {
            setBusy(true)
            runCatching { pairWithInternal(app, peer) }
                .onFailure { setStatus("Emparejamiento fallido: ${it.message}") }
            setBusy(false)
        }
    }

    private suspend fun pairWithInternal(context: Context, peer: Peer) {
        pairingWindow.open(System.currentTimeMillis())
        connect(context, peer) { reader, writer, peerFingerprint ->
            // La huella TLS debe ser la anunciada por mDNS; si no, el SAS
            // tampoco coincidiría, pero cortamos antes de mostrar nada
            check(peerFingerprint == peer.fingerprint) { "huella distinta de la anunciada" }
            val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
                .joinToString("") { "%02x".format(it) }
            writer.write("PAIR $nonce\n"); writer.flush()
            val response = reader.readLine() ?: error("sin respuesta")
            check(response == "PAIRING") { "el otro dispositivo no acepta emparejar ahora" }
            val sas = LanShareLogic.pairingSas(
                LanIdentity.fingerprint(), peerFingerprint, nonce
            )
            val acceptedHere = awaitPairingConfirmation(
                PendingPairing(peer.name, peerFingerprint, sas, incoming = false)
            )
            writer.write(if (acceptedHere) "CONFIRM\n" else "REJECT\n"); writer.flush()
            check(acceptedHere) { "cancelado en este dispositivo" }
            val verdict = reader.readLine() ?: error("sin respuesta")
            check(verdict == "PAIRED") { "el otro dispositivo no confirmó el código" }
            pinPeer(context, peerFingerprint)
            pairingWindow.close()
            _state.value = _state.value.copy(pairingOpen = false)
            setStatus("Emparejado con ${peer.name}")
            refreshPeerPairing(context)
        }
    }

    // ----- Sincronización (receptor) ----------------------------------------

    /** Pide el manifiesto al par y aplica lo más nuevo, verificado. */
    fun syncFrom(context: Context, peer: Peer) {
        val app = context.applicationContext
        scope.launch {
            setBusy(true)
            runCatching { syncFromInternal(app, peer) }
                .onFailure {
                    setStatus(
                        "Sincronización LAN rechazada/fallida: ${it.message}. " +
                            "Puedes actualizar desde internet como siempre."
                    )
                }
            setBusy(false)
        }
    }

    private suspend fun syncFromInternal(context: Context, peer: Peer) {
        check(peer.fingerprint in pairedFingerprints(context)) {
            "dispositivo no emparejado"
        }
        connect(context, peer) { reader, writer, peerFingerprint ->
            check(peerFingerprint == peer.fingerprint) { "huella distinta de la emparejada" }
            writer.write("MANIFEST\n"); writer.flush()
            val manifestText = buildString {
                while (true) {
                    val line = reader.readLine() ?: error("manifiesto truncado")
                    appendLine(line)
                    if (line == "end") break
                    check(length < 16_384) { "manifiesto demasiado grande" }
                }
            }
            val manifest = LanShareLogic.decodeManifest(manifestText)
                ?: error("manifiesto no válido")
            val dir = ServiceLocator.signatureRepository.databaseDir()
            val installed = listOf("main.cvd", "daily.cvd").associateWith { name ->
                CvdArchive.readHeader(File(dir, name))?.version ?: 0
            }
            val clamavManifest = manifest.copy(
                entries = manifest.entries.filter { !LanShareLogic.isIrepair(it.name) }
            )
            val newer = LanShareLogic.selectNewer(clamavManifest, installed)
            val irepairEntries = manifest.entries.filter { LanShareLogic.isIrepair(it.name) }
            val extraRepo = com.antiv.app.data.extra.ExtraDatabaseRepository(context)
            val installedIrepair = extraRepo
                .meta(com.antiv.app.data.extra.ExtraSources.Source.IREPAIR)
                .version.toIntOrNull() ?: 0
            val irepairNewer = irepairEntries.isNotEmpty() &&
                irepairEntries.maxOf { it.version } > installedIrepair
            if (newer.isEmpty() && !irepairNewer) {
                writer.write("DONE\n"); writer.flush()
                setStatus("${peer.name} no tiene bases más nuevas que este dispositivo")
                return@connect
            }
            val stagedNames = ArrayList<String>()
            try {
                if (irepairNewer) {
                    val stagingDir = File(context.cacheDir, "lan-irepair").apply {
                        deleteRecursively(); mkdirs()
                    }
                    try {
                        val files = HashMap<String, File>()
                        for (entry in irepairEntries) {
                            setStatus("Recibiendo ${entry.name} de ${peer.name}…")
                            writer.write("GET ${entry.name}\n"); writer.flush()
                            val header = reader.readLine()
                                ?: error("sin respuesta al pedir ${entry.name}")
                            check(header == "OK ${entry.sizeBytes}") {
                                "respuesta no válida: $header"
                            }
                            val target = File(stagingDir, entry.name)
                            receiveExactly(reader, target, entry.sizeBytes)
                            check(LanShareLogic.sha256Of(target) == entry.sha256) {
                                "hash no coincide en ${entry.name}"
                            }
                            files[entry.name] = target
                        }
                        // Firma Ed25519 + anti-retroceso dentro de applyLanIrepair
                        val applied = extraRepo.applyLanIrepair(files)
                        check(applied.isSuccess) {
                            applied.exceptionOrNull()?.message
                                ?: "iRepair LAN rechazado"
                        }
                        ServiceLocator.signatureRepository.refresh()
                    } finally {
                        stagingDir.deleteRecursively()
                    }
                }
                for (entry in newer) {
                    setStatus("Recibiendo ${entry.name} v${entry.version} de ${peer.name}…")
                    writer.write("GET ${entry.name}\n"); writer.flush()
                    val header = reader.readLine() ?: error("sin respuesta al pedir ${entry.name}")
                    check(header == "OK ${entry.sizeBytes}") { "respuesta no válida: $header" }
                    val staged = DatabaseFiles.stagingFile(dir, entry.name)
                    receiveExactly(reader, staged, entry.sizeBytes)
                    // Verificación completa, como si viniera de internet:
                    // hash del manifiesto, versión de cabecera, MD5+dsig
                    // de ClamAV y parseo entero. El emisor no es de fiar.
                    check(LanShareLogic.sha256Of(staged) == entry.sha256) {
                        "hash no coincide en ${entry.name}"
                    }
                    val cvdHeader = CvdArchive.readHeader(staged)
                        ?: error("cabecera CVD no válida en ${entry.name}")
                    check(cvdHeader.version == entry.version) {
                        "versión de cabecera distinta de la del manifiesto"
                    }
                    check(cvdHeader.version > (installed[entry.name] ?: 0)) {
                        "anti-retroceso: ${entry.name} no es más nueva"
                    }
                    ClamAvDbDownloader.validateStagedOfficial(staged, entry.name)
                    stagedNames += entry.name
                }
            } catch (e: Exception) {
                stagedNames.forEach { DatabaseFiles.stagingFile(dir, it).delete() }
                newer.forEach { DatabaseFiles.stagingFile(dir, it.name).delete() }
                throw e
            }
            writer.write("DONE\n"); writer.flush()
            if (stagedNames.isNotEmpty()) {
                val applied = ServiceLocator.databaseManager.applyLanStaged(stagedNames)
                applied.fold(
                    onSuccess = {},
                    onFailure = { throw it }
                )
            }
            val updated = newer.map { "${it.name} v${it.version}" } +
                if (irepairNewer) listOf("iRepair Shield") else emptyList()
            setStatus(
                "Bases actualizadas desde ${peer.name}: " + updated.joinToString()
            )
        }
    }

    private fun receiveExactly(reader: BufferedReader, target: File, sizeBytes: Long) {
        // El flujo es el mismo socket: leemos bytes crudos tras la línea OK.
        // BufferedReader puede haber precargado bytes del archivo, así que
        // este método solo se usa con el lector sin buffer de [connect].
        val input = readerInput ?: error("sin flujo de entrada")
        target.outputStream().use { output ->
            val buffer = ByteArray(64 * 1024)
            var remaining = sizeBytes
            while (remaining > 0) {
                val n = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                check(n > 0) { "transferencia truncada" }
                output.write(buffer, 0, n)
                remaining -= n
            }
        }
    }

    // Flujo crudo de la conexión cliente en curso (ver receiveExactly)
    @Volatile private var readerInput: java.io.InputStream? = null

    private suspend fun connect(
        context: Context,
        peer: Peer,
        block: suspend (BufferedReader, BufferedWriter, String) -> Unit
    ) = withContext(Dispatchers.IO) {
        val sslContext = LanIdentity.sslContext { fingerprint ->
            fingerprint == peer.fingerprint ||
                fingerprint in pairedFingerprints(context)
        }
        val socket = sslContext.socketFactory.createSocket() as SSLSocket
        socket.connect(InetSocketAddress(peer.host, peer.port), 10_000)
        socket.soTimeout = 300_000
        socket.use {
            it.startHandshake()
            val peerFingerprint = LanIdentity.peerFingerprint(it.session)
                ?: error("sin certificado del par")
            // Lector SIN buffer grande: tras la línea OK vienen bytes
            // binarios del archivo por el mismo socket y un BufferedReader
            // normal se los tragaría en su buffer.
            val rawInput = it.inputStream
            readerInput = rawInput
            val reader = BufferedReader(InputStreamReader(rawInput, Charsets.UTF_8), 64)
            val writer = BufferedWriter(OutputStreamWriter(it.outputStream, Charsets.UTF_8))
            writer.write("HELLO 1 ${LanIdentity.fingerprint()} ${deviceName()}\n")
            writer.flush()
            val hello = reader.readLine() ?: error("sin saludo del par")
            check(hello.startsWith("HELLO 1 ")) { "protocolo no reconocido" }
            try {
                block(reader, writer, peerFingerprint)
            } finally {
                readerInput = null
            }
        }
    }

    // ----- Servidor (emisor) ---------------------------------------------------

    private suspend fun handleClient(context: Context, socket: SSLSocket, ownFingerprint: String) {
        socket.soTimeout = 300_000
        socket.startHandshake()
        val peerFingerprint = LanIdentity.peerFingerprint(socket.session) ?: return
        val reader = BufferedReader(InputStreamReader(socket.inputStream, Charsets.UTF_8), 64)
        val writer = BufferedWriter(OutputStreamWriter(socket.outputStream, Charsets.UTF_8))
        writerOutput = socket.outputStream
        val hello = reader.readLine() ?: return
        val helloParts = hello.split(" ", limit = 4)
        if (helloParts.size < 4 || helloParts[0] != "HELLO" || helloParts[1] != "1") return
        if (helloParts[2].lowercase() != peerFingerprint) return
        val peerName = LanShareLogic.sanitizeDeviceName(helloParts[3])
        writer.write("HELLO 1 $ownFingerprint ${deviceName()}\n"); writer.flush()

        when (val command = reader.readLine() ?: return) {
            else -> when {
                command.startsWith("PAIR ") -> handlePairing(
                    context, reader, writer, peerFingerprint, peerName,
                    command.removePrefix("PAIR ").trim(), ownFingerprint
                )
                command == "MANIFEST" || command.startsWith("GET ") -> {
                    // Solo emparejados: ni manifiesto ni archivos a extraños
                    if (peerFingerprint !in pairedFingerprints(context)) {
                        writer.write("DENIED\n"); writer.flush()
                        return
                    }
                    serveFiles(context, reader, writer, command)
                }
                else -> return
            }
        }
    }

    private suspend fun handlePairing(
        context: Context,
        reader: BufferedReader,
        writer: BufferedWriter,
        peerFingerprint: String,
        peerName: String,
        nonceHex: String,
        ownFingerprint: String
    ) {
        if (!pairingWindow.registerAttempt(System.currentTimeMillis()) ||
            nonceHex.length != 32 || nonceHex.any { Character.digit(it, 16) < 0 }
        ) {
            writer.write("REJECTED\n"); writer.flush()
            return
        }
        writer.write("PAIRING\n"); writer.flush()
        val sas = LanShareLogic.pairingSas(ownFingerprint, peerFingerprint, nonceHex)
        // Esperamos a la vez la confirmación local y la del par: ambas
        // pantallas deben mostrar el mismo código y ambos confirmar.
        val localDecision = CompletableDeferred<Boolean>()
        pairingDecision = localDecision
        _state.value = _state.value.copy(
            pendingPairing = PendingPairing(peerName, peerFingerprint, sas, incoming = true)
        )
        val remoteLine = withTimeoutOrNull(120_000) {
            withContext(Dispatchers.IO) { reader.readLine() }
        }
        val localAccepted = withTimeoutOrNull(5_000) { localDecision.await() } ?: false
        pairingDecision = null
        _state.value = _state.value.copy(pendingPairing = null)
        if (remoteLine == "CONFIRM" && localAccepted) {
            pinPeer(context, peerFingerprint)
            pairingWindow.close()
            _state.value = _state.value.copy(pairingOpen = false)
            writer.write("PAIRED\n"); writer.flush()
            setStatus("Emparejado con $peerName")
            refreshPeerPairing(context)
        } else {
            writer.write("REJECTED\n"); writer.flush()
            setStatus("Emparejamiento no confirmado")
        }
    }

    private fun serveFiles(
        context: Context,
        reader: BufferedReader,
        writer: BufferedWriter,
        firstCommand: String
    ) {
        var command = firstCommand
        while (true) {
            when {
                command == "MANIFEST" -> {
                    val manifest = buildManifest()
                    if (manifest == null) {
                        writer.write("EMPTY\n"); writer.flush()
                    } else {
                        writer.write(LanShareLogic.encodeManifest(manifest))
                        writer.flush()
                    }
                }
                command.startsWith("GET ") -> {
                    val name = command.removePrefix("GET ").trim()
                    val file = shareableFile(name)
                    if (file == null) {
                        writer.write("DENIED\n"); writer.flush()
                    } else {
                        writer.write("OK ${file.length()}\n"); writer.flush()
                        file.inputStream().use { input ->
                            val output = writerOutput ?: return
                            val buffer = ByteArray(64 * 1024)
                            while (true) {
                                val n = input.read(buffer)
                                if (n <= 0) break
                                output.write(buffer, 0, n)
                            }
                            output.flush()
                        }
                    }
                }
                command == "DONE" -> return
                else -> return
            }
            command = reader.readLine() ?: return
        }
    }

    // Salida cruda del socket servidor en curso (ver serveFiles)
    @Volatile private var writerOutput: java.io.OutputStream? = null

    /**
     * Manifiesto con los archivos originales firmados disponibles. Una
     * base reempaquetada tras cdiff (dsig vacío) se excluye: el receptor
     * la rechazaría y compartirla como oficial sería fingir confianza.
     */
    private fun buildManifest(context: Context? = appContext): LanShareLogic.Manifest? {
        val clamavEntries = listOf("main.cvd", "daily.cvd").mapNotNull { name ->
            val file = shareableFile(name) ?: return@mapNotNull null
            val header = CvdArchive.readHeader(file) ?: return@mapNotNull null
            LanShareLogic.Entry(
                name = name,
                version = header.version,
                date = header.date,
                signatures = header.signatures,
                sizeBytes = file.length(),
                sha256 = LanShareLogic.sha256Of(file)
            )
        }
        val entries = clamavEntries.toMutableList()
        // iRepair firmado original, si está descargado
        if (context != null) {
            runCatching {
                val repo = com.antiv.app.data.extra.ExtraDatabaseRepository(context)
                val meta = repo.meta(com.antiv.app.data.extra.ExtraSources.Source.IREPAIR)
                val version = meta.version.toIntOrNull() ?: 0
                if (version > 0) {
                    for (name in LanShareLogic.SHAREABLE.filter {
                        LanShareLogic.isIrepair(it)
                    }) {
                        val file = shareableFile(name) ?: continue
                        entries += LanShareLogic.Entry(
                            name = name,
                            version = version,
                            date = "irepair",
                            signatures = meta.indicators.toLong(),
                            sizeBytes = file.length(),
                            sha256 = LanShareLogic.sha256Of(file)
                        )
                    }
                }
            }
        }
        if (entries.isEmpty()) return null
        return LanShareLogic.Manifest(deviceName(), entries)
    }

    /** Archivo compartible solo si su dsig de ClamAV verifica. */
    private fun shareableFile(name: String): File? {
        if (name !in LanShareLogic.SHAREABLE) return null
        if (LanShareLogic.isIrepair(name)) {
            val context = appContext ?: return null
            val file = File(
                com.antiv.app.data.extra.ExtraDatabaseRepository(context)
                    .sourceDir(com.antiv.app.data.extra.ExtraSources.Source.IREPAIR),
                name
            )
            return if (file.isFile && file.length() in 1..LanShareLogic.MAX_FILE_BYTES) {
                file
            } else {
                null
            }
        }
        val file = File(ServiceLocator.signatureRepository.databaseDir(), name)
        if (!file.isFile || file.length() !in 513..LanShareLogic.MAX_FILE_BYTES) return null
        val header = CvdArchive.readHeader(file) ?: return null
        val head = ByteArray(CvdArchive.HEADER_BYTES)
        file.inputStream().use { input ->
            var got = 0
            while (got < head.size) {
                val n = input.read(head, got, head.size - got)
                if (n <= 0) return null
                got += n
            }
        }
        val dsig = String(head, Charsets.US_ASCII).trim().split(":").getOrNull(6)
        if (!CvdDsig.verify(header.md5, dsig)) return null
        return file
    }

    private fun refreshPeerPairing(context: Context) {
        val paired = pairedFingerprints(context)
        _state.value = _state.value.copy(
            peers = _state.value.peers.map { it.copy(paired = it.fingerprint in paired) }
        )
    }

    private fun setStatus(status: String) {
        _state.value = _state.value.copy(status = status)
    }

    private fun setBusy(busy: Boolean) {
        _state.value = _state.value.copy(busy = busy)
    }
}
