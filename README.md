# AntiV — Antivirus de firmas ClamAV para Android y Android TV

AntiV es un antivirus de código abierto para Android (móvil y TV) que analiza las
apps instaladas usando las **bases de firmas oficiales de ClamAV** (`main.cvd` y
`daily.cvd`), con cortafuegos por app, filtro DNS/URL y motores en línea
opcionales (NordVPN por hash activado por defecto; Koodous, VirusTotal y otros
con clave propia; Jotti, Dr.Web, ClamAV online y SecureZZ sin clave). El análisis
local funciona en el dispositivo; el tráfico de red es la descarga de bases y
listas, las consultas opcionales de hashes y, solo si el usuario lo activa
expresamente (opt-in, apagado por defecto), la subida del archivo completo a
los motores online activados.

**Descarga**: APK firmada en [Releases](https://github.com/wuniversales/AntiV/releases).

**Estado**: v1.4.1 (versionCode 92). **Índice híbrido de firmas**: todas las
firmas hash de `main.cvd` quedan consultables en un índice binario en disco
(almacenamiento interno, generado una vez por versión de main, búsqueda
binaria con mmap + filtro Bloom de ~1,5 MB); `daily.cvd` sigue completa en
memoria y se actualiza a diario sin reconstruir nada. Patrones hex y firmas
lógicas siguen en memoria con topes priorizados. Si el índice en disco no se
puede generar, se vuelve al modo en memoria recortado. Nota: desde v1.4.0 los chips por app
«Entrantes», «Salientes» y «Excluir del cortafuegos» ya no existen en la
interfaz y sus valores guardados se descartan al leer (el control de entrantes
vive ahora en «Servidor» y el de red local en «Red local»). Presentación del listado de apps del
cortafuegos: cada aplicación va ahora en una **tarjeta separada** con borde
redondeado y fondo alterno (fila par más clara, impar más oscura), para que
se distinga de un vistazo qué interruptores/chips pertenecen a cada app
(antes todo quedaba en un bloque lineal indistinguible). Sin cambios de
lógica, de reglas ni de backends.

**Estado anterior — v1.3.12 (versionCode 49). Nueva opción por app "Excluir del
cortafuegos"** en el cortafuegos: saca a una app de TODOS los backends y
políticas (su tráfico nunca entra en el túnel VPN ni en iptables/connmgr/npm,
ni siquiera con pantalla apagada o política global de bloqueo). Motivo: los
servidores locales (FTP, DLNA, web, SSH) dejaban de responder a los clientes
de la LAN con el cortafuegos encendido aunque "todo estuviera permitido" — si
el veredicto clásico capturaba la app en el túnel, sus respuestas se
descartaban y el handshake TCP moría. El formato de reglas pasa a
`pkg|uid|wifi|mobile|in|out|bypass|etiqueta` (los formatos v1 y v1.3.9 siguen
decodificándose; las acciones por lote conservan la exclusión). Cambios:
- `FirewallRepository.AppRule`: nuevo campo `bypass`; `isAppBlocked` y
  `isInboundBlocked` devuelven "no bloqueada" para las apps excluidas.
- `FirewallVpnService`: la cadena de ENTRANTES se genera por veredicto (no
  por el campo crudo), así la exclusión también anula las reglas INPUT.
- UI (Cortafuegos): cuarto chip por app "🛡️/🔓 Excluir del cortafuegos" con
  nota explicativa; excluir la app del servidor FTP de la TV restaura el
  acceso inmediatamente tras "Reaplicar".
- Tests: bypass gana a todas las reglas/condiciones + roundtrip v1.3.12 con
  compatibilidad de formatos anteriores.

**Estado anterior — v1.3.11 (versionCode 48). Hotfix del crash al arrancar
en TV ("AntiV no pudo iniciarse… ArrayIndexOutOfBoundsException: length=10;
index=-1"). Causa: bug conocido de androidx Navigation Compose
(b/340202286 / b/355981038) al restaurar el back stack; corregido por
Google en navigation 2.8.3. Cambios respecto a v1.3.10:**
- `androidx.navigation:navigation-compose` 2.8.1 → **2.8.5** (lote estable
  de correcciones de crashes, dic. 2024). Sin cambios de API ni de código
  propio: la app no llamaba listas con índice -1, el fallo era interno de
  la librería.
- El cartel en pantalla era la puerta anti-crash (v1.2.x) mostrando el
  informe del arranque anterior; "REINTENTAR" reinicia la app con
  normalidad y ya no debería reaparecer con este crash.

**Estado anterior — v1.3.10 (versionCode 47). Interfaz de apps del
cortafuegos rediseñada y opción global de entrantes eliminada. Cambios
respecto a v1.3.9:**
- **Ajustes → Cortafuegos**: se ELIMINA la opción global "Permitir
  conexiones entrantes". Las respuestas a conexiones iniciadas desde fuera
  (servidor FTP/SSH/web en el teléfono) pasan SIEMPRE (ACCEPT
  ESTABLISHED,RELATED incondicional); el control fino por app vive en los
  chips "Conexiones entrantes" de la lista de apps.
- **Lista de Apps rediseñada** (3 filas por app):
  - Fila 1: **icono de la app** + nombre + nombre del paquete (tocar abre
    las acciones privilegiadas: forzar detención, deshabilitar…).
  - Fila 2: botones "Conexión Wi-Fi" y "Conexión de datos".
  - Fila 3: botones "Conexiones entrantes" y "Conexiones salientes".
  (con los emoticonos 🚫/✅ de estado en los cuatro botones).
- **Lotes con direcciones**: el menú de "🚫 Bloquear todo" pasa a
  [Bloquear todo · Solo Wi-Fi · Solo datos · **Solo entrantes** ·
  **Solo salientes**] y el de "✅ Desbloquear todo" a
  [Desbloquear todo · Solo Wi-Fi · Solo datos · **Solo entrantes** ·
  **Solo salientes**]. "Bloquear/Desbloquear todo" sustituye al antiguo
  "Wi-Fi y datos". Los lotes respetan las columnas que no tocan.
- Traducciones actualizadas (es/en/fr/de/pt); "Wi-Fi y datos" y la opción
  global de entrantes desaparecen de todos los idiomas.

**Estado anterior — v1.3.9 (versionCode 46). Control por app de las conexiones
ENTRANTES y SALIENTES en Cortafuegos → Apps. Cambios respecto a v1.3.8:**
- **Dos chips nuevos por app** en la lista de Apps (junto a Wi-Fi y Datos):
  - **"Entrantes"**: bloquea las conexiones que la app RECIBE (servidor
    FTP/SSH/web en el teléfono). Implementado con una cadena iptables
    propia (`ANTIV_FW_IN`) en INPUT, con `-m owner --uid-owner` por app y
    salto desde INPUT; se limpia sola cuando ninguna app la usa.
  - **"Salientes"**: bloqueo EXTRA de las conexiones que la app ENVÍA,
    independiente de los interruptores Wi-Fi/datos: suma las apps al
    túnel VPN (modo vpn) y a los REJECT por UID de OUTPUT (iptables).
- **Alcance real**: el bloqueo de entrantes necesita iptables
  (root/Shizuku/Dhizuku — `-m owner` en INPUT requiere kernel ≥4.2); en
  modo VPN solo se aplica el saliente (el túnel no ve el tráfico
  entrante). Si el kernel no soporta las reglas de INPUT, se muestra un
  aviso NO fatal en la pantalla Cortafuegos y el bloqueo de salida sigue
  activo. Los backends de política (connmgr/npm) cortan todo o nada: sin
  direcciones.
- **Reglas v2 compatibles**: el formato pasa a
  `pkg|uid|wifi|mobile|in|out|etiqueta`; las reglas del formato antiguo
  (`pkg|uid|wifi|mobile|etiqueta`) se decodifican sin cambios. Los lotes
  "Bloquear/Desbloquear todo" ya no borran los chips entrantes/salientes.
- 4 tests nuevos: veredictos de salida/entrada y codificación v2 + legacy.

**Estado anterior — v1.3.8 (versionCode 45). Las conexiones ENTRANTES (servidor FTP,
SSH, web… en el teléfono) ya no se bloquean con el cortafuegos activo.
Cambios respecto a v1.3.7:**
- **Causa del FTP roto**: en los modos con iptables (root/Shizuku/Dhizuku)
  la cadena ANTIV_FW añadía SIEMPRE los REJECT de rangos privados
  (10/8, 172.16/12, 192.168/16, 169.254/16) IGNORANDO el ajuste "Bloquear
  red local". La conexión entrante al servidor FTP llegaba (INPUT no se
  toca), pero las RESPUESTAS del servidor hacia el cliente LAN salían por
  OUTPUT y morían en el REJECT de 192.168/16: el saludo nunca se
  completaba — "está todo permitido y no se establece".
- **Nuevo ajuste "Permitir conexiones entrantes"** (Ajustes →
  Cortafuegos, activo por defecto): añade
  `iptables -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`
  ANTES de los REJECT de LAN y DESPUÉS de los REJECT por app, de modo que
  un servidor local responde a sus clientes aunque el bloqueo LAN esté
  activo, y las apps bloqueadas siguen bloqueadas aunque tengan flujos
  abiertos. Se reaplica en caliente (ACTION_REAPPLY) al cambiarlo.
- **Los REJECT de LAN ahora respetan el ajuste** "Bloquear red local":
  apagado = sin reglas de LAN (por defecto, la red local es alcanzable).
- **FIX adicional**: cada tanda de 20 UIDs empezaba con `iptables -F`
  (vaciar cadena) y BORRABA las reglas de las tandas anteriores; con más
  de 20 apps bloqueadas solo quedaba aplicada la última tanda. El vaciado
  ahora ocurre solo en la primera tanda.

**Estado anterior — v1.3.7 (versionCode 44). El "Portal cautivo" se gestiona ahora en
Ajustes → Cortafuegos. Cambio respecto a v1.3.6:**
- **Movida la tarjeta "Portal cautivo"** (ver/editar/desactivar las URLs de
  detección de portales cautivos de Android) desde la pantalla Cortafuegos a
  **Ajustes → Cortafuegos**, justo detrás de la sección de ajustes del
  cortafuegos (modo, apagar con pantalla, LAN, arranque). Se muestra cuando
  el modo es privilegiado (root/Shizuku/Dhizuku/…), igual que antes; con el
  modo "vpn" no aparece porque las órdenes de shell no aplican.
- La pantalla Cortafuegos queda con su contenido operativo (estado, apps,
  reglas) y sin el bloque de configuración.

**Estado anterior — v1.3.6 (versionCode 43). La app ya no "se pone a actualizar las
bases" al abrir: era la UI, no la descarga. Cambios respecto a v1.3.5:**
- **La causa raíz estaba en la pantalla, no en el worker**: Inicio,
  Actualizaciones y Ajustes observaban el TAG de todo el trabajo de
  actualización y tomaban el primero "sin terminar". El trabajo PERIÓDICO
  está SIEMPRE en cola entre ejecuciones (WorkManager nunca lo marca
  terminado), así que la tarjeta mostraba "Actualizando bases de datos…"
  con su barra y su botón Detener EN CADA APERTURA aunque no se estuviera
  descargando nada.
- **Peor: el botón "Detener" cancelaba la actualización PROGRAMADA**
  (cancelAllWorkByTag), y al abrir la app UpdateScheduler la recreaba —
  el bucle de "cada vez que abro el antivirus se pone a actualizar".
- **Nuevo helper compartido `rememberUpdateActivity`**: solo cuenta como
  descarga ACTIVA un manual/reintento pendiente o en curso, o el periódico
  EJECUTÁNDOSE. La programada pendiente se muestra como lo que es:
  "Próxima actualización automática: <fecha>" según la configuración.
- **"Detener" ya no toca la programada**: aborta la descarga en curso
  (bandera + manual/reintento) y conserva la cita del intervalo elegido.
- Se mantienen las protecciones de v1.3.4: la descarga programada solo
  arranca si las bases son más viejas que el intervalo configurado y no
  entra en bucles de reintento.

**Estado anterior — v1.3.5 (versionCode 42). Arranque rápido de los análisis. Cambios
respecto a v1.3.4:**
- **Los análisis empiezan de inmediato**: en v1.3.4 el escaneo completo
  recorría TODO el sistema de archivos (inventario de archivos) ANTES de
  analizar nada — el arranque podía tardar demasiado. Ahora la fase de apps
  arranca al instante y el inventario corre EN PARALELO con el escaneo de
  apps; la barra pasa a mostrar `apps + archivos` en cuanto el inventario
  está listo (segundos), y las fases de archivos siguen con el `done`
  continuo y el total combinado de v1.3.4.
- **Feedback durante la carga del motor**: la primera carga de
  `main.cvd` + `daily.cvd` puede tardar decenas de segundos y la pantalla
  quedaba muda. Ahora ambos análisis (rápido y completo) muestran la fase
  "Preparando motor de firmas…" mientras carga el índice.
- **Precarga del índice al abrir la app**: AntiV carga el índice de firmas
  en segundo plano justo después de abrir (lectura local, sin red); el
  usuario que lanza un análisis unos segundos después ya no espera el
  arranque del motor — queda cacheado en el proceso.

**Estado anterior — v1.3.4 (versionCode 41). Dos correcciones de bugs. Cambios
respecto a v1.3.3:**
- **La barra del escaneo completo muestra el total real (apps + archivos)**:
  antes de empezar se inventarían los archivos del sistema y del
  almacenamiento compartido y el total es `apps + archivos` desde el primer
  momento, con `done` continuo entre fases; antes la barra reiniciaba el
  contador y cambiaba de total en cada fase (solo apps → solo sistema → solo
  almacenamiento).
- **Ya no se actualizan las bases al abrir la app sin motivo**, por tres
  caminos cerrados:
  1. El reloj de reintento de la UI (`rememberUpdateRetryClock`) ENCARGABA él
     mismo una descarga al superar el plazo de un fallo antiguo: en cada
     apertura posterior a `retryAt` la app "se ponía a actualizar". Ahora es
     solo el recuento en pantalla; el reintento real lo programa el
     worker (15 min-2 h, máximo 3, incluso en segundo plano).
  2. La descarga PROGRAMADA comprueba la frescura de las bases
     (`meta().lastUpdateAt`) y solo descarga si son más viejas que el
     intervalo configurado; antes cualquier despertar del trabajo periódico
     volvía a bajar cientos de MB.
  3. El trabajo periódico ya no entra en el bucle `Result.retry()` al fallar:
     cada fallo espera a la próxima cita del intervalo. Antes quedaba en
     estado RETRY con backoff corto y reaparecía en cada apertura con red.
  "Actualizar ahora" y "Actualizar todo" siguen siendo manuales e ignoran la
  frescura.

**Estado anterior — v1.3.3 (versionCode 40). Corrección de bugs del escaneo + nuevos
métodos de bloqueo del cortafuegos. Cambios respecto a v1.3.2:**
- **"Detener" responde al instante**: el análisis de cada app comprueba la
  cancelación en sus puntos pesados (antes/después del motor local y de las
  consultas a Koodous/VirusTotal); antes esperaba a que las descargas y las
  consultas de red en curso terminaran (hasta ~30 s).
- **El informe de un análisis detenido cuenta lo REALMENTE analizado**: el
  escaneo rápido resumía con el total del inventario (como si se hubiera
  analizado todo) y el privilegiado decía SIEMPRE "0 apps analizadas" (también
  tras Pausar + Detener). Ahora los APK de apps instaladas (bajo /data/app)
  cuentan como apps en root/Shizuku/Dhizuku y el resto como archivos, siempre
  con los contadores reales.
- **La notificación de resultado solo en segundo plano**: con AntiV en
  primer plano el usuario ya ve el informe en pantalla, así que las
  notificaciones "escaneo completado"/"detecciones" no se publican (vía
  seguimiento de actividades en AntiVApp).
- **Inventario del escaneo avanzado idéntico en los tres modos**: el `find`
  ahora recorre /system /vendor /product /apex /data/app (con tope de 60000)
  para root, Shizuku y Dhizuku por igual; antes se listaba /data entero, que
  solo root puede leer por completo, y cada modo anunciaba un total distinto
  (31675 vs 60000 vs 3620) para el mismo dispositivo.
- **Con root ya no desaparece el informe**: los archivos de más de 256 MB se
  marcan @SKIP en el flujo privilegiado; antes el base64 en memoria de archivos
  enormes de /data tumbaría la app por OOM y el informe nunca llegaba.
- **VirusTotal en el análisis de URL**: primero se consulta el informe
  DIRECTO de la URL (base64url, casi todas las URLs ya están en la base de VT
  y el veredicto llega al instante); solo si es desconocida se envía y se
  espera el análisis con sondeo ampliado (8 × 3 s). Antes siempre "Sin
  información, revisa VirusTotal más tarde".
- **Pantalla de escaneo**: al pulsar Análisis rápido/completo/avanzado se
  muestra ÚNICAMENTE la barra de progreso hasta el final; con el informe
  disponible quedan el resumen, el botón "Ver informe completo" y "Volver a
  las opciones" (también retrocede el botón atrás del sistema o tocar de
  nuevo "Escanear" en el menú inferior).
- **Cortafuegos — dos métodos de bloqueo nuevos** en Ajustes → Cortafuegos →
  Método de bloqueo, sin túnel VPN ni iptables, aplicados vía shell
  privilegiada (Shizuku → Dhizuku → root):
  - **ConnectivityManager** (Android 13+): `cmd connectivity
    set-package-networking-enabled` corta TODA la red (Wi-Fi y datos) de cada
    app bloqueada.
  - **NetworkPolicyManager (Legacy)**: `cmd netpolicy add/remove
    restrict-background-blacklist` bloquea los DATOS MÓVILES de cada app
    marcada (no puede cortar el Wi-Fi); limitación documentada en la
    descripción del ajuste.
  Al desactivar el cortafuegos se retiran exactamente las políticas que
  aplicó AntiV. En la pestaña Cortafuegos el backend activo se muestra con
  su nombre.

**Estado anterior — v1.3.2 (versionCode 39). Cambios respecto a v1.3.1:**
- **La notificación de escaneo muestra el total de apps del dispositivo**:
  durante el escaneo rápido (y completo/avanzado) el texto es "Escaneando
  X de N apps…" (pausado: "Análisis pausado · X de N apps"); hasta que el
  inventario carga sigue el texto simple sin total. Traducido a los 5
  idiomas (ES/EN/DE/FR/PT). El servicio en primer plano refresca la
  notificación en cuanto llega el total, no solo cuando cambia el contador.
- **Ajustes → Cortafuegos: se elimina la opción "Bloquear todo por
  defecto"**: fuera el interruptor (y sus strings en los 5 idiomas). Los
  usuarios que la tenían activada vuelven automáticamente a "permitir por
  defecto" (el valor guardado `block` se ignora al leer los ajustes); el
  resto de la lógica del cortafuegos y las reglas por app no cambian.
- **Actualización de bases ClamAV sin reescrituras inútiles**: si el
  archivo del servidor es IDÉNTICO (mismo tamaño, mismo contenido byte a
  byte) al ya descargado, no se reemplaza y se marca "sin cambios
  (idéntico)" en el resumen de Diagnóstico. Cuando ningún archivo cambió
  (304 o idénticos) y el motor ya tiene firmas cargadas, se salta también
  la recarga del índice de firmas.

**Estado anterior — v1.3.1 (versionCode 38). Cambios respecto a v1.3.0 (fix de falsos
positivos del motor ClamAV + informe idéntico al historial):**
- **Falsos positivos masivos corregidos (la causa raíz)**: el parser de bases
  ClamAV asumía un formato equivocado. El formato REAL se verificó descargando
  main.cvd y daily.cvd de database.clamav.net: `.hdb/.hsb` = `hash:size:nombre`
  (el hash va PRIMERO — antes se invertía y el índice no matcheaba nada real),
  `.mdb/.msb` = `size:hash:nombre`, `.ndb` = `nombre:tipo:offset:hex` (el hex
  real va en el 4.º campo — antes se tomaba el OFFSET como firma → quedaban
  "patrones" de 1-3 bytes que coincidían en cualquier APK: por eso "casi todo
  detectaba como virus" con firmas Win.* repetidas 20 veces en apps de
  sistema). Ahora: firmas de hash EXACTAS contra el archivo, patrones solo de
  ≥ 8 bytes y solo del tipo de archivo 0 ("cualquiera"); las firmas PE/Java
  (tipo 1, 12…) no se cargan, igual que el ClamAV real. Los límites de carga
  se recalibraron (~185k firmas, ~45 MB de heap, daily.cvd completa).
- **Detecciones repetidas**: el resultado de un archivo ya no repite la misma
  firma (UNA detección por firma única por archivo).
- **El informe del escaneo es visualmente IDÉNTICO al historial**: las
  amenazas usan las mismas tarjetas (nombre, motor, firmas, SHA-256, ruta)
  con los botones Desinstalar/Eliminar y Añadir a la lista blanca; las
  acciones quedan reflejadas también en el historial. Las tarjetas viven
  ahora en ui/components.DetectionCards (compartidas por ambas pantallas).
- Tests: el CvdParserTest se reescribió con líneas reales de las bases
  (formato hash:size:nombre, offsets ignorados, mínimo de 8 bytes, archivo
  EICAR end-to-end y dedup de patrones repetidos).

**Estado anterior — v1.3.0 (versionCode 37). Cambios respecto a v1.2.9 (corrección de bugs):**
- **El toque en la notificación de resultado ya abre el INFORME COMPLETO**:
  nueva pantalla propia de informe (ruta "scan_report"); antes solo llegaba
  a la pestaña Escanear.
- **Informe completo detallado** (estilo Historial): resumen (apps, archivos,
  infectados, errores, duración), amenazas agrupadas por archivo con sus
  firmas, el LISTADO de todas las apps analizadas con su estado (infectada
  con firma / error / limpia) y la nota de archivos de sistema/almacenamiento.
- **Los escaneos manuales ya aparecen en el Historial**: rápido, completo y
  avanzado crean su sesión ("Escaneo manual") y guardan las detecciones
  asociadas a ella (antes solo lo hacían share/programado/tiempo real).
- **Notificación de descarga de bases ya no se queda congelada**: al pulsar
  "Detener" en la notificación, el worker muere por onStopped sin pasar por
  el catch y la notificación de progreso quedaba huérfana; ahora se limpia
  siempre que el trabajo se cancela.

**Estado anterior — v1.2.9 (versionCode 36). Cambios respecto a v1.2.8:**
- **Cortafuegos**: se elimina la advertencia "Si Android activa «Bloquear
  conexiones sin VPN»…" de la pestaña.
- **BUG arreglado: la notificación de resultado ya no desaparece al
  terminar un escaneo** (rápido/completo/avanzado). Un `if (detections > 0)`
  exterior impedía llegar a la notificación limpia; ahora el resultado
  SIEMPRE queda en la barra: con amenazas (botones de eliminar/lista
  blanca) o sin ellas ("Escaneo completado · N apps analizadas · Sin
  amenazas"). Al pulsar la notificación se abre el informe completo
  (pestaña Escanear). Los escaneos programados ya notificaban; los
  manuales notifican desde esta versión vía ScanSession.
- **Botón "Ver informe completo"** al terminar cualquier escaneo desde
  Escanear o Inicio: abre un informe en detalle con apps analizadas,
  archivos escaneados, archivos infectados, errores, duración y el
  listado de amenazas detectadas (app/archivo — firma).

**Estado anterior — v1.2.8 (versionCode 35). Cambios respecto a v1.2.7:**
- **Ajustes**: la descripción del botón "Configuración general" ahora lista
  su contenido real (arranque automático, bloqueo de la app, tema, idioma,
  diagnóstico y acerca de).
- **Cortafuegos**: el interruptor "Activar cortafuegos" ya no lleva
  descripción (los detalles del backend se muestran debajo cuando está
  activo). Nuevas acciones por lotes con alcance por columna: "🚫 Bloquear
  todo" y "✅ Desbloquear todo" abren un menú con "Wi-Fi y datos",
  "Solo Wi-Fi" y "Solo datos"; las reglas de la columna que no cambia se
  conservan y las reglas que quedan vacías se descartan.
- **Ajustes → Antivirus**: se quitan los textos "Dominios en las listas…"
  y "N bloqueados desde instalación" (el recuento de dominios sigue en la
  pestaña Actualizaciones).
- **Informe SIEMPRE al terminar el escaneo**: con amenazas, la notificación
  mantiene los botones de eliminar/lista blanca; sin amenazas ahora también
  hay notificación ("Escaneo completado: N apps analizadas · Sin amenazas").
  Al abrir cualquier notificación de resultado se muestra el informe
  completo (pestaña Escanear).
- El interruptor "Protección de URLs" pasa a llamarse "Activar protección
  de URLs" (en los 5 idiomas).

**Estado anterior — v1.2.7 (versionCode 34). Cambios respecto a v1.2.6:**
- **BUG arreglado: al pulsar la notificación de virus detectados se abre el
  informe completo** (pestaña Escanear). La actividad ya abierta también lo
  respeta (singleTask + onNewIntent).
- **Botones en la notificación de amenazas**:
  - "Eliminar archivo" / "Eliminar archivos": borra los archivos detectados
    que no son apps y los marca como borrados en el historial.
  - "Eliminar aplicación" / "Eliminar aplicaciones": abre el diálogo de
    desinstalación del sistema para cada app (Android exige confirmación).
  - "Añadir a la lista blanca": confía los hashes detectados.
  - Si se MEZCLAN apps con archivos, solo se muestra "Añadir a la lista
    blanca" (la eliminación mixta es ambigua). Las acciones cancelan la
    notificación y avisan con un aviso emergente.
- **Ajustes → Antivirus (Protección de URLs), orden**: "Modo de
  funcionamiento" pasa justo debajo del interruptor "Protección de URLs"
  (antes "Protección de URL"); "Bloquear pornografía" va debajo de "Bloquear
  anuncios", cada filtro con su fecha de actualización.
- **Nuevo desplegable "Tipo de servidor DNS"** (DoH / DoT) con servidor
  personalizable según el tipo: URL DoH (como antes) o host:puerto DoT
  (RFC 7766, puerto 853 por defecto). El motor DNS usa DoT como upstream si
  se elige, con DoH/UDP de respaldo. Se aplica al reiniciar la protección.
- El interruptor maestro se llama ahora "Protección de URLs" (es/fr/pt).

**Estado anterior — v1.2.6 (versionCode 33). Cambios respecto a v1.2.5:**
- **BUG arreglado: al compartir archivos, los distintos archivos analizados
  no se diferenciaban visualmente.** Ahora cada archivo aparece en su propia
  tarjeta con borde (nombre, amenazas y acciones agrupadas por archivo).
- **Inicio**: el botón "🗂️ Historial" va DEBAJO de "Iniciar escaneo", dentro
  de la misma tarjeta de protección.
- **Ajustes → Cortafuegos**: la sección "🛡️ Activar cortafuegos" (copiada de
  la pantalla Cortafuegos) aparece ahora EN PRIMER LUGAR, con el mismo
  comportamiento de activación (VPN o iptables) y parada del servicio.
- **Ajustes → Cortafuegos**: en el desplegable de modo, "Automático" pasa a
  ser la PRIMERA opción.
- **Ajustes → Antivirus → Modo de funcionamiento** (protección de URLs):
  se AÑADE la opción "Automático" y pasa a ser la opción POR DEFECTO del
  desplegable (también en instalaciones nuevas). Automático aplica las reglas
  con iptables si el dispositivo tiene root y si no usa la VPN local (el
  mismo criterio que el cortafuegos). De paso se traducen al alemán, francés
  y portugués las etiquetas de modo que faltaban.
- **Plurales en la notificación**: con un solo archivo infectado dice
  "1 archivo infectado" (y "1 amenaza"); en plural, "archivos infectados".
  Plurales correctos en los 5 idiomas.

**Estado anterior — v1.2.5 (versionCode 32). Cambios respecto a v1.2.4:**
- **BUG arreglado: el menú "Inicio" no se abría al cambiar entre pestañas**.
  Inicio es el destino inicial de la navegación y el patrón
  popUpTo(inicio)+saveState+restoreState falla al navegar hacia el propio
  inicio (issue conocido de navigation-compose). Ahora tocar "Inicio" vuelve
  directamente a la raíz de la pila (popBackStack), con navegación de reserva.
- **Barra inferior reordenada**: Inicio queda a la IZQUIERDA de
  Actualizaciones y el Historial SALE de la barra (nueva barra: Escanear,
  Cortafuegos, Inicio, Actualizaciones, Ajustes). El Historial se abre con el
  botón "🗂️ Historial" dentro de Inicio (sub-pantalla con botón "← Inicio").
- **Conteo por ARCHIVOS infectados, no por detecciones**: en el historial, la
  etiqueta de cada sesión muestra "Archivos infectados: N" (un archivo con
  varias amenazas cuenta UNA vez). En "Compartir con AntiV" el resumen muestra
  "%1$d archivos analizados · N infectados · M amenazas" y cada archivo
  infectado muestra cuántas amenazas tiene.
- **Nº de amenazas por archivo en el historial**: cada tarjeta de archivo
  muestra "N amenazas" bajo el nombre, con todos los motores que lo marcaron.
- **Notificación de amenazas reformulada**: primero el número de archivos
  infectados y después la cantidad de amenazas detectadas, en la MISMA
  notificación ("N archivos infectados · M amenazas").
- **Motores en línea al compartir archivos**: los análisis vía "Compartir con
  AntiV" consultan Koodous y VirusTotal por hash y, si VirusTotal no tiene
  registro del hash y el archivo cabe en el límite de su API gratuita
  (32 MB), se ENVÍA para análisis (nota "muestra enviada para análisis").
  Koodous no documenta subida directa (proceso de dos pasos con URL temporal
  de warehouse y sin límite publicado), así que no se envía: solo consulta.
  Se respetan los límites de API (429 → se desactiva el motor el resto de la
  tirada) y se muestran notas "sin registro" / "archivo demasiado grande".
- **"Arrancar AntiV al iniciar el sistema" movido a Ajustes → Configuración
  general**, como primera opción de la sección Seguridad. El interruptor de
  "Escanear al arrancar" se deshabilita si el arranque está apagado.

**Estado anterior — v1.2.4 (versionCode 31). Cambios respecto a v1.2.3:**
- **BUG arreglado: un archivo con varias amenazas se repetía en el historial**.
  Las detecciones de una misma sesión se agrupan ahora por archivo (mismo
  SHA-256): una sola tarjeta con el nombre del archivo, los motores que lo
  marcaron y todas sus amenazas como líneas. Las acciones (Desinstalar /
  Eliminar archivo / Añadir a la lista blanca) se aplican a TODAS las
  detecciones de ese archivo.
- **"Compartir con AntiV"**: al detectarse más de una amenaza aparecen dos
  acciones masivas — "Eliminar todas las amenazas" (borra cada archivo
  detectado, incluido el original si el proveedor lo permite, y lo marca como
  eliminado en el historial) y "Añadir todo a la lista blanca" (confía todos
  los hashes detectados). Las acciones por archivo además ya actualizan el
  historial (antes solo borraban el archivo sin marcar la detección).
- **BUG arreglado: el interruptor de VirusTotal no se activaba con la clave
  pegada**. El campo solo guardaba al pulsar "Listo" en el teclado; pegar la
  clave y tocar el interruptor directamente dejaba el campo sin guardar y el
  interruptor se negaba por "credenciales ausentes". Ahora el interruptor
  guarda siempre el texto actual del campo. **Koodous tenía el mismo bug** y
  queda corregido igual.

**Estado anterior — v1.2.3 (versionCode 30). Cambios respecto a v1.2.2:**
- **BUG arreglado: la pestaña Ajustes siempre abre su pantalla principal**.
  Antes, al volver a la pestaña se restauraba la sub-pantalla (Antivirus /
  Cortafuegos / General) que quedara guardada; ahora se descarta y se muestra
  el menú de Ajustes.
- **Lista blanca** (nueva sección en Ajustes → Antivirus, debajo de "Motores
  en línea"): gestiona las apps y archivos marcados como de confianza. Sus
  hashes SHA-256 se omiten en TODOS los escaneos (manual, compartido,
  programado y en tiempo real) — antes "Confiar" solo marcaba el historial y
  el archivo seguía detectándose. Cada entrada se puede quitar de la lista.
- **Historial**: se puede eliminar una sesión concreta (icono de la papelera)
  o vaciar todo el historial (botón con confirmación).
- **FIX "Desinstalar" en detecciones de archivos compartidos**: si el paquete
  detectado NO está instalado, la acción pasa a ser "Eliminar archivo" (borra
  el APK de su ruta; la detección queda como "Archivo eliminado"). Si está
  instalado, sigue ofreciendo "Desinstalar". Se muestra la ruta del archivo.
- **"Confiar" pasa a llamarse "Añadir a la lista blanca"**.
- **Configuración general → Historial** (nueva sección debajo de "Apariencia"):
  número de registros a guardar (por defecto ilimitado) y caducidad en días
  (por defecto ilimitada). La retención se aplica al terminar cada escaneo, al
  arrancar la app y al cambiar los ajustes.
- **Al compartir un archivo con amenaza detectada**: el resultado ofrece
  "Eliminar archivo" (borra la copia analizada y, si el proveedor lo permite,
  el original) y "Añadir a la lista blanca".

**Estado anterior — v1.2.2 (versionCode 29). Cambios respecto a v1.2.1:**
- **BUG arreglado: "Compartir con AntiV" solo escaneaba el primer archivo**.
  El estado `finished` del análisis anterior (que persiste en el
  ScanController) bloqueaba el de los archivos compartidos después; ahora el
  efecto depende de los archivos recibidos y solo espera mientras haya un
  escaneo EN CURSO.
- **Configuración reorganizada en tres grupos**: la pantalla de Ajustes pasa
  a ser un menú con tres tarjetas pulsables — "Antivirus" (escaneos, bases de
  datos de firmas, motores en línea y protección de URLs, en ese orden),
  "Cortafuegos" (la tarjeta "Ajustes del cortafuegos", movida desde la pestaña
  Cortafuegos) y "Configuración general" (seguridad, apariencia, diagnóstico y
  acerca de). Cada grupo abre su sub-pantalla con botón de vuelta.
- **Cortafuegos**: símbolo del escudo (🛡️) antes del título "Cortafuegos".
- **Inicio**: la tarjeta de bases muestra también la fecha de la última
  actualización de las listas de la Protección de URLs, y su título pasa a
  "Bases de datos y actualizaciones" (refleja su contenido real).

**Estado anterior — v1.2.1 (versionCode 28). Cambios respecto a v1.2.0:**
- **Navegación**: la pestaña "Cortafuegos" pasa a estar justo a la derecha de
  "Escanear" en la barra de navegación.
- **Cortafuegos**: el método de bloqueo por defecto es ahora "Automático"
  (antes "VPN"); los filtros de la lista de apps (Todas, Usuario, Sistema,
  Con internet, Deshabilitadas) van en un desplegable y filtra por "Usuario"
  por defecto; los botones "Bloquear todas"/"Permitir todas" y los botones
  "Wi-Fi"/"Datos" de cada app llevan un emoji que indica el estado del
  bloqueo (🚫 bloqueada, ✅ permitida).
- **Inicio**: el estado del cortafuegos aparece junto a las demás protecciones
  (tiempo real y URL).

**Estado anterior — v1.2.0 (versionCode 27). Cambios respecto a v1.1.23:**
- **BUG arreglado: filtros combinados de la Protección de URL**. "Bloquear
  anuncios" era el interruptor MAESTRO: al apagarlo moría todo el filtrado
  aunque "Bloquear pornografía" estuviera encendida. Ahora son independientes:
  el maestro es "Protección de URL" y cada lista (anuncios/pornografía/
  personalizadas) tiene su propio interruptor; sin ninguna activa se avisa
  con un mensaje claro.
- **Servidor DoH personalizado**: nuevo ajuste (Protección de URL) para
  editar el endpoint DNS-over-HTTPS del upstream cifrado; por defecto siguen
  los automáticos (Cloudflare → Quad9 por IP → UDP de respaldo).
- **NUEVO: Cortafuegos** (funciones de referencia de de1984/FirewallNoRoot):
  bloqueo de red por app en Wi-Fi y en datos móviles (roaming incluido),
  políticas globales "permitir todo"/"bloquear todo por defecto", bloqueo con
  la pantalla apagada, bloqueo de LAN, arranque automático tras reiniciar,
  filtros de lista (usuario/sistema/con internet/deshabilitadas, búsqueda),
  acciones masivas y reaplicación en vivo al cambiar de red. Cuatro métodos:
  VPN local sin root (túnel selectivo que solo acepta el tráfico de las apps
  bloqueadas), **root** (iptables por UID), **Shizuku** y **Dhizuku**
  (iptables vía shell; si la ROM no concede CAP_NET_ADMIN cae automáticamente
  a la VPN con el motivo en pantalla) y "Automático" (root→VPN). En los modos
  privilegiados añade gestión de paquetes (forzar detención,
  deshabilitar/habilitar, desinstalar) y portal cautivo (ver/cambiar/
  desactivar las URLs de detección de Android). Android solo permite una VPN
  activa: el cortafuegos VPN y la Protección de URL son excluyentes y se
  avisan mutuamente; el modo iptables sí convive con la Protección de URL.

v1.1.23 (versionCode 26). Cambios respecto a v1.1.22:
- **BUG arreglado: DNS encriptado + VPN = «sin internet»**. Causa (limitación
  de Android): con el «DNS privado» del sistema en modo estricto, Android
  abre su conexión DNS-over-TLS ligada a la red de la VPN; esta VPN solo
  enruta la IP de su DNS interno, así que esa conexión no tiene ruta y el
  sistema marca la red sin internet. Ahora: (1) el filtro detecta el modo
  estricto al arrancar y muestra el aviso con la solución exacta (poner el
  DNS privado en «Automático» o desactivarlo mientras se usa la Protección
  de URL) y (2) el upstream del filtro va CIFRADO por defecto con
  DNS-over-HTTPS (Cloudflare 1.1.1.1 → Quad9 por IP → UDP como respaldo),
  de modo que al poner el DNS privado en Automático no se pierde privacidad.
- El upstream DoH evita el bucle de resolución usando endpoints por IP
  literal (los certificados de Cloudflare y Quad9 cubren sus IPs).

v1.1.22 (versionCode 25). Cambios respecto a v1.1.21:
- **Inicio**: el bloque de progreso del escaneo incluye ahora los botones
  **Detener** y **Pausar/Continuar** (las mismas acciones que la pestaña
  Escanear; el estado vive en ScanSession y es compartido).
- **Inicio**: el botón muestra **"Analizando..."** mientras hay un escaneo
  en curso (manual, programado o en tiempo real) en vez de "Iniciar
  escaneo"; sigue pulsable para saltar a la pestaña Escanear.

v1.1.21 (versionCode 24). Cambios respecto a v1.1.20:
- **Arranque automático al iniciar el sistema**: ajuste nuevo en Ajustes
  ("Arrancar AntiV al iniciar el sistema", activado por defecto). Al
  reiniciar (BOOT_COMPLETED, QUICKBOOT_POWERON y tras actualizar la app,
  MY_PACKAGE_REPLACED) reagenda escaneos y actualizaciones, reactiva la
  protección de URL (si estaba activada y el consentimiento VPN persiste)
  y lanza el escaneo único si "Escanear al encender" está activo. Queda
  rastro en el diagnóstico.
- **BUG arreglado: "Detener" de la actualización no hacía nada** cuando el
  trabajo estaba ENQUEUED/BLOCKED (sin red): el botón solo ponía la bandera
  del descargador y begin() la reseteaba al arrancar. Ahora Actualizaciones,
  Inicio y la notificación comparten UpdateCancellation.stopAll (bandera +
  cancelación del trabajo en WorkManager).
- **Actualizaciones**: el progreso, el Detener y los avisos viven DENTRO del
  recuadro "Estado de las bases ClamAV"; desaparece la tarjeta "Progreso de
  la actualización".
- **Inicio**: mientras hay un escaneo en curso se muestra su progreso en
  vivo (barra + fase + "X de Y") justo arriba del botón "Iniciar escaneo".

v1.1.20 (versionCode 23). Cambios respecto a v1.1.19:
- **"Las listas llegaron vacías" — CAUSA RAÍZ arreglada**: la lista se
  guarda en disco como dominios planos (uno por línea) pero la caché se
  releyó con el parser ABP (`||dominio^`), que devolvía SIEMPRE vacío:
  "Dominios: 0" tras cada refresco y la VPN no bloqueaba nada. Ahora la
  caché se lee con `parsePlainDomains` (+ test de ida y vuelta). La fecha
  vieja se mantiene hasta el primer refresco exitoso, que ya contará bien.
- **Escanear**: la tarjeta de progreso ("Analizando apps instaladas…")
  con Detener/Pausar-Continuar pasa al FINAL de la sección, debajo de
  "Analizar una URL".
- **Actualizaciones**: "Actualizar ahora" queda DENTRO del recuadro
  "Estado de las bases ClamAV"; la tarjeta inferior pasa a llamarse
  "Progreso de la actualización" (barra + Detener + avisos).

v1.1.19 (versionCode 22). Cambios respecto a v1.1.18:
- **"Las listas llegaron vacías" arreglado**: era el error anterior sin
  limpiar — un fallo viejo quedaba en pantalla aunque las descargas ya
  funcionasen; ahora cualquier refresco con éxito borra el error.
- **Inicio**: las listas muestran su función: "Antianuncios
  (small.oisd.nl)" y "Antipornografía (nsfw-small.oisd.nl)".
- **Actualizaciones**: "Actualizar ahora" pasa a estar justo debajo del
  recuadro de estado de las bases ClamAV; "Actualizar todo" sale de la
  tarjeta de listas y es una opción independiente al final.
- **Escanear**: eliminado el botón "Comprobar root"; los botones Detener y
  Pausar/Continuar quedan debajo del escaneo privilegiado de todo el
  sistema; y **Detener ya funciona tras pausar** — la cancelación ahora es
  por archivo (antes el lote privilegiado de 150 archivos seguía hasta el
  final vía `su`).

v1.1.18 (versionCode 21). Cambios respecto a v1.1.17:
- **HTTP 503 al descargar listas (small.oisd.nl / nsfw)**: oisd.nl está
  detrás de Cloudflare y rechaza User-Agents desconocidos / 503 durante la
  regeneración horaria. Ahora se usa un User-Agent de navegador y 3 intentos
  con espera (2 s y 4 s); además cada lista guarda su fecha aunque otra
  falle, y la fecha general ya no se mueve si todo falla.
- **Ajustes**: "Protección activa de URL" pasa a llamarse **"Bloquear
  anuncios"** (nueva descripción); "Actualizar bases solo en WiFi" es ahora
  la PRIMERA opción de la sección Bases de datos de firmas.
- **Inicio**: muestra la última actualización de small.oisd.nl, nsfw
  (si está activada) y de las listas personalizadas; el título indica
  "Bases de firmas ClamAV"; el botón "Actualizar bases de datos" lleva a la
  pestaña Actualizaciones; corregido el bug que impedía volver a Inicio
  tras pulsar "Iniciar escaneo".
- **Actualizaciones**: el estado indica "ClamAV"; nueva tarjeta de listas
  con fechas, botones para actualizar las listas oisd, solo las
  personalizadas (si existen) y **"Actualizar todo"** (bases + listas).

v1.1.17 (versionCode 20). Cambios respecto a v1.1.16:
- **"Detener" la descarga ya detiene de verdad**: desde Inicio cancelaba solo
  la bandera interna; ahora cancela también TODO el trabajo en cola (manual,
  reintentos y programada) — un trabajo esperando red ya no queda vivo.
- **Root con Magisk 31+**: Magisk 31 eliminó el aviso de su — el acceso se
  concede ANTES, en Magisk → Superusuario → botón + → añadir AntiV. La app
  muestra ahora esa guía (pestaña Escanear y error del filtro de URLs).
- **Dhizuku/Shizuku y Protección de URLs**: iptables exige privilegios de red
  (CAP_NET_ADMIN) que esos modos no tienen; ahora el fallo es claro y se
  recomienda el modo VPN (que funciona sin root). La fecha de las listas ya
  no se actualiza cuando la descarga falla (antes quedaba "actualizada" con
  0 dominios).
- **Nuevo: Analizar una URL** (pestaña Escanear): consulta URLhaus (abuse.ch),
  descarga el contenido (≤20 MB) y lo pasa por ClamAV, y con VirusTotal
  configurado consulta su veredicto; resultados por fuente en pantalla.

v1.1.16 (versionCode 19). Cambios respecto a v1.1.15:
- **Botones en la misma fila**: Detener a la izquierda y Pausar/Continuar a
  su derecha LADO A LADO (antes quedaban apilados en dos filas).
- **Compartir con AntiV**: al compartir un archivo o varios desde cualquier
  app (Galería, Archivos, WhatsApp...) AntiV los analiza con el motor
  ClamAV + motores online opcionales y muestra el resultado por archivo;
  la sesión queda en el Historial como "Análisis compartido".
- **Barra y Detener de la descarga restaurados en Inicio/Actualizaciones**:
  la observación por ETIQUETA nunca veía nada porque las 5 peticiones del
  worker (manual en 3 pantallas, reintentos y programada) no llevaban la
  etiqueta — añadida. Ahora el progreso y el botón Detener aparecen en cuanto
  el trabajo se encola.
- **Desactivar "Desbloquear para usar AntiV" exige la credencial** del
  dispositivo (como para desbloquear la app).
- **Por defecto**: actualización automática de bases CADA 24 HORAS y la
  opción "solo mientras carga" DESACTIVADA (afecta a instalaciones nuevas o
  a quienes no hubieran cambiado el valor guardado).
- **Diagnóstico root más claro**: el probe captura ahora el stderr de su, así
  que el mensaje muestra el texto que responde el gestor (p. ej. el motivo
  de la denegación de Magisk). La Protección de URLs en modo root falla por
  la misma denegación de su; su motivo también se muestra en el error.

v1.1.15 (versionCode 18). Cambios respecto a v1.1.14:
- **FIX pausa en la notificación**: Pausar/Continuar responde al instante —
  la acción reconstruye y publica la notificación directamente (antes el
  servicio rehacía startForeground con "0 apps · Pausar" después de pausar y
  competía con la actualización del colector). El texto ahora dice "Análisis
  pausado · N apps" mientras está en pausa, y un fallo de notificación ya no
  mata el colector de actualizaciones. La pausa surte efecto entre archivo y
  archivo (un archivo muy grande termina su análisis antes de detenerse).
- **Orden de botones**: Detener a la izquierda y Pausar/Continuar a su
  derecha, en la pantalla de escaneo (en la notificación ya estaban así).
- **Detener la descarga desde Inicio**: la tarjeta "Actualizar bases de
  datos" de Inicio muestra barra de progreso Y botón Detener como en
  Actualizaciones; Inicio además ahora observa el trabajo por ETIQUETA.
- **Cancelación completa**: "Detener" cancela también el trabajo EN COLA
  (manual y reintentos); antes la descarga detenida podía arrancar sola más
  tarde. El error de actualización es visible también mientras espera.
- **Root con diagnóstico**: el probe de root va ANTES de la carga de bases
  (el diálogo de Magisk sale al instante), prueba CADA binario su existente
  con dos formas de invocación (`-c` y `0 -c`) y reporta el detalle de cada
  intento. Nuevo botón "Comprobar root" en la sección de escaneo avanzado
  que muestra el resultado sin arrancar un escaneo. Si con esto Magisk sigue
  sin mostrar la petición, el mensaje dirá la causa exacta (p. ej. exec
  denegado por SELinux, su inexistente, sin respuesta).

v1.1.14 (versionCode 17). Cambios respecto a v1.1.13:
- **FIX filtro URL por root**: la regla iptables pasa de DNAT a REDIRECT; con
  DNAT las respuestas del resolutor local salían con origen 127.0.0.1:5354 y
  el kernel no las reescribía al servidor DNS consultado → el cliente las
  descartaba y el filtro parecía no funcionar. Además se enlaza el resolutor
  a 0.0.0.0 y se añade regla ip6tables (DROP del DNS IPv6, el resolutor
  reintentará por IPv4 filtrado).
- **FIX filtro URL por Dhizuku**: el servicio exige Dhizuku.init() y permiso
  concedido antes de usar la API (si arrancaba sin pasar por Ajustes,
  newProcess fallaba siempre).
- **FIX progreso de descarga en la app**: la UI observaba solo el trabajo
  manual por nombre único; ahora observa por ETIQUETA (manual + reintentos +
  programada) y elige la ejecución activa, así el porcentaje aparece siempre
  que la notificación esté descargando.
- **FIX permiso root con diagnóstico**: el probe prueba dos formas de su
  (`su -c id` y `su 0 -c id`, la segunda cubre KernelSU) y el fallo muestra
  el motivo concreto en pantalla (su no encontrado, IOException con mensaje,
  respuesta sin uid=0 o sin respuesta — p. ej. si la app está en el DenyList
  de Magisk, que desmonta su y NO se puede resolver desde la app).
- **Pausar/continuar el análisis**: botón en la pantalla de escaneo y acción
  en la notificación del sistema; el escaneo se detiene entre archivo y
  archivo y se reanuda donde estaba.
- **Fechas de listas**: última actualización de small.oisd.nl bajo el
  interruptor de protección activa y de nsfw-small.oisd.nl bajo "Bloquear
  pornografía"; el modo de funcionamiento pasa debajo de este.
- **Lista negra**: dominios que siempre se bloquean (antes de la lista
  blanca y con prioridad sobre ella) en la protección de URLs.
- **Actualizar bases solo en Wi-Fi**: nueva opción (apagada por defecto);
  sin ella la actualización automática corre con cualquier red.

v1.1.13 (versionCode 16). Cambios respecto a v1.1.12:
- **FIX root**: se localiza el binario `su` en las rutas habituales de Magisk
  (/system/bin, /system/xbin, /sbin, /vendor/bin, /su/bin) antes de lanzarlo;
  el probe con `su -c id` ahora espera hasta 120 s para que el usuario
  conteste el diálogo de permiso de Magisk. Antes la execución por PATH
  fallaba sin abrir el diálogo y el escaneo por root nunca arrancaba.
- **FIX progreso privilegiado (Shizuku/Dhizuku/root)**: ahora avanza POR
  ARCHIVO; antes saltaba en lotes de BATCH_SIZE (100 → 250 de golpe).
- **Descarga de bases robusta**: la actualización manual (desde Actualizaciones
  y desde Ajustes) va por WorkManager (trabajo único) y sobrevive al cambio de
  menú y al cierre de la app; la notificación muestra el progreso real de la
  descarga (archivo, bytes, barra) — antes usaba la de escaneo y no se
  actualizaba.
- **Detener descarga**: botón en la notificación del sistema, en la pantalla
  de Actualizaciones y en Ajustes; aborta en caliente (bloques de 64 KB) sin
  reintentos ni aviso de error.
- **Detener escaneo**: acción "Detener" en la notificación de escaneo →
  ScanSession.cancel().
- **Modo de URL en desplegable**: VPN / Root / Shizuku / Dhizuku, sustituyendo
  los chips sueltos de Configuración.

v1.1.12 (versionCode 15). Cambios respecto a v1.1.11:
- **FIX notificación de escaneo atascada** ("AntiV está escaneando · 0 apps
  analizadas"): los escaneos programados/en tiempo real publicaban la
  notificación antes de comprobar si había bases y el escaneo manual arrancaba
  el servicio en primer plano antes de la guardia. Con archivos .cvd presentes
  pero no parseables (los de la v1.1.10), la carga del índice podía tardar
  minutos y la notificación quedaba eternamente en "0 apps analizadas".
  Ahora: guardia rápida de bases ANTES de publicar notificación/arrancar el
  servicio (manual, programado, tiempo real y privilegiado), tope de 90 s en
  la carga del índice, red de seguridad en onDestroy del servicio y el escaneo
  programado no reintenta infinitamente sin bases.
- Requiere v1.1.11 para reparsear las bases ya descargadas (v1.1.12 instala
  encima de v1.1.11 con la misma firma).

v1.1.11 (versionCode 14). Cambios respecto a v1.1.10:
- **FIX del parseo del CVD oficial**: la cabecera del CVD es un bloque de 512
  bytes (línea "ClamAV-VDB:..." + relleno) y el gzip empieza exactamente en el
  offset 512 (verificado byte a byte contra database.clamav.net). La v1.1.10
  saltaba hasta el fin de línea y el relleno de espacios rompía la
  descompresión → índice vacío → "las bases descargadas no contienen firmas"
  aunque la descarga fuera correcta (84,9 MB main + 22,4 MB daily, tamaños
  oficiales exactos). Ahora se salta el bloque de 512 y además se busca el
  magic gzip en tolerancia por si un espejo rellena distinto.
- Diagnóstico: si el índice queda vacío, el error incluye firmas por base y
  tamaños en disco para localizar la causa sin logs externos.

v1.1.10 (versionCode 13). Cambios respecto a v1.1.9:
- **FIX actualización de la base de firmas** (el fallo persistente): los .cvd
  oficiales de ClamAV llevan una cabecera de texto `ClamAV-VDB:...` antes del
  gzip; la validación y el parser solo aceptaban gzip puro, así que toda
  descarga correcta se rechazaba ("no es una base ClamAV válida") o se
  indexaba como basura. Ahora se acepta el formato oficial (verificado byte a
  byte contra database.clamav.net), además de variantes .cvd.gz y firmas
  planas .hdb/.hsb; las páginas HTML de error del servidor se rechazan.
- **Espejos con cascada**: si database.clamav.net (CDN oficial) responde 429,
  403 o 5xx, se prueba automáticamente el espejo verificado
  mirror.truenetwork.ru/clamav (mismo contenido). El resumen de la
  Actualización indica de dónde salió cada archivo. Enlaces verificados hoy:
  database.clamav.net ✓, mirror.truenetwork.ru ✓, oisd small/nsfw ✓.
- La fuente personalizada de firmas ya admite .hdb/.hsb planos (antes la
  validación solo aceptaba gzip y los rechazaba siempre).

v1.1.9 (versionCode 12). Cambios respecto a v1.1.8:
- **Modo de funcionamiento de la Protección activa de URL**: **VPN** (por
  defecto), **root**, **Shizuku** o **Dhizuku**. Los modos de shell
  privilegiado no usan la VPN del sistema: aplican una regla iptables que
  redirige el DNS del dispositivo (UDP/53) a un resolutor local
  (127.0.0.1:5354) que filtra con las mismas listas; la regla se elimina al
  detener el filtro. Al activarlos se comprueba y pide el permiso
  correspondiente (su / Shizuku / Dhizuku).
- **Lista blanca**: dominios que nunca se bloquean aunque figuren en las
  listas (acepta URLs y aplica a subdominios), gestionados en Ajustes.
- **Fechas por lista**: se muestra por separado la última actualización de la
  lista base (small.oisd.nl) y de la de pornografia (nsfw-small.oisd.nl).
- **Ajustes → Diagnóstico**: botón "Limpiar diagnóstico" (borra app.log y los
  informes de crash).
- **Inicio**: debajo del estado de la protección en tiempo real aparece el
  estado de la Protección de URLs.
- "Escanear al cargar el dispositivo" vuelve a ser independiente del escaneo
  automático de apps y queda justo encima de "Escaneo automático de apps".

v1.1.8 (versionCode 11). Cambios respecto a v1.1.7:
- **Protección activa de URL (nueva)**: VPN local que filtra el DNS del
  dispositivo. Los dominios de las listas se **bloquean por defecto**
  (respuesta NXDOMAIN) y se avisa al usuario en la notificación permanente y
  en Ajustes. Lista base: **https://small.oisd.nl**. Conmutable
  **"Bloquear pornografia"** (apagado por defecto) que añade
  **https://nsfw-small.oisd.nl**. **Filtros personalizados** que el usuario
  puede añadir o quitar (URLs en formato Adblock/hosts). Requiere el
  consentimiento de VPN del sistema una sola vez; sobrevive a reinicios.
  Limitaciones: el "Private DNS" estricto del sistema y las apps con DNS
  fijo (p. ej. 8.8.8.8 hardcodeado) se saltan el filtro.
- **Ajustes → Escaneos reordenados**: Protección en tiempo real, "Escanear al
  encender el dispositivo", "Escaneo automático de apps" (justo encima de los
  días) y, dentro de la programación: "Escanear solo si está cargando" con
  **"Escanear al cargar el dispositivo"** debajo.
- **Inicio**: la tarjeta de bases usa ahora el mismo flujo de WorkManager que
  Actualizaciones (reintentos automáticos, notificaciones) y muestra el
  **contador en vivo del reintento** con el error en una línea por archivo.

v1.1.7 (versionCode 10). Cambios respecto a v1.1.6:
- **Ajustes → Escaneos reordenados**: Protección en tiempo real, "Escanear al
  encender el dispositivo", **nuevo "Escanear al cargar el dispositivo"**
  (al enchufar el cargador lanza un análisis de las apps instaladas, máx. una
  vez por hora; receiver de manifest con ACTION_POWER_CONNECTED), la
  programación de días/hora y abajo del todo el interruptor "Escaneo
  automático de apps".
- **Error de actualización bien presentado**: tarjeta "Problema con la última
  actualización" con una línea por archivo (main.cvd / daily.cvd) y **contador
  en vivo del reintento automático**; al llegar a cero la app lanza la
  actualización sola ("actualiza cuando el dispositivo está disponible").
- El estado del error persiste (DataStore), así que el contador sobrevive a
  cerrar y reabrir la app.

v1.1.6 (versionCode 9). Cambios respecto a v1.1.5:
- **HTTP 429 (limitador del CDN de ClamAV)**: la espera del Retry-After dentro
  de la sesión se limita a 90 s (antes el worker podía quedarse horas esperando)
  y tras el fallo definitivo se programa un **reintento automático único**
  (15-120 min, respeta el Retry-After, no exige cargar el dispositivo; máximo
  3 reintentos en cadena). Se cancela cuando una descarga tiene éxito.
- **Diagnóstico completo**: app.log registra ahora "descarga ClamAV: …"
  (con 304-sin cambios y MB descargados), "update OK: …", "update falló: …" y
  el reintento programado — antes solo se registraban los fallos manuales.
- El mensaje del 429 indica los minutos concretos que pide esperar el servidor.

v1.1.5 (versionCode 8). Novedades respecto a v1.1.4:
- **Interruptor de escaneo automático** en Ajustes → Escaneos: lo apagas y se
  cancela la programación (cadena de WorkManager).
- **"Escanear al encender el dispositivo"**: análisis rápido de las apps al
  arrancar (BootReceiver → trabajo único de WorkManager).
- **Descarga de bases con DNS de reserva**: si el DNS del sistema no resuelve
  database.clamav.net, AntiV consulta por HTTPS los resolvers públicos
  (1.1.1.1 y 8.8.8.8), igual que hace el navegador, y aplica esto también a
  las comprobaciones online (Koodous, VirusTotal). Con error de DNS claro.
- **La app abre por defecto en "Inicio"** (startDestination explícito; el
  reordenamiento de v1.1.4 había dejado la pestaña inicial en Escanear).

v1.1.4 (versionCode 7). Novedades respecto a v1.1.3:
- **Barra inferior reordenada**: Escanear, Actualizaciones, Inicio, Historial,
  Ajustes (Inicio queda en el centro).
- **Pantalla Actualizaciones simplificada**: solo estado de bases + "Actualizar
  ahora" con progreso de descarga en vivo (sin configuración de frecuencia ni
  URL alternativa).
- **Descarga robusta**: el trabajo corre en WorkManager (sigue activa al
  cambiar de pestaña o cerrar la app), muestra MB descargados en vivo y
  reanuda descargas interrumpidas (HTTP Range).
- **Escaneo en segundo plano**: el progreso vive en ScanSession (a nivel de
  proceso) y un servicio en primer plano mantiene el escaneo aunque se cierre
  la app.
- **Root/Shizuku arreglados**: timeout en la comprobación de `su` (antes la UI
  se quedaba al 0% para siempre), `running` siempre se restablece y se añade
  el ShizukuProvider al manifest (sin él el binder de Shizuku nunca llegaba).
- **Desplegables con flecha** en Ajustes (tema, idioma, frecuencia, hora).

v1.1.3 (versionCode 6). Novedades respecto a v1.1.2:
- **Permisos de almacenamiento**: se declara MANAGE_EXTERNAL_STORAGE (faltaba en
  el manifest: por eso el toggle "Permitir gestionar todos los archivos" no se
  podía activar y ningún análisis podía leer archivos).
- **Error HTTP 429 al actualizar**: reintentos con espera incremental (2s/8s/20s,
  honrando el Retry-After del servidor), cabecera If-Modified-Since para no
  re-descargar bases que no cambiaron y mensajes de error explicativos.
- **Visualización**: el contenido ya no se dibuja bajo la barra de estado
  (reloj/batería superpuestos al título), los botones de las filas de ajustes
  conservan su ancho (antes se convertían en píldoras verticales) y las
  etiquetas de la barra inferior no parten palabras.

v1.1.2 (versionCode 5). Novedades respecto a v1.1.1:
- **Puerta anti-crash**: si la app muere al arrancar, el siguiente intento muestra
  el informe del error EN PANTALLA (interfaz nativa, sin Compose) con botón
  "Reintentar". Nunca más un bucle de crash invisible: el informe se puede
  copiar con una pulsación larga y enviar tal cual.
- **Test de arranque con Robolectric** (`StartupTest`): reproduce en JVM la
  creación de la Application y de MainActivity (Composición Compose incluida),
  más la puerta anti-crash. Suite de tests: 8 pruebas.

v1.1.1 (versionCode 4). Novedades respecto a v1.1.0:
- **FIX "Error al actualizar"**: el parser de bases ahora es completamente
  *streaming* — antes cargaba el .cvd entero en RAM (~1 GB descomprimido para
  daily.cvd) y el dispositivo se quedaba sin memoria al actualizar. Además:
  timeouts ampliados (30 s conexión / 120 s lectura), un reintento por archivo,
  comprobación de espacio libre antes de descargar (con mensaje claro si faltan
  MB) y el mensaje de error conserva la causa exacta.
- **"Primero descarga las bases ClamAV" se muestra como Toast** emergente
  (antes era texto en pantalla).
- **Dhizuku integrado de verdad**: `io.github.iamr0s:Dhizuku-API` (2.5.4).
  El modo avanzado detecta si Dhizuku está activo, pide permiso con su diálogo
  oficial y ejecuta el escaneo con `Dhizuku.newProcess`. El mensaje
  "Dhizuku no está disponible" solo aparece si la app Dhizuku no responde.

v1.1.0 (versionCode 3):
- **Escaneo rediseñado** con tres modos: *análisis rápido* (todas las apps instaladas),
  *escaneo completo* (apps + archivos legibles de /system, /vendor, /product, /apex,
  /data/app + almacenamiento compartido con el permiso especial "todos los archivos")
  y *escaneo avanzado* (TODO el sistema de archivos vía shell privilegiada, con
  selector de modo: **Root (su), Shizuku (ADB inalámbrico) o Dhizuku**).
- **Frecuencia de actualización de bases como desplegable, cada 3 h por defecto**
  (antes: botones y 24 h).
- **Tema e idioma como desplegables** en Ajustes.
- **FIX del error 403**: database.clamav.net solo acepta User-Agent de cliente
  ClamAV; la app ahora envía `ClamAV/1.4.2/27000`.
- Las bases se muestran con su antivirus de origen (**ClamAV**).
- El botón "Actualizar ahora" del inicio ya muestra progreso y resultado.
- Pestaña nueva **Actualizaciones** con progreso por archivo, estado de las bases
  y frecuencia de actualización.

El arranque sigue blindado (v1.0.1) y los errores quedan registrados en
Ajustes → Diagnóstico.

## Requisitos y compilación

- Android Studio (recomendado: Koala o posterior) o Gradle 8.7 con el wrapper incluido (`./gradlew`).
- JDK 17.
- No se necesita NDK para compilar por defecto (motor Kotlin).

```bash
# Desde la raíz del proyecto
./gradlew :app:assembleDebug        # APK de depuración
./gradlew :app:assembleRelease      # requiere firma propia (signingConfig)
```

El APK resultante está en `app/build/outputs/apk/`. Para firmar `release`, crea un archivo `release-signing.properties` en la raíz del proyecto (no está en el repositorio) con:

```
storeFile=/ruta/a/tu-keystore.jks
storePassword=...
keyAlias=...
keyPassword=...
```

Si el archivo no existe, `assembleRelease` genera un APK sin firmar (hay que firmarlo luego con `apksigner`).

### Compilación automática (GitHub Actions)

El repositorio compila el APK solo al subir código a `main`, y también a mano
desde la pestaña **Actions** (workflow «Compilar APK», archivo
`.github/workflows/build-apk.yml`). Usa JDK 17 y el Gradle del proyecto, y
deja el APK como artefacto descargable de la ejecución.

La clave de firma **no** está en el repositorio. Sin secretos, el workflow
compila igual y el APK sale **sin firmar** (`app-release-unsigned.apk`), con
un aviso en el resumen de la ejecución.

Para que el APK salga firmado, crea estos cuatro secretos en
*Settings → Secrets and variables → Actions → New repository secret*:

| Secreto | Qué se pega |
| --- | --- |
| `KEYSTORE_BASE64` | El keystore en base64: `base64 -w0 tu-keystore.jks` |
| `KEYSTORE_PASSWORD` | La contraseña del keystore |
| `KEY_ALIAS` | El alias de la clave dentro del keystore |
| `KEY_PASSWORD` | La contraseña de esa clave |

Con los cuatro, el workflow reconstruye `release-signing.properties` en el
runner y firma con tu clave. Si falta alguno, compila sin firmar. El keystore
se borra del runner al terminar la ejecución.

Un APK sin firmar no se instala encima de una versión firmada: para
actualizar la app hay que firmarlo con la misma clave de siempre.

### Motor nativo libclamav (opcional, experimental)

```bash
export ANDROID_NDK_HOME=/ruta/al/ndk
cd app/src/main/jni
./download_clamav_sources.sh        # descarga y cross-compila ClamAV + deps (perl, cmake, curl)
cd ../../..
./gradlew :app:assembleDebug -Pantiv.nativeClamav=true
```

El script deja las librerías en `app/src/main/jniLibs/<ABI>/` y las cabeceras en `app/src/main/jni/third_party/clamav/`. **Es experimental**: versiones de dependencias, perl para OpenSSL o cambios upstream de ClamAV pueden requerir ajustes. Si falla o se omite, la app compila y funciona igualmente con el motor Kotlin.

## Credenciales de los motores online

1. **Koodous**: crea una cuenta analista en <https://koodous.com> y obtén el token en el área de desarrollador. Pégalo en *Ajustes → Motores en línea → Token de Koodous*.
2. **VirusTotal**: obtén tu API key en <https://www.virustotal.com/gui/my-apikey>. Pégala en *Ajustes → Motores en línea → Clave de API de VirusTotal*.

Los tokens se guardan solo en el almacenamiento privado de la app (`DataStore`). Ambos motores se **activan por separado** y solo se consultan cuando están activados con credenciales válidas.

## Bases de datos ClamAV

- Se descargan de `https://database.clamav.net` (se puede configurar un **mirror propio** en *Ajustes → URL alternativa de ClamAV*, útil para redes cerradas).
- Tamaño aproximado: `main.cvd` ≈ 60–90 MB y `daily.cvd` ≈ 250–350 MB (varía con cada release de ClamAV). Asegúrate de tener espacio y de que las actualizaciones se ejecuten en Wi-Fi/ethernet (restricción de red sin medición incluida).
- La primera actualización descarga todo; los escaneos con bases completas necesitan un heap amplio, por eso la app declara `largeHeap`. Si tu dispositivo es muy modesto, usa un mirror con un subconjunto propio de firmas (el motor carga cualquier carpeta con archivos `.hdb/.hsb/.ndb`).
- Bases personalizadas: colócalas en `app/src/main/assets/signatures/` antes de compilar (se copian al almacenamiento interno en el primer arranque). Ya incluye `antiv-test.ndb` con la firma del patrón de prueba **EICAR estándar** (no es malware) para validar el pipeline.

## Programación de escaneos y actualizaciones

- **Escaneo programado**: elige días (lunes–domingo) y hora. AntiV reagenda la siguiente ejecución después de cada una y también tras reiniciar el dispositivo (`BOOT_COMPLETED`). Si activas "*escanear solo si está cargando*", el trabajo espera a haber carga incluso si la hora ya llegó (restricción de WorkManager).
- **Actualización de bases**: frecuencia configurable + interruptor "*actualizar solo mientras carga*" (**activado por defecto**). Descarga con red sin medición para no gastar datos móviles.
- **Protección en tiempo real**: receptor de `PACKAGE_ADDED`/`PACKAGE_REPLACED` → trabajo acelerado de WorkManager → análisis inmediato. **No** respeta el ajuste de carga (comportamiento solicitado): una app instalada se analiza siempre, esté o no cargando. Al desinstalar una app con detecciones pendientes, estas se marcan como "desinstaladas".

## Bloqueo de la app

- *Ajustes → Seguridad → "Desbloquear para usar AntiV"* (desactivado por defecto).
- Android 11+: `BiometricPrompt` con biometría o credencial del dispositivo. Android 10: `KeyguardManager.createConfirmDeviceCredentialIntent`.
- Si el dispositivo no tiene bloqueo configurado, el ajuste no se activa y se avisa.
- La app se vuelve a bloquear cada vez que pasa a segundo plano y regresa.

## Idiomas

Inglés (por defecto), español, francés, alemán y portugués (`values-es`, `-fr`, `-de`, `-pt`). En *Ajustes → Idioma* puedes forzar uno; las notificaciones usan el idioma configurado (se aplican al reiniciar la app si cambias de idioma con la app en segundo plano).

## Estructura del proyecto

```
app/src/main/java/com/antiv/app/
├── AntiVApp.kt / MainActivity.kt / LocaleHelper.kt / ServiceLocator.kt
├── data/
│   ├── settings/SettingsRepository.kt     # DataStore: todos los ajustes
│   ├── db/                                # Room: sesiones, detecciones, allowlist
│   └── history/HistoryRepository.kt
├── signatures/
│   ├── TarArchive.kt / CvdContainer.kt    # lectura streaming de .cvd/.cld
│   ├── HexPattern.kt / SignatureHexIndex.kt
│   ├── SignatureLoader.kt / SignatureIndex.kt
│   └── DatabaseDownloader.kt
├── engine/
│   ├── ClamAvNative.kt                    # puente JNI (opcional)
│   ├── ApkAnalyzer.kt / InstalledAppsProvider.kt
│   ├── HybridScanner.kt / ScanController.kt
│   └── DatabaseManager.kt
├── online/ KoodousClient.kt, VirusTotalClient.kt
├── work/ ScanScheduler, ScheduledScanWorker, UpdateScheduler,
│         DatabaseUpdateWorker, RealtimeReceiver, RealtimeScanWorker, BootReceiver
├── security/ AppLockManager.kt, DeviceCredential.kt
├── notifications/Notifier.kt
└── ui/ theme/, nav/, components/, screens/ (Home, Scan, History, Settings, Lock)
app/src/main/jni/                          # CMakeLists.txt, clamav_jni.cpp, download_clamav_sources.sh
app/src/main/res/values*/strings.xml       # en, es, fr, de, pt
```

## Permisos y política

- `QUERY_ALL_PACKAGES`: necesario para enumerar y analizar **todas** las apps instaladas. Si publicas en Google Play, justifica el permiso dentro de la categoría de seguridad del formulario (tipo antivirus); para distribución propia no se necesita trámite.
- `POST_NOTIFICATIONS` (Android 13+): se pide al abrir la app; sin ella, los avisos de amenazas no se muestran.
- `RECEIVE_BOOT_COMPLETED`: reagenda tareas tras reiniciar.
- `FOREGROUND_SERVICE_DATA_SYNC`: los escaneos/descargas largos corren como servicio en primer plano en Android 14+.
- `REQUEST_DELETE_PACKAGES`: acción "Desinstalar" sobre detecciones.

## Limitaciones conocidas (honestas)

- El motor Kotlin implementa el **subconjunto más efectivo** de las firmas de ClamAV (hash + hex + regex sobre APK y sus entradas). No reproduce: firmas de bytecode (`.cbc`), `.cdb` (regex extendidas), `.pdb/.idb` (específicas de PE), desempaquetado avanzado ni heurísticas del engine C. Con libclamav nativa compilada, el motor completo cubre todo.
- Memoria: las bases completas (~1,5 M firmas) pueden requerir varios cientos de MB de heap; hay límites internos (`MAX_HEX_PATTERNS`, `MAX_HASH_SIGNATURES`, `MAX_REGEX_PATTERNS` en `SignatureLoader`) que priorizan hash sobre hex sobre regex y reportan lo omitido en estadísticas.
- Los escaneos **manuales** corren en el proceso de la app: si Android mata el proceso a mitad, el escaneo se interrumpe (los programados y en tiempo real van por WorkManager y sobreviven).
- VirusTotal gratuito limita a 4 peticiones/minuto; en escaneos grandes solo se consultarán las primeras apps hasta reactivarse en la siguiente tirada.
- Koodous solo devuelve veredicto si la app ya fue subida/analizada en su plataforma; desconocido = sin veredicto.

## Licencias

Código de AntiV: GPL-3.0-or-later. ClamAV: Apache-2.0 (desde 1.0). Bases oficiales: términos de <https://database.clamav.net>. Koodous y VirusTotal: sus propios términos de servicio. Detalles en `LICENSE.md`.


## Aviso legal

- **Sin garantía**: AntiV es un proyecto personal y educativo, distribuido
  «tal cual», sin garantía de detección ni de funcionamiento. No sustituye a
  una solución de seguridad profesional. El uso es bajo la responsabilidad
  del usuario.
- **Motores de análisis en línea** (Koodous, VirusTotal, MetaDefender,
  MalwareBazaar, Kaspersky OpenTIP y servicios sin clave como NordVPN,
  Jotti, Dr.Web, garyshood o SecureZZ): son servicios de terceros. Cada
  usuario debe usar **su propia clave API o cuenta**; los hashes y archivos
  enviados se comparten con esos servicios según sus propias políticas.
  Sus términos comerciales prohíben el uso con fines de lucro: uso
  estrictamente personal y sin ánimo de lucro.
- **Funciones privilegiadas** (cortafuegos con root/Shizuku/Dhizuku,
  acciones del sistema sobre otras apps, concesión/revocado de permisos):
  actúan sobre el sistema y otras aplicaciones. Úsalas solo si entiendes
  lo que hacen; el autor no se responsabiliza de daños o pérdida de datos.
- **Bases de firmas de ClamAV** (main.cvd, daily.cvd): propiedad de
  Cisco Talos, descargadas de sus servidores oficiales bajo sus términos.
- La **clave de firma de release no se distribuye**: para compilar una
  release firmada, crea `release-signing.properties` en la raíz con
  `storeFile`, `storePassword`, `keyAlias` y `keyPassword` apuntando a tu
  propio keystore. Sin ese archivo, la release compila sin firmar.
