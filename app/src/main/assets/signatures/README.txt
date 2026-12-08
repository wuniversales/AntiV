Bases de firmas personalizadas (se copian automáticamente a
filesDir/clamav-db en el primer arranque de AntiV).

Este directorio ya incluye antiv-test.ndb, una firma del patrón de prueba
EICAR estándar (no es malware real) para verificar que el motor funciona.

Puedes añadir aquí tus propias bases ClamAV:
  - .hdb / .hsb / .mdb / .msb  → firmas de hash (hash:tamaño:nombre)
  - .ndb                       → firmas hexadecimales (offset:firma:nombre)
  - .db                        → regex por línea (best-effort)
  - .fp                        → hashes benignos (falsos positivos oficiales)

Los contenedores .cvd/.cld oficiales NO se colocan aquí: se descargan con el
botón "Actualizar bases de datos" (o automáticamente según la frecuencia
configurada), porque ocupan varios cientos de megabytes.
