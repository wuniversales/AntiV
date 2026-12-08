# Reglas ProGuard/R8 de AntiV.

# El puente JNI usa nombres nativos fijos (nativeScanFile); nunca ofuscar.
-keep class com.antiv.app.engine.ClamAvNative { *; }

# Room: mantener entidades y DAOs
-keep class com.antiv.app.data.db.** { *; }

# Workers invocados por reflexión por WorkManager
-keep class com.antiv.app.work.** { *; }

-dontwarn okhttp3.internal.platform.**

# Shizuku: las stubs AIDL se referencian por reflexión en la capa binder
-keep class moe.shizuku.server.** { *; }
-keep class rikka.shizuku.** { *; }

# Dhizuku: stubs AIDL y API de cliente
-keep class com.rosan.dhizuku.** { *; }
# Dhizuku.init() referencia la API oculta android.app.ActivityThread (existe en el dispositivo)
-dontwarn android.app.ActivityThread
