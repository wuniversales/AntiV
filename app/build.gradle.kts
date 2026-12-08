import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

android {
    namespace = "com.antiv.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.antiv.app"
        minSdk = 29
        targetSdk = 34
        versionCode = 91
        versionName = "1.3.41"
    }

    // Motor ClamAV nativo opcional (modo híbrido):
    //  - antiv.nativeClamav=false (por defecto): compila sin NDK y en ejecución se
    //    usa el motor Kotlin de firmas ClamAV.
    //  - antiv.nativeClamav=true: requiere haber ejecutado
    //    app/src/main/jni/download_clamav_sources.sh (genera jniLibs/libclamav.so)
    //    y compila el puente JNI contra la libclamav precompilada.
    val nativeClamav = (project.findProperty("antiv.nativeClamav") as? String)?.toBoolean() ?: false
    if (nativeClamav) {
        externalNativeBuild {
            cmake {
                path = file("src/main/jni/CMakeLists.txt")
                version = "3.22.1"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Firma opcional: crea release-signing.properties en la raíz con
            // storeFile/storePassword/keyAlias/keyPassword para firmar release.
            val signingPropsFile = rootProject.file("release-signing.properties")
            if (signingPropsFile.exists()) {
                val props = Properties()
                signingPropsFile.inputStream().use { props.load(it) }
                signingConfig = signingConfigs.create("release") {
                    storeFile = rootProject.file(props.getProperty("storeFile"))
                    storePassword = props.getProperty("storePassword")
                    keyAlias = props.getProperty("keyAlias")
                    keyPassword = props.getProperty("keyPassword")
                }
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                // Caché local de Robolectric (jar android-all pre-descargado):
                // evita el rate-limit de Maven Central en cada ejecución
                // v1.3.14: solo si la caché local existe (antes la ruta fija rompía otros equipos)
                val roboCache = file("/home/z/my-project/robolectric-cache")
                if (roboCache.exists()) it.systemProperty("robolectric.dependency.dir", roboCache.absolutePath)
                // v1.2.6: Robolectric instrumenta el jar android-all (150 MB) y
                // el heap por defecto del worker (512 MB) no alcanza en esta
                // máquina → OOM del daemon; 1024 MB es suficiente
                it.maxHeapSize = "1024m"
            }
        }
    }
    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.fragment.ktx)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons)
    implementation(libs.androidx.compose.adaptive.suite)
    implementation(libs.androidx.navigation.compose)

    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.biometric)
    implementation(libs.okhttp)

    // Escaneo avanzado: Shizuku (ADB inalámbrico) y Dhizuku (propietario del dispositivo)
    implementation(libs.shizuku.api)
    implementation(libs.shizuku.aidl)
    implementation(libs.shizuku.provider)
    implementation(libs.dhizuku.api)

    debugImplementation(libs.androidx.compose.ui.tooling)

    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
}
