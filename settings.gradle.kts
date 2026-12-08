pluginManagement {
    repositories {
        // FIX: los espejos de aliyun devuelven 502 a veces y Gradle aborta la
        // resolución con un 5xx sin probar el siguiente repositorio; los
        // oficiales van primero y aliyun queda de acelerador al final
        gradlePluginPortal()
        // FIX v1.1.16: repo1 (Central canónico) antes de mavenCentral — el
        // redirect de repo.maven.apache.org devuelve 429 en esta red
        maven("https://repo1.maven.org/maven2")
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        maven("https://maven.aliyun.com/repository/gradle-plugin")
        maven("https://maven.aliyun.com/repository/central")
        maven("https://maven.aliyun.com/repository/google")
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        // FIX v1.1.16: aliyun primero — Maven Central devuelve 429 en esta red
        maven("https://maven.aliyun.com/repository/google")
        maven("https://maven.aliyun.com/repository/central")
        maven("https://repo1.maven.org/maven2")
        mavenCentral()
    }
}

rootProject.name = "AntiV"
include(":app")
