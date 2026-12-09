plugins {
    id("com.android.library") version "9.5.3" apply false
    id("com.android.application") version "9.5.3" apply false
    // AGP 9 supplies built-in Kotlin support. The Compose compiler uses its own plugin.
    id("org.jetbrains.kotlin.plugin.compose") version "2.5.0" apply false
}

val nativeDepsAbi = providers.gradleProperty("androidNativeDepsAbi")
val nativeDepsJobs = providers.gradleProperty("androidNativeDepsJobs")
val nativeDepsParallelAbis = providers.gradleProperty("androidNativeDepsParallelAbis")
val nativeDependencyPins = providers.exec {
    workingDir(rootDir)
    commandLine("git", "ls-files", "--stage", "--", "third_party/upstream")
}.standardOutput.asText

tasks.register<Exec>("buildAndroidNativeDeps") {
    group = "build"
    description = "Cross-compiles pinned BoringSSL, nghttp3, and ngtcp2 for Android"
    workingDir(rootDir)
    val command = mutableListOf("bash", "scripts/build-android-deps.sh")
    nativeDepsAbi.orNull?.takeIf { it.isNotBlank() }?.let { command += listOf("--abi", it) }
    nativeDepsJobs.orNull?.takeIf { it.isNotBlank() }?.let { command += listOf("--jobs", it) }
    nativeDepsParallelAbis.orNull?.takeIf { it.isNotBlank() }?.let {
        command += listOf("--parallel-abis", it)
    }
    commandLine(command)
    inputs.property("nativeDependencyPins", nativeDependencyPins)
    inputs.file(".gitmodules")
    inputs.file("scripts/build-android-deps.sh")
    inputs.file("scripts/native-deps.sh")
    inputs.dir("third_party/patches")
    outputs.dir("third_party/android-deps")
}
