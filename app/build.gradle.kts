import java.io.File

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

abstract class GenerateOastStubs : DefaultTask() {
    @get:org.gradle.api.tasks.Input
    abstract val hostPackage: org.gradle.api.provider.Property<String>

    @get:org.gradle.api.tasks.Input
    abstract val activityCount: org.gradle.api.provider.Property<Int>

    @get:org.gradle.api.tasks.Input
    abstract val serviceCount: org.gradle.api.provider.Property<Int>

    @get:org.gradle.api.tasks.Input
    abstract val providerCount: org.gradle.api.provider.Property<Int>

    @get:org.gradle.api.tasks.Input
    abstract val poolCount: org.gradle.api.provider.Property<Int>

    @get:org.gradle.api.tasks.OutputDirectory
    abstract val sourceDir: org.gradle.api.file.DirectoryProperty

    @get:org.gradle.api.tasks.OutputFile
    abstract val manifestFile: org.gradle.api.file.RegularFileProperty

    @org.gradle.api.tasks.TaskAction
    fun generate() {
        val host = hostPackage.get()
        val activityCount = activityCount.get()
        val serviceCount = serviceCount.get()
        val providerCount = providerCount.get()
        val poolCount = poolCount.get()
        require(poolCount in 1..32) { "进程池数量不对：$poolCount" }

        val stubPackage = "$host.p"
        val srcRoot = sourceDir.get().asFile
        srcRoot.deleteRecursively()
        val stubDir = File(srcRoot, stubPackage.replace('.', '/'))
        if (!stubDir.mkdirs()) error("建不了占位源码目录：${stubDir.absolutePath}")

        File(stubDir, "Activities.kt").writeText(buildString {
            appendLine("package $stubPackage")
            appendLine()
            appendLine("import dev.oastxx.engine.shell.ProxyActivity")
            appendLine()
            appendLine("// oast-stubgen 生成的占位 Activity。别手改。")
            appendLine()
            for (i in 0 until activityCount) {
                appendLine("class a%04d : ProxyActivity()".format(i))
            }
        })
        File(stubDir, "Services.kt").writeText(buildString {
            appendLine("package $stubPackage")
            appendLine()
            appendLine("import dev.oastxx.engine.shell.ProxyService")
            appendLine()
            appendLine("// oast-stubgen 生成的占位 Service。别手改。")
            appendLine()
            for (i in 0 until serviceCount) {
                appendLine("class s%04d : ProxyService()".format(i))
            }
        })
        File(stubDir, "Providers.kt").writeText(buildString {
            appendLine("package $stubPackage")
            appendLine()
            appendLine("import dev.oastxx.engine.shell.ProxyProvider")
            appendLine()
            appendLine("// oast-stubgen 生成的占位 Provider。别手改。")
            appendLine()
            for (i in 0 until providerCount) {
                appendLine("class c%04d : ProxyProvider()".format(i))
            }
        })

        val manifest = manifestFile.get().asFile
        val manifestRoot = manifest.parentFile
            ?: error("占位清单路径不对：${manifest.absolutePath}")
        if (!manifestRoot.isDirectory && !manifestRoot.mkdirs()) {
            error("建不了占位清单目录：${manifestRoot.absolutePath}")
        }
        manifest.writeText(buildString {
            appendLine("""<?xml version="1.0" encoding="utf-8"?>""")
            appendLine("""<manifest xmlns:android="http://schemas.android.com/apk/res/android">""")
            appendLine("    <application>")
            for (i in 0 until activityCount) {
                val proc = i % poolCount
                appendLine(
                    """        <activity android:name="$stubPackage.a%04d" android:process=":p$proc" android:exported="false" android:launchMode="standard" android:taskAffinity="" android:excludeFromRecents="true" android:noHistory="true" />""".format(i),
                )
            }
            for (i in 0 until serviceCount) {
                val proc = i % poolCount
                appendLine(
                    """        <service android:name="$stubPackage.s%04d" android:process=":p$proc" android:exported="false" />""".format(i),
                )
            }
            for (i in 0 until providerCount) {
                appendLine(
                    """        <provider android:name="$stubPackage.c%04d" android:authorities="$host.slot.$i" android:exported="false" android:grantUriPermissions="false" />""".format(i),
                )
            }
            appendLine("    </application>")
            appendLine("</manifest>")
        })
    }
}


abstract class StageOastNative : DefaultTask() {
    @get:org.gradle.api.tasks.Internal
    abstract val repoRoot: org.gradle.api.provider.Property<String>

    @get:org.gradle.api.tasks.OutputDirectory
    abstract val jniLibsDir: org.gradle.api.file.DirectoryProperty

    init {
        outputs.upToDateWhen { false }
    }

    @org.gradle.api.tasks.TaskAction
    fun stage() {
        val out = jniLibsDir.get().asFile
        out.deleteRecursively()
        if (!out.mkdirs()) error("建不了 jniLibs 输出目录：${out.absolutePath}")
        val root = File(repoRoot.get())
        val candidates = listOf(
            "native/target/aarch64-linux-android/release/liboastxx.so",
            "native/target/aarch64-linux-android/debug/liboastxx.so",
        )
        val source = candidates.map { File(root, it) }.firstOrNull { it.isFile }
        if (source == null) {
            logger.warn("没找到 liboastxx.so，这次先不打包原生库；先按 docs/build.md 编 Rust 侧")
            return
        }
        val abiDir = File(out, "arm64-v8a")
        if (!abiDir.mkdirs()) error("建不了 ABI 目录：${abiDir.absolutePath}")
        source.copyTo(File(abiDir, "liboastxx.so"), overwrite = true)
    }
}

val stageOastNative = tasks.register<StageOastNative>("stageOastNative") {
    repoRoot.set(rootProject.projectDir.absolutePath)
}

val generateOastStubs = tasks.register<GenerateOastStubs>("generateOastStubs") {
    hostPackage.set("dev.oastxx.app")
    activityCount.set(2048)
    serviceCount.set(512)
    providerCount.set(128)
    poolCount.set(16)
}

androidComponents {
    onVariants { variant ->
        variant.sources.manifests.addGeneratedManifestFile(generateOastStubs, GenerateOastStubs::manifestFile)
        variant.sources.kotlin?.addGeneratedSourceDirectory(generateOastStubs, GenerateOastStubs::sourceDir)
        variant.sources.jniLibs?.addGeneratedSourceDirectory(stageOastNative, StageOastNative::jniLibsDir)
    }
}

android {
    namespace = "dev.oastxx.app"
    compileSdk = 36
    buildToolsVersion = "36.1.0"

    defaultConfig {
        applicationId = "dev.oastxx.app"
        minSdk = 35
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation(project(":engine"))
    implementation(platform(libs.compose.bom))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.graphics)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons.core)
}
