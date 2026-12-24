import com.android.build.api.artifact.SingleArtifact
import org.gradle.process.ExecOperations
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream
import javax.inject.Inject

// libenvelopeq_ffi.so and the Kotlin code that UniFFI generates for it. No hand-written Kotlin
// here, and no explicitApi(): the generated code does not declare every visibility.
plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.ktlint)
}

android {
    namespace = "dev.envelopeq.uniffi"
    compileSdk = 35
    ndkVersion = "27.1.12297006"

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    jvmToolchain(17)
}

ktlint {
    filter { exclude { "/build/generated/" in it.file.invariantSeparatorsPath } }
}

dependencies {
    // The runtime of the generated code; its public classes extend JNA types.
    api(libs.jna) { artifact { type = "aar" } }
}

/** A cargo command in the Rust workspace. Its inputs are every file the library is built from. */
abstract class CargoTask : DefaultTask() {
    @get:Inject
    abstract val execOps: ExecOperations

    @get:Internal
    abstract val repoRoot: DirectoryProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val rustSources: ConfigurableFileCollection
}

/** Builds `libenvelopeq_ffi.so` for each ABI with cargo-ndk. */
abstract class CargoNdkBuild : CargoTask() {
    @get:Input
    abstract val abis: ListProperty<String>

    @get:Input
    abstract val minSdk: Property<Int>

    @get:Input
    abstract val ndkVersion: Property<String>

    @get:Internal
    abstract val ndkDir: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun build() {
        val out = outputDir.get().asFile
        out.deleteRecursively() // an ABI of an earlier -PrustAbis must not stay
        execOps.exec {
            workingDir(repoRoot)
            environment("ANDROID_NDK_HOME", ndkDir.get().asFile.path)
            commandLine("cargo", "ndk")
            args(abis.get().flatMap { listOf("-t", it) })
            args("-P", minSdk.get(), "-o", out.path)
            args("build", "--locked", "--release", "-p", "envelopeq-ffi")
        }
    }
}

/** Generates the Kotlin code from the metadata in a built library; it is the same for every ABI. */
abstract class GenerateUniffiKotlin : CargoTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val libraries: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val library =
            libraries
                .get()
                .asFileTree.files
                .filter { it.name == "libenvelopeq_ffi.so" }
                .minOf { it }
        execOps.exec {
            workingDir(repoRoot)
            commandLine("cargo", "run", "--locked", "-p", "envelopeq-ffi")
            args("--features", "bindgen", "--bin", "uniffi-bindgen", "--")
            args("generate", "--library", library.path, "--language", "kotlin", "--no-format")
            args("--out-dir", outputDir.get().asFile.path)
        }
    }
}

/** Fails unless the AAR holds the library for exactly the four ABIs, and the generated classes. */
abstract class VerifyAar : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val aar: RegularFileProperty

    @TaskAction
    fun verify() {
        val wantedLibs =
            listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64").map { "jni/$it/libenvelopeq_ffi.so" }.toSet()
        val facade = "uniffi/envelopeq_ffi/Envelopeq_ffiKt.class"
        ZipFile(aar.get().asFile).use { zip ->
            val libs =
                zip
                    .entries()
                    .asSequence()
                    .map { it.name }
                    .filter { it.endsWith(".so") }
                    .toSet()
            val classes =
                ZipInputStream(zip.getInputStream(zip.getEntry("classes.jar"))).use { jar ->
                    generateSequence { jar.nextEntry }.map { it.name }.toSet()
                }
            val problems =
                (wantedLibs - libs).map { "missing $it" } +
                    (libs - wantedLibs).map { "unexpected $it" } +
                    listOf(facade).filterNot { it in classes }.map { "missing $it in classes.jar" }
            if (problems.isNotEmpty()) throw GradleException("release AAR:\n" + problems.joinToString("\n"))
            logger.lifecycle("release AAR: ${libs.size} native libraries and the generated classes are there")
        }
    }
}

val rustRoot = rootDir.resolve("../..")
val allAbis = listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")

tasks.withType<CargoTask>().configureEach {
    repoRoot = rustRoot
    rustSources.from(
        listOf("Cargo.toml", "Cargo.lock", "rust-toolchain.toml").map(rustRoot::resolve),
        listOf(".cargo", "core", "ffi").map { fileTree(rustRoot.resolve(it)) { exclude("**/target/**") } },
    )
}

val cargoNdkBuild =
    tasks.register<CargoNdkBuild>("cargoNdkBuild") {
        // -PrustAbis=arm64-v8a builds one ABI for a fast local run; verifyAar needs all four.
        abis = providers.gradleProperty("rustAbis").map { it.split(",") }.orElse(allAbis)
        minSdk = android.defaultConfig.minSdk
        ndkVersion = android.ndkVersion
        ndkDir = androidComponents.sdkComponents.ndkDirectory
    }

val generateUniffiKotlin =
    tasks.register<GenerateUniffiKotlin>("generateUniffiKotlin") {
        libraries = cargoNdkBuild.flatMap { it.outputDir }
    }

androidComponents {
    onVariants { variant ->
        // Temporary break: the debug variant has no library, so the emulator test must fail.
        if (variant.buildType != "debug") {
            variant.sources.jniLibs?.addGeneratedSourceDirectory(cargoNdkBuild, CargoNdkBuild::outputDir)
        }
        variant.sources.kotlin?.addGeneratedSourceDirectory(generateUniffiKotlin, GenerateUniffiKotlin::outputDir)
    }
    onVariants(selector().withBuildType("release")) { variant ->
        tasks.register<VerifyAar>("verifyAar") {
            aar = variant.artifacts.get(SingleArtifact.AAR)
        }
    }
}
