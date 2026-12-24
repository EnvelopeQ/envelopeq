import com.android.build.api.artifact.SingleArtifact
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.detekt)
}

android {
    namespace = "dev.envelopeq.demobank"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.envelopeq.demobank"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    jvmToolchain(17)
    explicitApi()
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom("detekt.yml")
    source.setFrom("src/main/kotlin", "src/test/kotlin")
}

dependencies {
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.core)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
    implementation(libs.lifecycle.viewmodel.compose)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.okhttp.mockwebserver)
}

/**
 * Finds what could let a build send cleartext HTTP. Fails closed: `usesCleartextTraffic` in the
 * merged manifest and `cleartextTrafficPermitted` on a `base-config` or `domain-config` must be
 * absent or the literal `false` (a `@bool/...` reference is reported), and the manifest must name
 * a network security config that is found. Returns one line per problem; empty means HTTPS only.
 */
object CleartextCheck {
    private const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
    private val SAFE = setOf("", "false")

    private fun parse(xml: String): Element =
        DocumentBuilderFactory
            .newInstance()
            .apply {
                isNamespaceAware = true
                setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            }.newDocumentBuilder()
            .parse(xml.byteInputStream())
            .documentElement

    /** The resource name of the manifest's `networkSecurityConfig`, or null if it sets none. */
    fun configName(manifestXml: String): String? {
        val app = parse(manifestXml).getElementsByTagName("application").item(0) as Element?
        val ref = app?.getAttributeNS(ANDROID_NS, "networkSecurityConfig").orEmpty()
        return if (ref.startsWith("@xml/")) ref.removePrefix("@xml/") else null
    }

    /**
     * Every copy of the config [name] in [resDirs]: `xml/$name.xml` and the same file in each
     * qualified `xml-*` dir (`xml-v28`, `xml-night`, ...), since Android may pick any of them.
     */
    fun configFiles(
        resDirs: Collection<File>,
        name: String,
    ): List<File> =
        resDirs
            .flatMap { dir -> dir.listFiles().orEmpty().toList() }
            .filter { it.isDirectory && (it.name == "xml" || it.name.startsWith("xml-")) }
            .map { it.resolve("$name.xml") }
            .filter { it.isFile }
            .sortedBy { it.path }

    fun violations(
        manifestXml: String,
        configs: Map<String, String>,
    ): List<String> {
        val found = mutableListOf<String>()
        val app = parse(manifestXml).getElementsByTagName("application").item(0) as Element?
        val uses = app?.getAttributeNS(ANDROID_NS, "usesCleartextTraffic").orEmpty()
        if (uses !in SAFE) found += "manifest: usesCleartextTraffic=\"$uses\""
        when {
            configName(manifestXml) == null -> found += "manifest: no @xml network security config"
            configs.isEmpty() -> found += "manifest: network security config not found in the release resources"
        }
        for ((name, xml) in configs) {
            val root = parse(xml)
            for (tag in listOf("base-config", "domain-config")) {
                val nodes = root.getElementsByTagName(tag)
                for (i in 0 until nodes.length) {
                    val value = (nodes.item(i) as Element).getAttribute("cleartextTrafficPermitted")
                    if (value !in SAFE) found += "$name: $tag cleartextTrafficPermitted=\"$value\""
                }
            }
        }
        return found
    }
}

/** Fails if the merged release manifest or its network security config allows cleartext. */
abstract class CheckReleaseCleartext : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val mergedManifest: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val resDirs: ConfigurableFileCollection

    @TaskAction
    fun check() {
        val manifest = mergedManifest.get().asFile.readText()
        val name = CleartextCheck.configName(manifest)
        val configs =
            if (name == null) {
                emptyMap()
            } else {
                CleartextCheck.configFiles(resDirs.files, name).associate { it.path to it.readText() }
            }
        val found = CleartextCheck.violations(manifest, configs)
        if (found.isNotEmpty()) throw GradleException("release may allow cleartext:\n" + found.joinToString("\n"))
        logger.lifecycle("release is HTTPS only (${configs.size} network security config file(s) checked)")
    }
}

/** Proves that [CleartextCheck] is not a no-op: each cleartext case must be reported. */
abstract class CheckCleartextSelfTest : DefaultTask() {
    private companion object {
        const val DISCOVERY_CASES = 2
    }

    @TaskAction
    fun check() {
        val ns = "xmlns:android=\"http://schemas.android.com/apk/res/android\""

        fun manifest(attr: String) = "<manifest $ns><application $attr/></manifest>"

        fun config(body: String) = mapOf("nsc" to "<network-security-config>$body</network-security-config>")
        val withConfig = manifest("android:networkSecurityConfig=\"@xml/nsc\"")
        val domain = "<domain>10.0.2.2</domain>"
        // name to (manifest, configs, must be reported)
        val cases =
            mapOf(
                "clean config" to
                    Triple(withConfig, config("<base-config cleartextTrafficPermitted=\"false\"/>"), false),
                "no config" to Triple(manifest(""), emptyMap(), true),
                "usesCleartextTraffic reference" to
                    Triple(manifest("android:usesCleartextTraffic=\"@bool/x\""), emptyMap(), true),
                "base-config reference" to
                    Triple(withConfig, config("<base-config cleartextTrafficPermitted=\"@bool/x\"/>"), true),
                "usesCleartextTraffic" to Triple(manifest("android:usesCleartextTraffic=\"true\""), emptyMap(), true),
                "missing config" to Triple(withConfig, emptyMap(), true),
                "cleartext base-config" to
                    Triple(withConfig, config("<base-config cleartextTrafficPermitted=\"true\"/>"), true),
                "cleartext domain-config" to
                    Triple(
                        withConfig,
                        config("<domain-config cleartextTrafficPermitted=\"true\">$domain</domain-config>"),
                        true,
                    ),
            )
        val wrong =
            cases
                .filter { (_, case) ->
                    CleartextCheck.violations(case.first, case.second).isNotEmpty() != case.third
                }.keys + discoveryFailures(withConfig)
        if (wrong.isNotEmpty()) throw GradleException("cleartext self-test failed: " + wrong.joinToString())
        logger.lifecycle("cleartext self-test: ${cases.size + DISCOVERY_CASES} cases pass")
    }

    /** Files on disk: a cleartext copy in a qualified `xml-*` dir must be found and reported. */
    private fun discoveryFailures(manifest: String): List<String> {
        val res = temporaryDir.resolve("res").apply { deleteRecursively() }

        fun write(
            dir: String,
            body: String,
        ) = res.resolve("$dir/nsc.xml").apply { parentFile.mkdirs() }.writeText(
            "<network-security-config>$body</network-security-config>",
        )

        fun reported() =
            CleartextCheck
                .violations(
                    manifest,
                    CleartextCheck.configFiles(listOf(res), "nsc").associate {
                        it.path to
                            it.readText()
                    },
                ).isNotEmpty()
        val failures = mutableListOf<String>()
        write("xml", "<base-config cleartextTrafficPermitted=\"false\"/>")
        write("xml-night", "<base-config cleartextTrafficPermitted=\"false\"/>")
        write("xmlish", "<base-config cleartextTrafficPermitted=\"true\"/>")
        if (reported()) failures += "clean xml and xml-night copies"
        write("xml-v28", "<base-config cleartextTrafficPermitted=\"true\"/>")
        if (!reported()) failures += "cleartext copy in xml-v28"
        res.deleteRecursively()
        return failures
    }
}

val cleartextSelfTest = tasks.register<CheckCleartextSelfTest>("checkCleartextSelfTest")

androidComponents {
    onVariants(selector().withBuildType("release")) { variant ->
        tasks.register<CheckReleaseCleartext>("check${variant.name.replaceFirstChar(Char::uppercase)}Cleartext") {
            dependsOn(cleartextSelfTest)
            mergedManifest.set(variant.artifacts.get(SingleArtifact.MERGED_MANIFEST))
            resDirs.from(variant.sources.res?.all)
        }
    }
}
