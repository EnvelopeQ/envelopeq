plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.ktlint)
    alias(libs.plugins.detekt)
}

android {
    namespace = "dev.envelopeq"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // An emulator that Gradle creates, starts and stops: ./gradlew api35DebugAndroidTest
    testOptions.managedDevices.localDevices.register("api35") {
        device = "Pixel 6"
        apiLevel = 35
        systemImageSource = "aosp-atd"
    }
}

kotlin {
    jvmToolchain(17)
    explicitApi()
}

detekt {
    buildUponDefaultConfig = true
    source.setFrom("src/main/kotlin", "src/test/kotlin", "src/androidTest/kotlin")
}

dependencies {
    api(project(":envelopeq-uniffi"))

    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
}
