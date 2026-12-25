import org.cyclonedx.model.Component

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.androidx.baselineprofile)
    alias(libs.plugins.cyclonedx)
}

android {
    namespace = "io.github.legogit007.tvrouter"
    // API 37: newest level in the SDK manager's stable channel
    // (platforms;android-37.0) and the max AGP 9.5 supports. Syntax per the
    // AGP 9.5 CompileSdkSpec reference: release(N) { minorApiLevel = M }.
    // 37.1 (minor API level): Compose 1.13 (BOM 2026.11.01) requires compiling
    // against 37.1 or later. targetSdk stays 37, so runtime
    // behaviour doesn't change.
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    // AGP strips the native libraries from dependencies with this NDK. Without
    // it AGP uses its own default NDK, and a machine without that one packages
    // them unstripped, so the APK depends on which NDKs are installed. Same NDK
    // as scripts/build-golib.sh.
    ndkVersion = libs.versions.ndk.get()

    defaultConfig {
        // Also named in ../baselineprofile/build.gradle.kts (targetAppId),
        // with the -Pe2e suffix below. Change both together.
        applicationId = "io.github.legogit007.tvrouter"
        minSdk = 29 // getConnectionOwnerUid, which per-app routing needs, is API 29
        targetSdk = 37
        versionCode = 61
        versionName = "0.24.0"

        // Ship ARM code only: Android TV devices (Google TV Streamer, Chromecast,
        // Shield, TV sets) are ARM. The x86/x86_64 copies of the Go library are
        // for emulators and added ~31 MB to the APK.
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
            // -PemulatorAbi: also x86_64, for the Android TV emulator in CI
            // (golib.aar built with scripts/build-golib.sh --emulator).
            // Never for a release: that APK must match the reproducible one.
            if (providers.gradleProperty("emulatorAbi").isPresent) abiFilters += "x86_64"
        }

        // On-device tests (src/androidTest): Compose UI tests on an Android
        // TV emulator in CI, or on a TV over adb with
        // ./gradlew -Pe2e connectedDebugAndroidTest (docs/building.md).
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // kotlinx.coroutines' README (Android section): DebugProbesKt.bin is only
    // used by the coroutine debugger and should be excluded from the app.
    packaging {
        resources {
            excludes += "DebugProbesKt.bin"
        }
        // Compresses the Go library, which is over 80% of the APK. The updater
        // and sideloading download the APK whole, with both ABIs' copies, so
        // this halves the download. Android unpacks the TV's own copy at install.
        jniLibs {
            useLegacyPackaging = true
        }
    }

    buildTypes {
        // Release: not debuggable (android-debuggable risk page), shrunk and
        // obfuscated with R8. Left unsigned here on purpose: you sign it
        // yourself with apksigner so your key passwords never touch this
        // project (app-signing: "Remove signing information from your build files").
        // `./gradlew assembleDebug -Pe2e` builds a debug app with its own id
        // (io.github.legogit007.tvrouter.e2e), so end-to-end tests can run on the TV
        // next to the installed release app without touching it or its configs.
        debug {
            if (providers.gradleProperty("e2e").isPresent) applicationIdSuffix = ".e2e"
        }
        release {
            // -Pe2e also gives a release build its own id, so a release-speed copy
            // can be measured on the TV next to the installed app.
            if (providers.gradleProperty("e2e").isPresent) applicationIdSuffix = ".e2e"
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    // Compose for TV UI (developer.android.com/training/tv/playback/compose).
    // buildConfig: BuildConfig.DEBUG keeps debug logging out of release builds.
    // AGP 8+ no longer generates BuildConfig unless asked.
    buildFeatures {
        compose = true
        buildConfig = true
    }

    // Screenshot tests of the screen's previews (src/screenshotTest), rendered
    // on the JVM with Android's layout renderer, no TV or emulator needed.
    // Setup per developer.android.com/studio/preview/compose-screenshot-testing-with-testsuites
    // (AGP 9.5.0-alpha03 or later; experimental). The engine and its validation
    // API share one catalog version. Record on Linux, as CI checks there (the
    // Screenshot references workflow): ./gradlew updateDebugScreenshotTestDefaultTestSuite;
    // check: ./gradlew testDebugScreenshotTestDefaultTestSuite (docs/building.md).
    testOptions {
        screenshotTests.create("screenshotTest") {
            engineVersion = libs.versions.screenshot.get()
            targetVariants.add("debug")
            dependencies {
                implementation(project.dependencies.platform(libs.androidx.compose.bom))
                implementation(libs.androidx.compose.ui.tooling)
                implementation(libs.screenshot.validation.api)
            }
        }
    }

    // Lint fails the build on any warning, runs the checks that are off by
    // default, and also looks at the libraries and test sources. lint.xml
    // lists each check turned down, with the reason.
    lint {
        warningsAsErrors = true
        checkDependencies = true
        checkAllWarnings = true
        checkTestSources = true
    }

    compileOptions {
        // Built-in Kotlin takes its jvmTarget from targetCompatibility.
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

/** Puts the :testapp APK into the on-device test APK's assets, for the tests that turn routing on. */
abstract class PackTestApp : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val apk: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val assets: DirectoryProperty

    @TaskAction
    fun pack() {
        apk.singleFile.copyTo(assets.get().file("testapp.apk").asFile, overwrite = true)
    }
}

val packTestApp = tasks.register<PackTestApp>("packTestApp") {
    dependsOn(":testapp:assembleDebug")
    apk.from("../testapp/build/outputs/apk/debug/testapp-debug.apk")
}

androidComponents {
    onVariants { variant ->
        variant.androidTest?.sources?.assets?.addGeneratedSourceDirectory(packTestApp, PackTestApp::assets)
    }
}

dependencies {
    // Built from ../../golib with `gomobile bind` (see docs/building.md).
    implementation(files("libs/golib.aar"))

    // Compose for TV. Versions of everything below are in ../gradle/libs.versions.toml.
    // Mobile androidx.compose.material3 is deliberately NOT added: the
    // Compose for TV guide warns against mixing it with tv-material.
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.activity.compose)
    // The screen's state holder (RouterViewModel) and lifecycle-aware state
    // collection (collectAsStateWithLifecycle), as the architecture
    // recommendations ask (developer.android.com/topic/architecture/recommendations).
    implementation(libs.androidx.lifecycle.viewmodel)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.tv.material)
    implementation(libs.androidx.compose.ui.tooling.preview)

    // androidx.core is used directly (SharedPreferences.edit, Drawable.toBitmap,
    // String.toUri), so it is declared rather than taken from whatever the
    // libraries above pull in.
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.datastore.preferences)

    // QR code for "Send from phone" (docs/send-from-phone.md).
    implementation(libs.zxing.core)
    debugImplementation(libs.androidx.compose.ui.tooling)

    // Installs the app's Baseline Profile on devices whose app store doesn't
    // (sideloaded installs, like this app's). Already pulled in by Compose;
    // declared because Macrobenchmark needs 1.3 or later (Macrobenchmark
    // overview).
    implementation(libs.androidx.profileinstaller)

    // The Baseline Profile is generated by ../baselineprofile on the TV
    // (developer.android.com/topic/performance/baselineprofiles/create-baselineprofile)
    // and kept in src/release/generated/baselineProfiles.
    baselineProfile(project(":baselineprofile"))

    // Local JVM unit tests (src/test; developer.android.com/training/testing/local-tests).
    // JUnit 4, the runner AGP's local tests use by default. No Android
    // framework is needed: the tested code is plain Kotlin and java.io.
    testImplementation(libs.junit)

    // On-device tests (src/androidTest; developer.android.com/develop/ui/compose/testing).
    // ui-test-junit4-accessibility runs the Accessibility Test Framework's
    // checks, the ones Accessibility Scanner makes, inside the tests
    // (developer.android.com/develop/ui/compose/accessibility/testing).
    // ui-test-manifest declares the empty activity createComposeRule() hosts
    // the screen in; debug only, so it never reaches a release.
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4.accessibility)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    // The Accessibility Test Framework brings these into the test APK only,
    // which runs on the emulator or TV and is never part of the app.
    constraints {
        androidTestImplementation(libs.guava) {
            because("ATF 4.1.1 asks for guava 32.0.1 (GHSA-xxph-c9ww-hj94, fixed in 33.7.2)")
        }
        androidTestImplementation(libs.jsoup) {
            because("compose ui-test-junit4-accessibility asks for jsoup 1.23.1 (GHSA-65r4-943x-97jj, fixed in 1.23.2)")
        }
    }
    // ui-test-junit4-accessibility also carries its own guava constraint,
    // 32.0.1-android. The constraint above wins, but Gradle still reads that
    // version's metadata, so the checksum file would list an affected guava
    // that is never used. Dropping the older constraint keeps it out.
    components {
        withModule("androidx.compose.ui:ui-test-junit4-accessibility-android") {
            allVariants {
                withDependencyConstraints { removeAll { it.group == "com.google.guava" && it.name == "guava" } }
            }
        }
    }

    // Android Lint runs from its own classpath (androidLintTool), which brings in
    // some of the same advisory-affected libraries as AGP. Same fixed versions
    // and reasons as the buildscript constraints in ../build.gradle.kts. Lint runs
    // only at build time; none of this is packaged in the app.
    constraints {
        listOf(libs.guava, libs.commons.lang3, libs.httpmime)
            .plus(listOf(libs.bouncycastle.bcprov, libs.bouncycastle.bcpkix, libs.bouncycastle.bcutil))
            .forEach { add("androidLintTool", it) }
    }
}

// The SBOM of the release APK, for the release workflow to attest: the
// libraries R8 packs into the APK, which are releaseRuntimeClasspath.
// golib.aar is a file, not a module, so the workflow adds the Go modules
// linked into it, read from the built library.
tasks.cyclonedxDirectBom {
    includeConfigs = listOf("releaseRuntimeClasspath")
    projectType = Component.Type.APPLICATION
    componentName = "tv-router"
    componentVersion = android.defaultConfig.versionName
    // A dependency left out of the SBOM must fail the release, not shrink
    // the list.
    failOnUnresolvedDependencies = true
    xmlOutput.unsetConvention()
}

// The screenshot test engine and its host runtime run on the build machine
// only, and bring in an older guava through com.android.tools:common. This
// keeps them on the version the rest of the build uses. AGP creates these
// classpaths with the variants, after the dependencies block above runs, so
// the constraint is added when each one appears.
configurations.matching { it.name.endsWith("ScreenshotTestEnginesClasspath") || it.name.endsWith("ScreenshotTestHostRuntimeClasspath") }
    .configureEach { project.dependencies.constraints.add(name, libs.guava) }
