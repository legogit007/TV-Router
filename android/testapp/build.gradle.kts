// An app with no code, for TV Router's own on-device tests: ReinstallTest
// (app/src/androidTest) installs and removes it while routing is on. It is
// packed into the test APK only, never into TV Router.
plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "io.github.legogit007.tvrouter.testapp"
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        minSdk = 29
        targetSdk = 37
    }
}

// Lint runs for this module too, from its own androidLintTool classpath:
// same constraints and reasons as in ../app/build.gradle.kts.
dependencies {
    constraints {
        listOf(libs.guava, libs.commons.lang3, libs.httpmime)
            .plus(listOf(libs.bouncycastle.bcprov, libs.bouncycastle.bcpkix, libs.bouncycastle.bcutil))
            .forEach { add("androidLintTool", it) }
    }
}
