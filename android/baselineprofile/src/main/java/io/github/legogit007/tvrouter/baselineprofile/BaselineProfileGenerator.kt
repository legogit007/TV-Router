package io.github.legogit007.tvrouter.baselineprofile

import androidx.benchmark.macro.MacrobenchmarkScope
import androidx.benchmark.macro.junit4.BaselineProfileRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Records which code TV Router runs on its critical path, so Android compiles
 * it ahead of time at install (Baseline Profiles overview). Run with
 * `./gradlew -Pe2e :app:generateReleaseBaselineProfile`; the result lands in
 * app/src/release/generated/baselineProfiles.
 *
 * The journeys are what everyone does: open the app, move down the rail so
 * each pane is built once, and open an app. Select is only pressed in Your
 * apps, so it never turns routing on or opens a system dialog.
 */
@RunWith(AndroidJUnit4::class)
class BaselineProfileGenerator {
    @get:Rule
    val rule = BaselineProfileRule()

    // Start-up alone is also kept as the Startup Profile, which R8 uses to put
    // start-up code first in the APK (create-baselineprofile: tests related to
    // start-up go in a block with includeInStartupProfile set to true).
    @Test
    fun startup() = rule.collect(packageName = targetAppId(), includeInStartupProfile = true) {
        pressHome()
        startActivityAndWait()
    }

    // Moving through the panes goes in the Baseline Profile only: it runs after
    // start-up, so it doesn't belong at the front of the APK.
    @Test
    fun panes() = rule.collect(packageName = targetAppId()) {
        pressHome()
        startActivityAndWait()
        openAnApp()
        browsePanes()
    }
}

/** The app under test, from the module's build (`targetAppId`). */
internal fun targetAppId(): String = InstrumentationRegistry.getArguments().getString("targetAppId")
    ?: error("targetAppId instrumentation argument missing; run through Gradle")

/** Down the rail one row at a time, waiting for each pane to be drawn. */
internal fun MacrobenchmarkScope.browsePanes() {
    repeat(RAIL_ROWS) {
        device.pressDPadDown()
        device.waitForIdle()
    }
}

/**
 * Into Your apps, adding the first app offered since a fresh test copy has
 * none, then back to the rail. The added app gets no country, so nothing is
 * routed.
 */
private fun MacrobenchmarkScope.openAnApp() {
    val steps: List<() -> Unit> = listOf(
        // A fresh copy starts on Get started; the rail is then Get started, Routing, Your apps.
        { device.pressDPadDown() },
        { device.pressDPadDown() },
        { device.pressDPadRight() }, // Add an app, the only row
        { device.pressDPadCenter() }, // opens the list of apps
        { device.pressDPadCenter() }, // adds the first one and opens it
        { device.pressBack() }, // its row in Your apps
        { device.pressBack() } // the rail
    )
    for (step in steps) {
        step()
        device.waitForIdle()
    }
}

/** The rail's rows, with Get started on a fresh test copy. */
private const val RAIL_ROWS = 7
