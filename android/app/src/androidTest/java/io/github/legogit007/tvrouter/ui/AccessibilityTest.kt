package io.github.legogit007.tvrouter.ui

import androidx.activity.ComponentActivity
import androidx.annotation.RequiresApi
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.FontScale
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isFocused
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import androidx.compose.ui.text.TextLayoutResult
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import io.github.legogit007.tvrouter.AllLicences
import io.github.legogit007.tvrouter.R
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * What a screen reader and large text depend on: headings, every header
 * reachable with TalkBack on (TalkBack on TV only reads what has D-pad
 * focus), labelled controls, the Accessibility Test Framework's checks on
 * every pane (developer.android.com/develop/ui/compose/accessibility/testing),
 * and the screen still working at the largest text size.
 */
@RunWith(AndroidJUnit4::class)
class AccessibilityTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private var dest by mutableStateOf<Dest>(Dest.Routing)
    private var fontScale by mutableStateOf(1f)

    /**
     * The screen as the app draws it, with [screenReader] standing in for
     * TalkBack being on. [pinned]: show [dest]'s pane with nothing focused,
     * as the previews do; otherwise focus starts where the app puts it.
     */
    private fun show(state: UiState, screenReader: Boolean = false, pinned: Boolean = true) = rule.setContent {
        DeviceConfigurationOverride(DeviceConfigurationOverride.FontScale(fontScale)) {
            CompositionLocalProvider(LocalScreenReader provides screenReader) {
                TvRouterTheme {
                    key(dest) {
                        RouterScreenContent(state, { LiveStats() }, { listOf("Routing on.") }, RecordingActions(), dest.takeIf { pinned })
                    }
                }
            }
        }
    }

    @OptIn(ExperimentalTestApi::class)
    private fun press(key: Key) {
        rule.onRoot().performKeyInput { pressKey(key) }
        rule.waitForIdle()
    }

    private fun assertFocusOn(matcher: SemanticsMatcher) = rule.onNode(isFocused()).assert(matcher).assertIsDisplayed()

    private fun heading(text: String) = rule.onNode(isHeading() and hasText(text)).assertExists()

    @Test
    fun titlesAndGroupsAreHeadings() {
        show(running())
        heading("TV Router")
        heading("Routing")
        heading("Ads and trackers")
    }

    /** TalkBack on: Up from a pane's first control reads its group, the routes and the pane's title. */
    @Test
    fun screenReaderReachesHeaders() {
        show(running(), screenReader = true, pinned = false)
        press(Key.DirectionUp) // from Your apps to Routing
        press(Key.DirectionRight) // from Routing into its pane
        assertFocusOn(hasText("Block ads and trackers"))
        press(Key.DirectionUp)
        assertFocusOn(isHeading() and hasText("Ads and trackers"))
        press(Key.DirectionUp)
        assertFocusOn(
            hasContentDescription("United Kingdom, Connected: News Player") and hasContentDescription("New Zealand, Connected: Sport Live")
        )
        press(Key.DirectionUp)
        assertFocusOn(isHeading() and hasText("Routing"))
    }

    /** TalkBack on: it reads long text whole, so Down moves on from it instead of scrolling with nothing to say. */
    @Test
    fun screenReaderMovesOnFromLongText() {
        val notes = (1..46).joinToString("\n") { "Change $it in this release, and what it means for you." }
        val state = running().let { it.copy(update = it.update.copy(available = "9.9.9", canInstall = true, notes = notes)) }
        show(state, screenReader = true, pinned = false)
        for (stop in listOf("Diagnostics", notes)) {
            var presses = 0
            val reached = isFocused() and hasText(stop)
            while (rule.onAllNodes(reached).fetchSemanticsNodes().isEmpty() && presses++ < 20) press(Key.DirectionDown)
            assertFocusOn(hasText(stop))
            if (stop != notes) press(Key.DirectionRight)
        }
        press(Key.DirectionDown)
        assertFocusOn(!hasText(notes))
    }

    /** TalkBack on: Up from the top of the left list reaches the app's name and routing status. */
    @Test
    fun screenReaderReachesStatus() {
        show(running(), screenReader = true, pinned = false)
        repeat(2) { press(Key.DirectionUp) }
        assertFocusOn(isHeading() and hasText("TV Router") and hasText("Routing on"))
    }

    /** TalkBack on: a licence is read paragraph by paragraph, and Up from the first reaches its title. */
    @Test
    fun screenReaderReadsALicence() {
        show(running(), screenReader = true, pinned = false)
        var presses = 0
        while (rule.onAllNodes(isFocused() and hasText("Diagnostics")).fetchSemanticsNodes().isEmpty() && presses++ < 10) {
            press(Key.DirectionDown)
        }
        press(Key.DirectionRight)
        while (rule.onAllNodes(isFocused() and hasText("Licences")).fetchSemanticsNodes().isEmpty() && presses++ < 40) {
            press(Key.DirectionDown)
        }
        press(Key.DirectionCenter)
        rule.waitUntil(5_000) { rule.onAllNodes(isFocused() and hasText("TV Router’s licence")).fetchSemanticsNodes().isNotEmpty() }
        press(Key.DirectionCenter)
        assertFocusOn(hasText("Copyright © 2026 legogit007"))
        press(Key.DirectionDown)
        assertFocusOn(hasText("ABSOLUTELY NO WARRANTY", substring = true))
        repeat(2) { press(Key.DirectionUp) }
        assertFocusOn(isHeading() and hasText("TV Router’s licence"))
    }

    /** TalkBack on: How it works is read title by title and text by text. */
    @Test
    fun screenReaderReadsHowItWorks() {
        show(running(), screenReader = true, pinned = false)
        for (stop in listOf("Diagnostics", "How it works")) {
            var presses = 0
            while (rule.onAllNodes(isFocused() and hasText(stop)).fetchSemanticsNodes().isEmpty() && presses++ < 40) {
                press(Key.DirectionDown)
            }
            press(if (stop == "Diagnostics") Key.DirectionRight else Key.DirectionCenter)
        }
        assertFocusOn(isHeading() and hasText("Routing"))
        press(Key.DirectionDown)
        assertFocusOn(hasText(rule.activity.getString(R.string.routing_explainer)))
        repeat(2) { press(Key.DirectionUp) }
        assertFocusOn(isHeading() and hasText("How it works"))
    }

    @Test
    fun keyFieldIsLabelled() {
        show(running().copy(editingKey = true))
        rule.onNode(hasSetTextAction()).assert(hasContentDescription("proxycheck.io key"))
        rule.onNode(SemanticsMatcher.keyIsDefined(SemanticsProperties.PaneTitle)).assertExists()
    }

    // Compose runs these checks on Android 14 (API 34) and later; CI's
    // Android TV emulator is newer.
    @SdkSuppress(minSdkVersion = 34)
    @Test
    fun everyPanePassesAccessibilityChecks() = checkEveryPane()

    /** 2.0 is the largest text size Android offers. */
    @SdkSuppress(minSdkVersion = 34)
    @Test
    fun everyPanePassesAccessibilityChecksAtLargestText() {
        fontScale = 2f
        checkEveryPane()
    }

    /** At the largest text size every left row can still be reached and is on screen when focused. */
    @Test
    fun largestTextKeepsEveryRowReachable() {
        fontScale = 2f
        show(running(), pinned = false)
        press(Key.DirectionUp)
        for (row in listOf("Routing", "Your apps", "Countries", "Privacy check", "Permissions", "Diagnostics")) {
            assertFocusOn(hasText(row))
            press(Key.DirectionDown)
        }
    }

    /** At the largest text size an app still opens on its own country, not on Normal connection above it. */
    @Test
    fun largestTextOpensAnAppOnItsCountry() {
        fontScale = 2f
        show(running(), pinned = false)
        press(Key.DirectionRight)
        press(Key.DirectionCenter)
        assertFocusOn(hasText(countryName("GB")))
    }

    /** At the largest text size the picture of routes can fill the pane; Right still reaches the controls under it. */
    @Test
    fun largestTextEntersTheRoutingPane() {
        fontScale = 2f
        val s = running()
        show(
            s.copy(
                countries = listOf("FR", "GB", "JP", "NZ"),
                apps = s.apps + listOf("FR", "JP").map { s.apps[0].copy(pkg = "com.example.$it", label = it, country = it) }
            ),
            pinned = false
        )
        press(Key.DirectionUp) // to Routing
        press(Key.DirectionRight)
        assertFocusOn(hasText("Block ads and trackers"))
    }

    /**
     * At the largest text size the info strip grows past the two lines it
     * keeps at the default size, so more of a long explanation shows, and the
     * focused row stays on screen above it.
     */
    @Test
    fun largestTextGrowsTheInfoStrip() {
        fontScale = 2f
        show(running(), pinned = false)
        press(Key.DirectionUp) // to Routing
        press(Key.DirectionRight) // into its pane: Block ads and trackers
        assertFocusOn(hasText("Block ads and trackers"))
        val explainer = rule.activity.getString(R.string.blocking_explainer)
        val node = rule.onNodeWithText(explainer, useUnmergedTree = true).assertIsDisplayed().fetchSemanticsNode()
        val layouts = mutableListOf<TextLayoutResult>()
        node.config[SemanticsActions.GetTextLayoutResult].action!!.invoke(layouts)
        val lines = layouts.single().lineCount
        assertTrue("explanation shows $lines lines", lines > 4)
    }

    @RequiresApi(34)
    private fun checkEveryPane() {
        show(running())
        rule.enableAccessibilityChecks()
        val licences = Dest.Licences(AllLicences.read(rule.activity.assets, "TV Router’s licence", "Notice", "Lists"))
        val panes = listOf(
            Dest.Routing,
            Dest.Apps,
            Dest.App("com.example.news"),
            Dest.Add,
            Dest.Countries,
            Dest.Privacy,
            Dest.Permissions,
            Dest.Diagnostics,
            Dest.HowItWorks,
            licences,
            Dest.LicenceText(licences.all.own, licences)
        )
        for (d in panes) {
            dest = d
            rule.waitForIdle()
            rule.onRoot().tryPerformAccessibilityChecks()
        }
    }
}
