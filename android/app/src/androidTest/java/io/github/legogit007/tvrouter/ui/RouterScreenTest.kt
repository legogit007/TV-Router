package io.github.legogit007.tvrouter.ui

import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isFocused
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.pressKey
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The screen on a device, driven with D-pad keys as a remote would. Covers
 * what the JVM screenshot tests can't: focus, key handling and Back.
 */
@RunWith(AndroidJUnit4::class)
class RouterScreenTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val actions = RecordingActions()

    private fun show(state: UiState, content: @Composable () -> Unit = {}) = rule.setContent {
        TvRouterTheme {
            RouterScreen(state, { LiveStats() }, { emptyList() }, actions)
            content()
        }
    }

    /** Fails unless the focused control shows [text] (a row's title or its second line). */
    private fun assertFocusOn(text: String): SemanticsNodeInteraction = rule.onNode(isFocused()).assert(hasText(text)).assertIsDisplayed()

    @OptIn(ExperimentalTestApi::class)
    private fun press(key: Key) {
        rule.onRoot().performKeyInput { pressKey(key) }
        rule.waitForIdle()
    }

    @Test
    fun firstRunStartsOnGetStarted() {
        show(UiState(loaded = true))
        assertFocusOn("Get started")
    }

    @Test
    fun setUpTvStartsOnFirstApp() {
        show(running())
        assertFocusOn("News Player")
    }

    @Test
    fun rightEntersPaneOnChosenCountryAndBackReturns() {
        show(running())
        press(Key.DirectionRight)
        assertFocusOn(countryName("GB"))
        rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
        rule.waitForIdle()
        assertFocusOn("News Player")
    }

    @Test
    fun selectInPanePicksCountry() {
        show(running())
        press(Key.DirectionRight)
        // Options in order: Normal connection, then each country (NZ, GB).
        press(Key.DirectionUp)
        assertFocusOn(countryName("NZ"))
        press(Key.DirectionUp)
        assertFocusOn("Normal connection")
        press(Key.DirectionCenter)
        assertEquals(listOf("setCountry com.example.news null"), actions.calls)
    }

    @Test
    fun routingRowTogglesRouting() {
        show(running())
        press(Key.DirectionUp)
        assertFocusOn("Routing")
        press(Key.DirectionCenter)
        assertEquals(listOf("toggleRouting"), actions.calls)
    }

    @Test
    fun downReachesEveryLeftRow() {
        show(running())
        for (row in listOf("Sport Live", "Music", "Add an app", "Countries", "Privacy check", "Permissions", "Updates", "Diagnostics")) {
            press(Key.DirectionDown)
            assertFocusOn(row)
        }
    }
}
