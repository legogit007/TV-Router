package io.github.legogit007.tvrouter

import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isFocused
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The real app opens: the ViewModel, the stores and the Go library load on
 * this device's ABI, and the screen draws. Nothing is pressed, so routing
 * never starts and no system dialog opens.
 */
@RunWith(AndroidJUnit4::class)
class MainActivityTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    /** A fresh install: setup isn't done, so focus lands on Get started once the state has loaded. */
    @OptIn(ExperimentalTestApi::class)
    @Test
    fun opensOnGetStarted() {
        rule.onNodeWithText("TV Router").assertIsDisplayed()
        rule.waitUntilExactlyOneExists(isFocused() and hasText("Get started"), timeoutMillis = 10_000)
    }
}
