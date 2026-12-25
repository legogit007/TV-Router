package io.github.legogit007.tvrouter

import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Routing can fail while TV Router is closed: opening it says why. */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
class ClosedScreenTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    @Test
    fun problemFromBeforeItOpenedIsShown() {
        RoutingState.notice(PROBLEM)
        ActivityScenario.launch(MainActivity::class.java).use {
            rule.waitUntilExactlyOneExists(hasText(PROBLEM), timeoutMillis = 10_000)
        }
    }

    /** Solved while another app was in front: coming back mustn't show it. */
    @Test
    fun problemSolvedWhileAwayIsNotShown() {
        ActivityScenario.launch(MainActivity::class.java).use {
            it.moveToState(Lifecycle.State.CREATED)
            RoutingState.routingNotice(PROBLEM)
            rule.waitForIdle()
            RoutingState.forget(RoutingState.unseenRoutingNotices())
            it.moveToState(Lifecycle.State.RESUMED)
            rule.waitForIdle()
            rule.onNodeWithText(PROBLEM).assertDoesNotExist()
        }
    }

    @Test
    fun problemOnScreenGoesWhenSolved() {
        ActivityScenario.launch(MainActivity::class.java).use {
            RoutingState.routingNotice(PROBLEM)
            rule.waitUntilExactlyOneExists(hasText(PROBLEM), timeoutMillis = 10_000)
            RoutingState.solved(PROBLEM)
            rule.waitUntilDoesNotExist(hasText(PROBLEM), timeoutMillis = 10_000)
        }
    }

    private companion object {
        const val PROBLEM = "Routing stopped while the app was closed."
    }
}
