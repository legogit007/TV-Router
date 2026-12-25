package io.github.legogit007.tvrouter

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class RoutingStateTest {
    private val logcat = mutableListOf<String>()

    @Before fun setUp() {
        RoutingState.logcat = { synchronized(logcat) { logcat += it } }
        RoutingState.clearLog()
        RoutingState.stopped(null)
        runBlocking { withTimeoutOrNull(100) { RoutingState.notices.first() } }
    }

    @After fun tearDown() {
        RoutingState.stopped(null)
    }

    @Test fun stoppedClearsEverything() {
        RoutingState.setPhase(RoutingState.Phase.ON)
        RoutingState.setApps(listOf("a"), listOf("b"), listOf("c"))
        RoutingState.stopped(null)
        val s = RoutingState.snapshot.value
        assertNull(s.router)
        assertEquals(RoutingState.Phase.OFF, s.phase)
        assertTrue(s.blocked.isEmpty() && s.blockedPrivacy.isEmpty() && s.filteredHome.isEmpty())
    }

    @Test fun setAppsKeepsThePhase() {
        RoutingState.setPhase(RoutingState.Phase.UPDATING)
        RoutingState.setApps(listOf("tv.app"), emptyList(), listOf("home.app"))
        assertEquals(RoutingState.Phase.UPDATING, RoutingState.phase)
        assertEquals(listOf("tv.app"), RoutingState.blocked)
        assertEquals(listOf("home.app"), RoutingState.filteredHome)
    }

    @Test fun recentLogKeepsTheNewestLines() {
        repeat(RoutingState.RECENT_LINES + 25) { RoutingState.log("line $it") }
        val recent = RoutingState.recentLog()
        assertEquals(RoutingState.RECENT_LINES, recent.size)
        assertEquals("line ${RoutingState.RECENT_LINES + 24}", recent.last())
    }

    @Test fun logGoesToLogcatHook() {
        RoutingState.log("hello")
        assertTrue(synchronized(logcat) { "hello" in logcat })
    }

    @Test fun noticeIsShownAndLogged() = runBlocking {
        val notice = async(start = CoroutineStart.UNDISPATCHED) { RoutingState.notices.first() }
        val logged = async(start = CoroutineStart.UNDISPATCHED) { RoutingState.log.first() }
        RoutingState.notice("Routing couldn't start")
        withTimeout(5_000) {
            assertEquals("Routing couldn't start", notice.await())
            assertEquals("Routing couldn't start", logged.await())
        }
    }

    /** Routing can fail while the app is closed: opening it must say why. */
    @Test fun noticeWaitsForTheScreen() = runBlocking {
        RoutingState.notice("Routing couldn't start")
        withTimeout(5_000) { assertEquals("Routing couldn't start", RoutingState.notices.first()) }
        assertNull("shown once", withTimeoutOrNull(100) { RoutingState.notices.first() })
    }

    @Test fun noticesThatWaitedAreShownTogether() = runBlocking {
        listOf("No config: India.", "No config: India.", "Lists updated.").forEach(RoutingState::notice)
        withTimeout(5_000) { assertEquals("No config: India. Lists updated.", RoutingState.notices.first()) }
    }

    /** Routing works again before anybody looked: only what still holds is shown. */
    @Test fun solvedRoutingProblemIsNotShown() = runBlocking {
        RoutingState.routingNotice("The VPN was interrupted.")
        RoutingState.notice("Lists updated.")
        val before = RoutingState.unseenRoutingNotices()
        RoutingState.routingNotice("No config: India.")
        RoutingState.forget(before)
        withTimeout(5_000) { assertEquals("Lists updated. No config: India.", RoutingState.notices.first()) }
    }

    @Test fun logStartsWithTheLinesBeforeTheScreenOpened() = runBlocking {
        RoutingState.log("one")
        RoutingState.log("two")
        withTimeout(5_000) { assertEquals(listOf("one", "two"), RoutingState.log.take(2).toList()) }
        RoutingState.clearLog()
        assertTrue(RoutingState.recentLog().isEmpty())
    }

    @Test fun phaseChangeTellsTheScreen() = runBlocking {
        val change = async(start = CoroutineStart.UNDISPATCHED) { RoutingState.changes.first() }
        RoutingState.setPhase(RoutingState.Phase.STARTING)
        withTimeout(5_000) { change.await() }
        assertEquals(RoutingState.Phase.STARTING, RoutingState.phase)
    }

    @Test fun emittingWithNobodyListeningNeverBlocks() {
        // tryEmit on a buffered flow with no collector: must return at once
        // from any thread, as the Go library's log callback needs.
        repeat(10_000) { RoutingState.log("no reader $it") }
        repeat(100) { RoutingState.stateChanged() }
    }
}
