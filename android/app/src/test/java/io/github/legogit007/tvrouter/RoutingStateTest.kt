package io.github.legogit007.tvrouter

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
        RoutingState.stopped(null)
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
        val before = RoutingState.recentLog().size
        repeat(RoutingState.RECENT_LINES + 25) { RoutingState.log("line $it") }
        val recent = RoutingState.recentLog()
        assertEquals(RoutingState.RECENT_LINES, recent.size)
        assertEquals("line ${RoutingState.RECENT_LINES + 24}", recent.last())
        assertTrue(before <= RoutingState.RECENT_LINES)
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
