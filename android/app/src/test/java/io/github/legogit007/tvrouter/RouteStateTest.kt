package io.github.legogit007.tvrouter

import io.github.legogit007.tvrouter.ui.LineStyle
import io.github.legogit007.tvrouter.ui.RouteState
import io.github.legogit007.tvrouter.ui.RoutingPhase
import io.github.legogit007.tvrouter.ui.drawInDelayMs
import io.github.legogit007.tvrouter.ui.drawInProgress
import io.github.legogit007.tvrouter.ui.lineStyle
import io.github.legogit007.tvrouter.ui.routeState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** What each app's route shows, and when its line draws. */
class RouteStateTest {
    private fun state(
        phase: RoutingPhase,
        on: Boolean = phase == RoutingPhase.ON || phase == RoutingPhase.UPDATING,
        country: Boolean = true,
        blocked: Boolean = false,
        privacy: Boolean = false
    ) = routeState(country, blocked, privacy, on, phase)

    @Test
    fun routeFollowsRouting() {
        assertEquals(RouteState.CONNECTED, state(RoutingPhase.ON))
        assertEquals(RouteState.ROUTING_OFF, state(RoutingPhase.OFF))
        assertEquals(RouteState.CONNECTING, state(RoutingPhase.UPDATING))
        // routingOn is still false while routing starts.
        assertEquals(RouteState.CONNECTING, state(RoutingPhase.STARTING, on = false))
    }

    @Test
    fun blockedAppsNeverLookConnected() {
        assertEquals(RouteState.NO_NETWORK, state(RoutingPhase.ON, blocked = true))
        // Another country was just chosen: not yet known to be blocked.
        assertEquals(RouteState.CONNECTING, state(RoutingPhase.UPDATING, blocked = true))
        for (phase in listOf(RoutingPhase.ON, RoutingPhase.UPDATING)) {
            assertEquals(RouteState.BLOCKED_PRIVACY, state(phase, privacy = true))
            // Privacy is the one you can fix, so it wins.
            assertEquals(RouteState.BLOCKED_PRIVACY, state(phase, blocked = true, privacy = true))
        }
    }

    @Test
    fun silentServerIsNotConnected() {
        assertEquals(RouteState.NOT_RESPONDING, routeState(true, false, false, true, RoutingPhase.ON, silent = true))
        assertEquals(RouteState.ROUTING_OFF, routeState(true, false, false, false, RoutingPhase.OFF, silent = true))
    }

    @Test
    fun noCountryIsAlwaysNormal() {
        for (phase in RoutingPhase.entries) assertEquals(RouteState.NORMAL, state(phase, country = false, blocked = true))
    }

    @Test
    fun onlyAConnectedRouteIsSolid() {
        assertEquals(listOf(RouteState.CONNECTED), RouteState.entries.filter { it.lineStyle() == LineStyle.SOLID })
        assertEquals(
            listOf(RouteState.NO_NETWORK, RouteState.NOT_RESPONDING, RouteState.BLOCKED_PRIVACY),
            RouteState.entries.filter { it.lineStyle() == LineStyle.BROKEN }
        )
    }

    @Test
    fun linesDrawOneAfterAnotherAndAllFinish() {
        assertEquals(listOf(0, 120, 320, 320), listOf(0, 3, 8, 50).map(::drawInDelayMs))
        assertEquals(0f, drawInProgress(0f, 0), 0f)
        assertEquals(0f, drawInProgress(100f, 3), 0f)
        assertTrue(drawInProgress(200f, 3) in 0.01f..0.99f)
        assertEquals(1f, drawInProgress(670f, 50), 0f)
    }
}
