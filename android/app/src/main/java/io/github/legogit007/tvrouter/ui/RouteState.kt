package io.github.legogit007.tvrouter.ui

/** What an app's route is doing, as the route line shows it. */
internal enum class RouteState { CONNECTED, CONNECTING, NO_NETWORK, NOT_RESPONDING, BLOCKED_PRIVACY, ROUTING_OFF, NORMAL }

/** How a route's line is drawn. A shape for each kind of state, so it never relies on colour. */
internal enum class LineStyle { SOLID, DASHED, BROKEN, NONE }

/** [silent]: countries whose server stopped answering (LiveStats.notResponding). Their tunnels are up, but nothing comes back. */
internal fun UiApp.routeState(routingOn: Boolean, phase: RoutingPhase, silent: List<String> = emptyList()): RouteState =
    routeState(country != null, blocked, blockedPrivacy, routingOn, phase, country in silent)

internal fun routeState(
    hasCountry: Boolean,
    blocked: Boolean,
    blockedPrivacy: Boolean,
    routingOn: Boolean,
    phase: RoutingPhase,
    silent: Boolean = false
): RouteState = when {
    !hasCountry -> RouteState.NORMAL

    // Before routingOn, which is still false while routing starts.
    phase == RoutingPhase.STARTING -> RouteState.CONNECTING

    !routingOn -> RouteState.ROUTING_OFF

    blockedPrivacy -> RouteState.BLOCKED_PRIVACY

    // Before blocked, which still describes the country the app had until the change is done.
    phase == RoutingPhase.UPDATING -> RouteState.CONNECTING

    blocked -> RouteState.NO_NETWORK

    silent -> RouteState.NOT_RESPONDING

    else -> RouteState.CONNECTED
}

internal fun RouteState.lineStyle(): LineStyle = when (this) {
    RouteState.CONNECTED -> LineStyle.SOLID
    RouteState.CONNECTING, RouteState.ROUTING_OFF -> LineStyle.DASHED
    RouteState.NO_NETWORK, RouteState.NOT_RESPONDING, RouteState.BLOCKED_PRIVACY -> LineStyle.BROKEN
    RouteState.NORMAL -> LineStyle.NONE
}

/** The apps that share one destination: a country, or the normal connection (null). */
internal class RouteGroup(val country: String?, val state: RouteState, val apps: List<UiApp>)

/**
 * The apps by destination, countries first. An app blocked for privacy breaks
 * its own line in Your apps, and is marked in the picture of routes; its
 * country's line breaks only when every app on it is blocked that way, since
 * the others still connect.
 */
internal fun routeGroups(apps: List<UiApp>, routingOn: Boolean, phase: RoutingPhase, silent: List<String>): List<RouteGroup> =
    apps.groupBy { it.country }.map { (country, group) ->
        val states = group.map { it.routeState(routingOn, phase, silent) }
        RouteGroup(country, states.firstOrNull { it != RouteState.BLOCKED_PRIVACY } ?: states.first(), group)
    }.sortedBy { it.country == null }
