package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.tv.material3.Icon
import androidx.tv.material3.LocalContentColor
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.R

/*
 * The route line: an app's route drawn from the TV to its country, as in the
 * README's picture. Three sizes: a row in Your apps, the top of an app's pane,
 * and the Routing pane's picture of every route. The drawing is never the only
 * way to know: the words next to it, or the row's spoken phrase, say the same.
 */

/** Digits of one width, so a number doesn't shift its neighbours as it changes. */
internal fun TextStyle.tabular(): TextStyle = copy(fontFeatureSettings = "tnum")

/** What the route is doing, in a few words that fit under the app's name. */
@Composable
internal fun routeWords(state: RouteState, filteredHome: Boolean): String = stringResource(
    when (state) {
        RouteState.CONNECTED -> R.string.country_connected_short
        RouteState.CONNECTING -> R.string.route_connecting
        RouteState.NO_NETWORK -> R.string.route_no_network
        RouteState.NOT_RESPONDING -> R.string.route_not_responding
        RouteState.BLOCKED_PRIVACY -> R.string.route_privacy
        RouteState.ROUTING_OFF -> R.string.status_off
        RouteState.NORMAL -> if (filteredHome) R.string.normal_connection_filtered else R.string.normal_connection
    }
)

/** Why a route isn't connected and what to do about it, for the app's own pane; null when it is. [dnsDown]: only the link's DNS server is silent. */
@Composable
internal fun routeHelp(app: UiApp, state: RouteState, dnsDown: Boolean, hasConfig: Boolean): String? {
    val country = countryName(app.country.orEmpty())
    return when (state) {
        RouteState.NO_NETWORK ->
            stringResource(if (hasConfig) R.string.route_help_no_network else R.string.route_help_no_config, country)

        RouteState.NOT_RESPONDING ->
            stringResource(if (dnsDown) R.string.route_help_dns_not_responding else R.string.route_help_not_responding, country)

        RouteState.BLOCKED_PRIVACY -> stringResource(R.string.route_help_privacy)

        RouteState.ROUTING_OFF -> stringResource(R.string.route_help_off)

        RouteState.CONNECTING -> stringResource(R.string.route_connecting)

        RouteState.CONNECTED, RouteState.NORMAL -> null
    }
}

/** A row's spoken phrase: "News Player, routed via United Kingdom, 4.2 Mbit/s". */
@Composable
internal fun appRowDescription(app: UiApp, state: RouteState, speed: String?, idle: Boolean): String {
    val country = app.country?.let { countryName(it) }
    val route = when {
        country == null -> routeWords(state, app.filteredHome)
        state == RouteState.NO_NETWORK -> stringResource(R.string.blocked_country, country)
        state == RouteState.CONNECTED -> stringResource(R.string.route_via, country)
        else -> stringResource(R.string.app_row_description, country, routeWords(state, app.filteredHome))
    }
    val phrase = stringResource(R.string.app_row_description, app.label, route)
    val more = speed ?: if (idle) stringResource(R.string.country_waiting) else null
    return if (more == null) phrase else stringResource(R.string.app_row_description, phrase, more)
}

/** The line's colour: brand for a live route, red for a broken one, grey while there is none. */
@Composable
private fun routeColor(style: LineStyle, focused: Boolean): Color {
    val cs = MaterialTheme.colorScheme
    return when {
        // Darker tones of the same colours, for the near-white focused row.
        focused && style == LineStyle.SOLID -> cs.inversePrimary

        focused && style == LineStyle.BROKEN -> cs.errorContainer

        focused -> LocalContentColor.current

        style == LineStyle.SOLID -> cs.primary

        style == LineStyle.BROKEN -> cs.error

        else -> cs.onSurfaceVariant
    }
}

/**
 * Strokes [path], which must run left to right from [from] to [to] and be
 * symmetric, so it passes through the point halfway: how much of it is drawn, and
 * the gap in a broken one, are clips along x, so animating them allocates and
 * measures nothing. While it's being drawn, the part still to come stays
 * [ahead]'s dashes, so the live line visibly replaces the waiting one.
 */
private fun DrawScope.route(
    path: Path,
    color: Color,
    stroke: Stroke,
    ahead: Stroke,
    from: Offset,
    to: Offset,
    progress: Float,
    broken: Float
) {
    val end = from.x + (to.x - from.x) * progress
    if (progress < 1f) clipRect(left = end) { drawPath(path, color, style = ahead) }
    val centre = (from + to) / 2f
    val middle = centre.x
    val gap = 9.dp.toPx() * broken
    if (gap == 0f) {
        clipRect(right = end) { drawPath(path, color, style = stroke) }
        return
    }
    clipRect(right = minOf(end, middle - gap)) { drawPath(path, color, style = stroke) }
    if (end > middle + gap) clipRect(left = middle + gap, right = end) { drawPath(path, color, style = stroke) }
    // A cross in the gap: broken, not just far apart.
    val r = 4.dp.toPx() * broken
    drawLine(color, centre - Offset(r, r), centre + Offset(r, r), stroke.width)
    drawLine(color, centre - Offset(r, -r), centre + Offset(r, -r), stroke.width)
}

private fun stroke(style: LineStyle, width: Float, unit: Float) = Stroke(
    width,
    pathEffect = if (style == LineStyle.DASHED) PathEffect.dashPathEffect(floatArrayOf(6 * unit, 5 * unit)) else null
)

/** A straight route filling its width, starting at a dot. */
@Composable
private fun StraightRoute(style: LineStyle, color: Color, progress: () -> Float, modifier: Modifier) {
    val broken = rememberBreak(style == LineStyle.BROKEN)
    Spacer(
        modifier.drawWithCache {
            val dot = 4.dp.toPx()
            val from = Offset(dot, size.height / 2)
            val to = Offset(size.width, size.height / 2)
            val path = Path().apply {
                moveTo(from.x, from.y)
                lineTo(to.x, to.y)
            }
            val stroke = stroke(style, 2.dp.toPx(), 1.dp.toPx())
            val ahead = stroke(LineStyle.DASHED, 2.dp.toPx(), 1.dp.toPx())
            onDrawBehind {
                drawCircle(color, dot, from)
                route(path, color, stroke, ahead, from, to, if (style == LineStyle.SOLID) progress() else 1f, broken.value)
            }
        }
    )
}

/** The country's two-letter code in a ring: the end of its route. The name next to it is what's read out. */
@Composable
internal fun CountryChip(code: String, color: Color, focused: Boolean, modifier: Modifier = Modifier) {
    Box(
        modifier
            .border(2.dp, color, RoundedCornerShape(10.dp))
            .widthIn(min = 40.dp)
            .padding(horizontal = 8.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            code,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold,
            color = if (focused) LocalContentColor.current else MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.clearAndSetSemantics {}
        )
    }
}

/**
 * The right half of an app's row: its line, then where it goes. The widths
 * are fixed, so the lines, codes and names of all rows line up in columns.
 * At large text sizes the line and the code give way and the name keeps its
 * room; the words under the app's name still say what the route is doing.
 */
@Composable
internal fun RouteLineCompact(country: String, state: RouteState, focused: Boolean, progress: () -> Float) {
    val color = routeColor(state.lineStyle(), focused)
    val large = LocalDensity.current.fontScale > 1.3f
    Row(
        Modifier.width(if (large) 200.dp else 280.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (!large) StraightRoute(state.lineStyle(), color, progress, Modifier.weight(1f).height(24.dp))
        if (!large) CountryChip(country, color, focused)
        Text(
            countryName(country),
            style = MaterialTheme.typography.titleSmall,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = if (large) Modifier.weight(1f) else Modifier.padding(start = 12.dp).width(116.dp)
        )
    }
}

/** The choice under Connect through that has focus; null for the normal connection. */
internal data class Aim(val country: String?)

/**
 * The top of an app's pane: its route, the ads and trackers turned away on it
 * as a branch that ends in a block mark, and when it isn't connected, why and
 * what to do. While a choice under Connect through has focus, the line is
 * aimed there, so you see the route before you pick it.
 */
@Composable
internal fun RouteLineDetail(
    app: UiApp,
    state: RouteState,
    dnsDown: Boolean,
    hasConfig: Boolean,
    aim: Aim?,
    trackersBlocked: Int,
    focused: Boolean,
    progress: () -> Float
) {
    // Aimed at another choice, the line shows it dashed: where the app would go, not yet connected.
    val aimed = aim != null && aim.country != app.country
    val destination = if (aimed) aim.country else app.country
    val style = if (aimed) LineStyle.DASHED else state.lineStyle()
    val color = routeColor(style, focused)
    val rowHeight = with(LocalDensity.current) { 32.sp.toDp() }
    Column {
        Row(Modifier.height(rowHeight), verticalAlignment = Alignment.CenterVertically) {
            StraightRoute(style, color, progress, Modifier.weight(1f).fillMaxHeight())
            destination?.let { CountryChip(it, color, focused) }
            Text(
                destination?.let { countryName(it) } ?: stringResource(R.string.normal_connection),
                style = MaterialTheme.typography.titleMedium,
                color = if (focused) Color.Unspecified else MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 12.dp).widthIn(max = 220.dp)
            )
        }
        if (trackersBlocked > 0) {
            // Neutral: error colour is for a route that needs you, and this is blocking doing its job.
            val mark = if (focused) LocalContentColor.current else MaterialTheme.colorScheme.onSurfaceVariant
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Spacer(
                    Modifier.size(width = 72.dp, height = 28.dp).drawWithCache {
                        val r = 7.dp.toPx()
                        val centre = Offset(size.width - r - 1.dp.toPx(), size.height / 2)
                        // Leaves the line above, which runs through the middle of its row.
                        val branch = Path().apply {
                            moveTo(24.dp.toPx(), -rowHeight.toPx() / 2)
                            cubicTo(38.dp.toPx(), -rowHeight.toPx() / 2, 32.dp.toPx(), centre.y, centre.x - r, centre.y)
                        }
                        val stroke = Stroke(2.dp.toPx())
                        val d = r * 0.7f
                        onDrawBehind {
                            drawPath(branch, mark, style = stroke)
                            drawCircle(mark, r, centre, style = stroke)
                            drawLine(mark, centre - Offset(d, d), centre + Offset(d, d), stroke.width)
                        }
                    }
                )
                Text(
                    pluralStringResource(R.plurals.route_trackers_blocked, trackersBlocked, trackersBlocked),
                    style = MaterialTheme.typography.bodyMedium.tabular()
                )
            }
        }
        routeHelp(app, state, dnsDown, hasConfig)?.let {
            val broken = state.lineStyle() == LineStyle.BROKEN
            Text(
                it,
                style = MaterialTheme.typography.bodyMedium,
                color = when {
                    focused -> Color.Unspecified
                    broken -> MaterialTheme.colorScheme.error
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                },
                modifier = Modifier.padding(top = 4.dp)
            )
        }
    }
}

/** How many destinations the picture shows before "N more". */
private const val MAX_ROUTES = 4

/** How many app icons a destination shows before "+N". */
private const val MAX_ICONS = 3

/**
 * Every route at once, on the Routing pane: the TV, and a line to each
 * destination in use with the apps that take it. This is where routing is
 * turned on, so it's where the routes draw themselves. Grouped by
 * destination, not by app, so lines never cross however many apps there are.
 */
@Composable
internal fun RouteMap(state: UiState, stats: () -> LiveStats, reveal: RouteReveal) {
    val silent by rememberLive(stats) { it.notResponding }
    // With a screen reader on, text has to take focus to be read (see LocalScreenReader).
    if (LocalScreenReader.current) {
        Readable { RouteMapContent(state, silent, reveal, LocalContentColor.current == MaterialTheme.colorScheme.inverseOnSurface) }
    } else {
        Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) { RouteMapContent(state, silent, reveal, focused = false) }
    }
}

@Composable
private fun RouteMapContent(state: UiState, silent: List<String>, reveal: RouteReveal, focused: Boolean) {
    val groups = routeGroups(state.apps, state.routingOn, state.phase, silent)
    val large = LocalDensity.current.fontScale > 1.3f
    val drawing = if (large) 120.dp else 200.dp
    val shown = if (groups.size > MAX_ROUTES) groups.take(MAX_ROUTES - 1) else groups
    val quiet = if (focused) LocalContentColor.current else MaterialTheme.colorScheme.onSurfaceVariant
    Column {
        Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
            Box(Modifier.width(drawing).fillMaxHeight()) {
                shown.forEachIndexed { i, g -> MapRoute(g, i, shown.size, reveal, routeColor(g.state.lineStyle(), focused)) }
                Spacer(Modifier.fillMaxHeight().width(TvWidth).drawBehind { tv(quiet) })
            }
            Column(Modifier.weight(1f)) {
                shown.forEach { g ->
                    val name = g.country?.let { countryName(it) } ?: stringResource(R.string.normal_connection)
                    val words = routeWords(g.state, filteredHome = false)
                    // The picture in words, naming any app that differs from its line.
                    val apps = g.apps.map { app ->
                        val own = app.routeState(state.routingOn, state.phase, silent)
                        if (own == g.state) app.label else stringResource(R.string.app_row_description, app.label, routeWords(own, false))
                    }
                    val spoken = stringResource(
                        R.string.route_map_row,
                        if (g.country == null) name else stringResource(R.string.app_row_description, name, words),
                        apps.joinToString("; ")
                    )
                    Row(
                        Modifier.fillMaxWidth().weight(1f).heightIn(min = 40.dp).clearAndSetSemantics { contentDescription = spoken },
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        g.country?.let { CountryChip(it, routeColor(g.state.lineStyle(), focused), focused) }
                        Text(
                            name,
                            style = MaterialTheme.typography.titleSmall,
                            color = if (focused || g.country == null) quiet else MaterialTheme.colorScheme.onSurface,
                            maxLines = if (large) 2 else 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            g.apps.take(MAX_ICONS).forEach { app ->
                                val stopped = g.state.lineStyle() == LineStyle.SOLID &&
                                    app.routeState(state.routingOn, state.phase, silent) != g.state
                                MapIcon(app, stopped)
                            }
                            if (g.apps.size > MAX_ICONS) {
                                Text("+" + (g.apps.size - MAX_ICONS), style = MaterialTheme.typography.labelLarge, color = quiet)
                            }
                        }
                    }
                }
            }
        }
        if (groups.size > shown.size) {
            val more = groups.size - shown.size
            Text(
                pluralStringResource(R.plurals.route_more, more, more),
                style = MaterialTheme.typography.bodyMedium,
                color = quiet,
                modifier = Modifier.padding(start = drawing)
            )
        }
    }
}

/** An app on its route; [stopped]: the route is up but this app isn't let onto it, so it's dimmed and marked. */
@Composable
private fun MapIcon(app: UiApp, stopped: Boolean) {
    Box {
        Box(Modifier.alpha(if (stopped) 0.4f else 1f)) { AppIcon(app.icon, 32.dp) }
        if (stopped) {
            Icon(
                painterResource(R.drawable.ic_warning),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
                modifier = Modifier.align(Alignment.BottomEnd).size(16.dp)
            )
        }
    }
}

private val TvWidth = 44.dp

/** One curve from the TV to the middle of destination row [index] of [count] equal rows. */
@Composable
private fun MapRoute(group: RouteGroup, index: Int, count: Int, reveal: RouteReveal, color: Color) {
    val style = group.state.lineStyle()
    val broken = rememberBreak(style == LineStyle.BROKEN)
    Spacer(
        Modifier.fillMaxWidth().fillMaxHeight().drawWithCache {
            val from = Offset(TvWidth.toPx(), size.height / 2)
            // Stops short of a name with no code in front of it.
            val to = Offset(size.width - if (group.country == null) 12.dp.toPx() else 0f, size.height * (index + 0.5f) / count)
            val bend = (to.x - from.x) / 2
            val path = Path().apply {
                moveTo(from.x, from.y)
                cubicTo(from.x + bend, from.y, to.x - bend, to.y, to.x, to.y)
            }
            val stroke = stroke(style, (if (style == LineStyle.NONE) 1.5f else 2.5f).dp.toPx(), 1.dp.toPx())
            val ahead = stroke(LineStyle.DASHED, 2.5.dp.toPx(), 1.dp.toPx())
            onDrawBehind {
                route(path, color, stroke, ahead, from, to, if (style == LineStyle.SOLID) reveal.progress(index) else 1f, broken.value)
            }
        }
    )
}

/** A television, as in the app's logo: where every route starts. */
private fun DrawScope.tv(color: Color) {
    val stroke = 2.dp.toPx()
    val w = size.width - stroke
    val h = w * 0.62f
    val top = (size.height - h) / 2
    drawRoundRect(color, Offset(stroke / 2, top), Size(w, h), CornerRadius(5.dp.toPx()), Stroke(stroke))
    val foot = top + h + 5.dp.toPx()
    drawLine(color, Offset(size.width * 0.3f, foot), Offset(size.width * 0.7f, foot), stroke)
}

/** The rail's Your apps icon: four tiles. */
@Composable
internal fun AppsIcon() {
    val color = LocalContentColor.current
    Spacer(
        Modifier.size(24.dp).drawBehind {
            val u = size.width / 24
            for (x in listOf(4f, 13.5f)) {
                for (y in listOf(4f, 13.5f)) drawRoundRect(color, Offset(x * u, y * u), Size(6.5f * u, 6.5f * u), CornerRadius(1.5f * u))
            }
        }
    )
}
