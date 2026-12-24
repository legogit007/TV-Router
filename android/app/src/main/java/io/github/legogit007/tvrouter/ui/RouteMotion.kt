package io.github.legogit007.tvrouter.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.AnimationVector1D
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.State
import androidx.compose.runtime.remember
import androidx.compose.ui.MotionDurationScale
import kotlinx.coroutines.currentCoroutineContext

private const val DRAW_IN_MS = 350f
private const val STAGGER_MS = 40
private const val MAX_STAGGERED = 8

/** When the line at [index] starts drawing. Capped, so a long list doesn't keep you waiting. */
internal fun drawInDelayMs(index: Int): Int = STAGGER_MS * index.coerceAtMost(MAX_STAGGERED)

private val RevealMs = DRAW_IN_MS + drawInDelayMs(MAX_STAGGERED)

/**
 * How far (0–1) the line at [index] is drawn, [elapsedMs] after routing turned
 * on. Eased at both ends: decelerating only, three quarters of the line would
 * be there after four frames, and it would pop rather than travel.
 */
internal fun drawInProgress(elapsedMs: Float, index: Int): Float =
    FastOutSlowInEasing.transform(((elapsedMs - drawInDelayMs(index)) / DRAW_IN_MS).coerceIn(0f, 1f))

/**
 * The one orchestrated moment: when routing turns on, each route draws from
 * the TV to its country. One clock for every line, read only while drawing.
 */
@Stable
internal class RouteReveal(private val elapsed: Animatable<Float, AnimationVector1D>) {
    fun progress(index: Int): Float = drawInProgress(elapsed.value, index)
}

/**
 * Runs only on a change from off or starting to on that happens while the
 * screen is open. Opening the app with routing already on shows full lines.
 * With the TV's animations off the clock never leaves its end, so there is no
 * frame without lines.
 */
@Composable
internal fun rememberRouteReveal(loaded: Boolean, phase: RoutingPhase): RouteReveal {
    val elapsed = remember { Animatable(RevealMs) }
    LaunchedEffect(loaded, phase) {
        if (!loaded) return@LaunchedEffect
        val still = currentCoroutineContext()[MotionDurationScale]?.scaleFactor == 0f
        when {
            still -> elapsed.snapTo(RevealMs)

            phase == RoutingPhase.OFF || phase == RoutingPhase.STARTING -> elapsed.snapTo(0f)

            phase == RoutingPhase.ON && elapsed.value < RevealMs ->
                elapsed.animateTo(RevealMs, tween(RevealMs.toInt(), easing = LinearEasing))
        }
    }
    return remember(elapsed) { RouteReveal(elapsed) }
}

/** Quick to start, gentle to settle. */
internal val Standard = CubicBezierEasing(0.2f, 0f, 0f, 1f)

/** 0 for a whole line, 1 for a broken one: the line parts once when a country is lost, and closes when it's back. */
@Composable
internal fun rememberBreak(broken: Boolean): State<Float> =
    animateFloatAsState(if (broken) 1f else 0f, tween(200, easing = Standard), label = "break")
