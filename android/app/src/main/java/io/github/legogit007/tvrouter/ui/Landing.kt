package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.node.LayoutAwareModifierNode
import androidx.compose.ui.node.ModifierNodeElement

/**
 * The row of a pane that focus lands on when you enter it, and the list it's
 * in. A row below the bottom of the pane isn't laid out and can't take focus,
 * which would then go to the first row that can: in an app's pane, Normal
 * connection, one OK away from taking the app off its country. How much fits
 * depends on the text size, a message above and what the app is doing, so
 * [reach] looks at the real layout and scrolls only when it has to.
 */
internal class Landing(val list: LazyListState) {
    val requester = FocusRequester()

    /** The row is laid out now. */
    var placed = false

    /** The pane has had focus, so it knows the row to go back to. */
    var entered = false

    val ready get() = placed || entered

    /** Scrolls until the row is laid out, down from where the list is and then from its top. */
    suspend fun reach() {
        if (ready) return
        scrollDown()
        if (placed) return
        list.scrollToItem(0)
        withFrameNanos {}
        scrollDown()
    }

    private suspend fun scrollDown() {
        while (!placed && list.canScrollForward) {
            list.scrollBy(list.layoutInfo.viewportSize.height / 2f)
            withFrameNanos {}
        }
    }
}

/** Marks the row focus lands on. Every pane has exactly one. */
internal fun Modifier.landing(landing: Landing): Modifier = focusRequester(landing.requester).then(LandingElement(landing))

private data class LandingElement(val landing: Landing) : ModifierNodeElement<LandingNode>() {
    override fun create() = LandingNode(landing)

    override fun update(node: LandingNode) {
        node.landing = landing
    }
}

private class LandingNode(var landing: Landing) :
    Modifier.Node(),
    LayoutAwareModifierNode {
    override fun onPlaced(coordinates: LayoutCoordinates) {
        landing.placed = true
    }

    override fun onReset() {
        landing.placed = false
    }

    override fun onDetach() {
        landing.placed = false
    }
}
