package io.github.legogit007.tvrouter.ui

import android.content.res.Resources
import android.view.accessibility.AccessibilityManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.focusGroup
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.focusTarget
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.layout.onPlaced
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.tv.material3.Icon
import androidx.tv.material3.ListItem
import androidx.tv.material3.ListItemDefaults
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Surface
import androidx.tv.material3.SurfaceDefaults
import androidx.tv.material3.Switch
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.AllLicences
import io.github.legogit007.tvrouter.Licence
import io.github.legogit007.tvrouter.Privacy
import io.github.legogit007.tvrouter.R

/** What the right pane can show: the rail's destinations, and the screens reached from Your apps and Diagnostics. */
internal sealed interface Dest {
    data object GetStarted : Dest
    data object Routing : Dest
    data object Apps : Dest
    data class App(val pkg: String) : Dest
    data object Add : Dest
    data object Countries : Dest
    data class Country(val country: String) : Dest

    /** One of a country's configs; 0 is the main one. */
    data class Config(val country: String, val index: Int) : Dest

    /** The question before config [index], or ([index] null) the whole country, is removed. */
    data class RemoveConfig(val country: String, val index: Int?) : Dest
    data object Privacy : Dest
    data object Permissions : Dest
    data object Diagnostics : Dest
    data object HowItWorks : Dest
    data class Licences(val all: AllLicences) : Dest
    data class LicenceText(val licence: Licence, val list: Licences) : Dest
}

/** Where Back goes from a destination in the panel; null from a rail row's own pane. */
private fun Dest.parent(): Dest? = when (this) {
    is Dest.App, Dest.Add -> Dest.Apps
    is Dest.Country -> Dest.Countries
    is Dest.Config -> Dest.Country(country)
    is Dest.RemoveConfig -> if (index == null) Dest.Country(country) else Dest.Config(country, index)
    is Dest.Licences, Dest.HowItWorks -> Dest.Diagnostics
    is Dest.LicenceText -> list
    else -> null
}

/** The country a destination is about, if it is about one. */
private fun Dest.country(): String? = when (this) {
    is Dest.Country -> country
    is Dest.Config -> country
    is Dest.RemoveConfig -> country
    else -> null
}

/** The rail row a destination belongs to. */
internal fun Dest.railParent(): Dest = parent()?.railParent() ?: this

/**
 * Two-pane screen: a rail of destinations on the left, and on the right a
 * panel with the focused one's content. Up/down moves within a pane, right
 * enters the right pane, Back returns to the rail, Back again exits. Your apps,
 * Countries and Diagnostics have more levels: an app's own pane, Add an app, a
 * country and its configs, How it works and the licences open in the same panel, and Back from there returns to the
 * row that opened them first.
 */
@Composable
fun RouterScreen(state: UiState, stats: () -> LiveStats, log: () -> List<String>, actions: UiActions) {
    CompositionLocalProvider(LocalScreenReader provides rememberScreenReaderOn()) {
        RouterScreenContent(state, stats, log, actions)
    }
}

/**
 * TalkBack (or another screen reader) is on. On Google TV, TalkBack moves
 * with D-pad focus, so text that never takes focus is never read (checked on
 * the Google TV Streamer: with TalkBack on, Up from Get started's first step
 * didn't reach the intro). Android's TalkBack checklist for TV asks "is all
 * the text that appears on screen announced?", so while a screen reader is
 * on, explanations take focus again ([PaneText]). TalkBack turns on touch
 * exploration; an accessibility service that doesn't read the screen (such
 * as a launcher's Home button helper) doesn't.
 */
@Composable
private fun rememberScreenReaderOn(): Boolean {
    val context = LocalContext.current
    val am = remember(context) { context.getSystemService(AccessibilityManager::class.java) }
    var on by remember { mutableStateOf(am?.isTouchExplorationEnabled == true) }
    DisposableEffect(am) {
        if (am == null) return@DisposableEffect onDispose {}
        val listener = AccessibilityManager.TouchExplorationStateChangeListener { on = it }
        am.addTouchExplorationStateChangeListener(listener)
        on = am.isTouchExplorationEnabled
        onDispose { am.removeTouchExplorationStateChangeListener(listener) }
    }
    return on
}

internal val LocalScreenReader = compositionLocalOf { false }

/**
 * [start]: the pane to show when the screen opens, with nothing focused. Null
 * in the app, which focuses Get started or Your apps (below); previews
 * use it to show each pane.
 */
@Composable
internal fun RouterScreenContent(state: UiState, stats: () -> LiveStats, log: () -> List<String>, actions: UiActions, start: Dest? = null) {
    var selected by remember { mutableStateOf(start ?: Dest.Routing) }

    /**
     * The destination the right pane shows. Follows [selected], but after an
     * Up/Down key one frame later, and not at all while the key is held
     * (auto-repeat), so the focus highlight moves at once and a pane is only
     * built for the row focus stops on. Building a pane takes one 50–67 ms
     * frame on the Google TV Streamer (measured); before, that
     * frame also carried the highlight, and holding Down built every pane on
     * the way. The same pattern as Google TV's own Settings
     * (TwoPanelSettingsFragment: the preview panel is created only for the
     * row still focused, once its list is idle) and Leanback's
     * BrowseSupportFragment (an empty pane while the headers scroll, the real
     * one once they stop).
     */
    var shown by remember { mutableStateOf(start ?: Dest.Routing) }

    /** An Up/Down key is down in the left list: its focus move shows the pane a frame later. */
    var keyMove by remember { mutableStateOf(false) }

    /** That key is held (repeating): the right pane stays empty until it's let go. */
    var holding by remember { mutableStateOf(false) }

    /** Enter the right pane once the pane for [selected] is built (Right or OK pressed before it was). */
    var enterWhenShown by remember { mutableStateOf(false) }

    /**
     * The pane that has been laid out. [shown] changes a frame before its pane
     * is placed; entering in that gap sent focus to the outgoing pane, which
     * was then removed, leaving focus on the left row (seen on the TV: Back,
     * then Down and OK at once, 2 of 5 runs).
     */
    var placed by remember { mutableStateOf<Dest?>(null) }
    var rightHasFocus by remember { mutableStateOf(false) }

    /** Where focus last was (left or right), kept while focus is away. */
    var lastRight by remember { mutableStateOf(false) }
    var focusedOnce by remember { mutableStateOf(false) }
    var noticeFocused by remember { mutableStateOf(false) }
    val rightPane = remember { FocusRequester() }

    /** Where focus lands in the pane that is shown. */
    var landing by remember { mutableStateOf<Landing?>(null) }
    val rows = remember { mutableMapOf<Dest, FocusRequester>() }
    fun row(d: Dest) = rows.getOrPut(d) { FocusRequester() }
    var pendingApp by remember { mutableStateOf<String?>(null) }
    var pendingEnter by remember { mutableStateOf<Dest?>(null) }

    /**
     * The panel itself takes focus while its content is swapped for another
     * level. Removing the focused row would otherwise make Android focus the
     * first thing on screen, the top of the rail, and change the destination.
     */
    val panel = remember { FocusRequester() }
    var parking by remember { mutableStateOf(false) }

    /** The app whose row Your apps lands on, and its place in the list in case it's gone by then; -1 for Add an app. */
    var lastApp by remember { mutableStateOf<String?>(null) }
    var lastAppIndex by remember { mutableIntStateOf(0) }
    val appsList = rememberLazyListState()

    /** The panel's content came from a level below, so it settles from the other side. */
    var goingBack by remember { mutableStateOf(false) }

    /** The level below that Back just left, so its parent lands on the row that opened it. */
    var cameFrom by remember { mutableStateOf<Dest?>(null) }

    /** The Block a site screen just closed, so Routing lands on the row that opened it. */
    var fromSite by remember { mutableStateOf(false) }
    val reveal = rememberRouteReveal(state.loaded, state.phase)

    val countriesDone = state.countries.isNotEmpty()
    val appDone = state.apps.any { it.country != null }

    // Allowing the VPN is Android's record that routing has been turned on, so
    // the last step stays in sight until it has.
    val routingDone = state.routingOn || state.vpnAllowed
    val showGetStarted = state.loaded && !(countriesDone && appDone && routingDone)

    fun tryFocus(r: FocusRequester) = try {
        r.requestFocus()
    } catch (_: IllegalStateException) {
        false
    }

    /** Shows [d] in the panel and moves focus into it once it's laid out. */
    fun open(d: Dest, back: Boolean = false) {
        if (d is Dest.App) {
            lastApp = d.pkg
            lastAppIndex = state.apps.indexOfFirst { it.pkg == d.pkg }.coerceAtLeast(0)
        } else if (d == Dest.Add) {
            lastAppIndex = -1
        }
        parking = true
        tryFocus(panel)
        goingBack = back
        cameFrom = selected.takeIf { back }
        selected = d
        shown = d
        holding = false
        enterWhenShown = true
    }

    /** Puts focus back where it last was: in the panel, or on the rail row it belongs to. */
    fun restoreFocus() {
        if (!(lastRight && tryFocus(rightPane))) tryFocus(row(selected.railParent()))
    }

    // After "Add an app": once the app is in the list, open it on its country choice.
    LaunchedEffect(pendingApp, state.apps) {
        val pkg = pendingApp ?: return@LaunchedEffect
        if (state.apps.none { it.pkg == pkg }) return@LaunchedEffect
        pendingApp = null
        open(Dest.App(pkg))
    }

    // The right pane catches up with the focused row: a frame after an Up/Down
    // move (that frame shows the highlight on its own), or when a held key
    // is let go. Also settles any other change of [selected] that didn't
    // come with a focus event.
    LaunchedEffect(selected, holding) {
        if (shown == selected || holding) return@LaunchedEffect
        withFrameNanos {}
        shown = selected
    }

    // Right or OK pressed before the pane for the focused row was built:
    // build it now, then enter it (as pendingEnter does), so focus never
    // lands in the previous row's pane.
    LaunchedEffect(enterWhenShown) {
        if (!enterWhenShown) return@LaunchedEffect
        // Until its pane is laid out (normally the next frame), capped so a pane
        // that never appears can't keep this waiting; then one more frame.
        // Again if the pane changed during that frame.
        var frames = 0
        do {
            while (placed != shown && frames++ < 10) withFrameNanos {}
            withFrameNanos {}
        } while (placed != shown && frames < 10)
        landing?.reach()
        tryFocus(rightPane)
        parking = false
        enterWhenShown = false
    }

    fun enterRight() {
        if (shown != selected || placed != selected || landing?.ready != true) {
            shown = selected
            holding = false
            enterWhenShown = true
        } else {
            tryFocus(rightPane)
        }
    }

    // Get started steps jump to the pane where the step is done.
    LaunchedEffect(pendingEnter) {
        val d = pendingEnter ?: return@LaunchedEffect
        pendingEnter = null
        open(d)
    }

    // Back from a level below returns to the row that opened it (an app's row in
    // Your apps), and from there to the rail item it belongs to. From the rail Back isn't handled, so the
    // app exits without confirmation.
    BackHandler(enabled = (rightHasFocus || noticeFocused) && state.phone == null) {
        val parent = selected.parent()
        when {
            noticeFocused -> restoreFocus()
            parent != null -> open(parent, back = true)
            else -> tryFocus(row(selected))
        }
    }

    val windowFocused = LocalWindowInfo.current.isWindowFocused

    // Initial focus (focus guide: logical initial focus): Get started while
    // setup is incomplete, else Your apps, else Routing. Waits for the
    // window to have focus as well as the state: when the app was opened with
    // the screen off, focusing earlier left the list scrolled so the first app
    // sat half above its top edge (reproduced on the TV; 0.14.1).
    LaunchedEffect(state.loaded, windowFocused) {
        if (!state.loaded || !windowFocused || focusedOnce) return@LaunchedEffect
        withFrameNanos {}
        if (start != null) {
            // A preview: keep its pane, with nothing focused.
        } else {
            selected = when {
                showGetStarted -> Dest.GetStarted
                state.apps.isNotEmpty() -> Dest.Apps
                else -> Dest.Routing
            }
            tryFocus(row(selected))
        }
        focusedOnce = true
    }

    // Returning to the app (Home and back, a system dialog closing, the phone
    // screen closing) puts focus back where it was (Restore focus guide).
    // On return with Home, Android moves focus to the top item before this
    // runs; the rail's onEnter sends that to the row the panel belongs to. In
    // the panel, focus comes back to its first or chosen row, not the exact
    // one it left. Checked on the TV.
    val phoneOpen = state.phone != null || state.editingKey || state.addingSite
    LaunchedEffect(windowFocused, phoneOpen) {
        if (state.addingSite) fromSite = true
        if (!windowFocused || phoneOpen || !focusedOnce) return@LaunchedEffect
        withFrameNanos {}
        withFrameNanos {}
        if (fromSite) landing?.reach()
        fromSite = false
        restoreFocus()
    }

    // Dismissing the message bar while it has focus removes the focused
    // item; put focus back on the current row so something is always focused
    // (Navigation on TV: "always have an item in focus").
    LaunchedEffect(state.notice) {
        if (state.notice == null && noticeFocused) {
            noticeFocused = false
            withFrameNanos {}
            restoreFocus()
        }
    }

    // The open app went away by itself (uninstalled), or the open country was
    // removed: back to the list it was in, on the row that took its place.
    val gone = when (val d = selected) {
        is Dest.App -> Dest.Apps.takeIf { state.apps.none { it.pkg == d.pkg } }
        else -> d.country()?.let { cc -> Dest.Countries.takeIf { cc !in state.countries } }
    }.takeIf { state.loaded }
    val orphaned = gone != null
    LaunchedEffect(gone) {
        if (gone == null) return@LaunchedEffect
        if (lastRight) open(gone, back = true) else selected = gone
    }
    // When setup completes, Get started goes away; keep focus on screen.
    LaunchedEffect(showGetStarted) {
        if (!showGetStarted && selected == Dest.GetStarted && state.loaded) {
            selected = Dest.Routing
            withFrameNanos {}
            tryFocus(row(Dest.Routing))
        }
    }

    if (state.editingKey || state.addingSite) {
        BackHandler { if (state.addingSite) actions.addBlockedSite(false) else actions.editProxycheckKey(false) }
        // paneTitle: a screen reader announces the new screen by name as it
        // replaces the two panes; its title text never takes focus.
        val title = stringResource(if (state.addingSite) R.string.block_site else R.string.proxycheck_key)
        Surface(
            Modifier.fillMaxSize().semantics { paneTitle = title },
            colors = SurfaceDefaults.colors(
                containerColor = MaterialTheme.colorScheme.background,
                contentColor = MaterialTheme.colorScheme.onBackground
            )
        ) {
            Box(Modifier.fillMaxSize().padding(horizontal = 58.dp, vertical = 28.dp)) {
                if (state.addingSite) SiteScreen(state.siteError, actions) else KeyScreen(state.proxycheckKeySet, actions)
            }
        }
        return
    }

    state.phone?.let { phone ->
        // Back (or leaving the screen) stops the server at once.
        BackHandler { actions.stopPhoneImport() }
        val title = stringResource(if (phone.backup) R.string.backup_phone else R.string.phone_send)
        Surface(
            Modifier.fillMaxSize().semantics { paneTitle = title },
            colors = SurfaceDefaults.colors(
                containerColor = MaterialTheme.colorScheme.background,
                contentColor = MaterialTheme.colorScheme.onBackground
            )
        ) {
            Box(Modifier.fillMaxSize().padding(horizontal = 58.dp, vertical = 28.dp)) {
                PhoneScreen(phone, actions)
            }
        }
        return
    }

    // Surface sets the content colour for all text on the background
    // (onBackground), so headings outside list items stay readable.
    Surface(
        Modifier.fillMaxSize(),
        colors = SurfaceDefaults.colors(
            containerColor = MaterialTheme.colorScheme.background,
            contentColor = MaterialTheme.colorScheme.onBackground
        )
    ) {
        Box(
            Modifier
                .fillMaxSize()
                // Overscan-safe margins: 58dp sides, 28dp top/bottom (Layouts guide).
                .padding(horizontal = 58.dp, vertical = 28.dp)
        ) {
            Column(Modifier.fillMaxSize()) {
                // The app's name and its routing status: one heading. With a
                // screen reader on it takes focus (Up from the top of the left
                // list), so the status is read; the pill never takes focus.
                val screenReader = LocalScreenReader.current
                var headerFocused by remember { mutableStateOf(false) }
                Row(
                    Modifier
                        .fillMaxWidth()
                        .semantics(mergeDescendants = true) {
                            heading()
                            // A change of status is announced: an app that lost its
                            // network matters even when nobody is looking at the pill.
                            liveRegion = LiveRegionMode.Polite
                        }
                        .onFocusChanged { headerFocused = it.isFocused }
                        .focusable(enabled = screenReader)
                        .clip(RoundedCornerShape(8.dp))
                        .background(if (headerFocused) MaterialTheme.colorScheme.inverseSurface else Color.Transparent),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        stringResource(R.string.app_name),
                        style = MaterialTheme.typography.headlineSmall,
                        color = if (headerFocused) MaterialTheme.colorScheme.inverseOnSurface else Color.Unspecified,
                        modifier = Modifier.weight(1f)
                    )
                    StatusPill(state, stats)
                }
                Spacer(Modifier.height(16.dp))
                state.notice?.let { n ->
                    NoticeBar(n, {
                        // Before the bar goes, so focus never has nowhere to be.
                        restoreFocus()
                        actions.dismissNotice()
                    }, Modifier.onFocusChanged { noticeFocused = it.isFocused })
                    Spacer(Modifier.height(12.dp))
                }
                Row(Modifier.fillMaxWidth().weight(1f), horizontalArrangement = Arrangement.spacedBy(40.dp)) {
                    LeftPane(
                        state, stats, { selected.railParent() }, showGetStarted,
                        onFocus = {
                            // Android refocuses the rail when a removed app takes the
                            // focused row with it; the effect above moves focus back.
                            if (orphaned) return@LeftPane
                            // Moving to the rail cancels an entry into the panel that
                            // was still waiting for its pane (Back twice, quickly).
                            enterWhenShown = false
                            parking = false
                            goingBack = selected != it && selected.railParent() == it
                            if (selected != it) cameFrom = null
                            selected = it
                            lastRight = false
                            // Focus set by code (initial focus, Back, Add an app…)
                            // shows its pane at once; a key move a frame later.
                            if (!keyMove) shown = it
                        },
                        onEnterRight = ::enterRight,
                        onToggleRouting = actions::toggleRouting,
                        row = ::row,
                        modifier = Modifier
                            .fillMaxWidth(0.34f)
                            .fillMaxHeight()
                            .onFocusChanged { if (!it.hasFocus) holding = false }
                            .onPreviewKeyEvent { e ->
                                when (e.key) {
                                    Key.DirectionUp, Key.DirectionDown -> {
                                        if (e.type == KeyEventType.KeyDown) {
                                            keyMove = true
                                            holding = e.nativeKeyEvent.repeatCount > 0
                                        } else if (e.type == KeyEventType.KeyUp) {
                                            keyMove = false
                                            holding = false
                                        }
                                        false
                                    }

                                    // Right enters the pane as OK does, on its chosen control
                                    // (building the pane first if it isn't yet). Not left to
                                    // the D-pad's nearest-item search: with a screen reader on,
                                    // the pane's title takes focus too and sits nearest the top
                                    // rows, so Right landed on the title.
                                    Key.DirectionRight -> if (e.type == KeyEventType.KeyDown) {
                                        enterRight()
                                        true
                                    } else {
                                        false
                                    }

                                    else -> false
                                }
                            }
                    )
                    val surface = MaterialTheme.colorScheme.surface
                    Box(
                        Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            // The panel is one tonal step above the background and runs
                            // off the right and bottom edges. Only its content keeps the
                            // overscan margins, so no gap shows around it on any TV.
                            .drawBehind {
                                val side = 24.dp.toPx()
                                drawRoundRect(
                                    surface,
                                    Offset(-side, 0f),
                                    Size(size.width + side + 100.dp.toPx(), size.height + 100.dp.toPx()),
                                    CornerRadius(28.dp.toPx())
                                )
                            }
                            .padding(top = 14.dp)
                            .onFocusChanged {
                                rightHasFocus = it.hasFocus
                                if (it.hasFocus) lastRight = true
                            }
                            .focusRequester(panel)
                            .focusProperties {
                                canFocus = parking
                                // Down past a pane's end stays there. With a tall last row
                                // it could find the rail, whose lower rows are further down.
                                onExit = { if (requestedFocusDirection == FocusDirection.Down) cancelFocusChange() }
                            }
                            .focusTarget()
                    ) {
                        // Empty while Up/Down is held, as Leanback's browse screen is
                        // while its list scrolls: no pane is built for rows passed over.
                        if (!(holding && shown != selected)) {
                            key(shown) {
                                // Material motion: the incoming pane fades in and settles 16dp
                                // from the right (the side it belongs to), or from the left when
                                // Back returns to it, 200 ms (M3 token
                                // "short4") with emphasized-decelerate easing. Only the new pane
                                // animates; the old one is gone at once, so there's never a
                                // second copy holding focus targets. Compose scales this with the
                                // system animation setting, so "Remove animations" turns it off.
                                // ModulateAlpha: the alpha goes on each draw call instead of
                                // drawing the pane offscreen and blending that buffer, which on
                                // a 4K TV UI (the Streamer renders at 3840×2160) was a
                                // pane-sized offscreen pass on every frame of the fade
                                // (CompositingStrategy reference: "avoids an offscreen buffer").
                                // The pane's rows don't overlap, so it looks the same.
                                val dest = shown
                                val side = remember { if (goingBack) -1 else 1 }
                                val enter = remember { Animatable(0f) }
                                LaunchedEffect(Unit) { enter.animateTo(1f, tween(200, easing = EmphasizedDecelerate)) }
                                Box(
                                    Modifier.fillMaxSize().onPlaced { placed = dest }.graphicsLayer {
                                        alpha = enter.value
                                        translationX = side * (1f - enter.value) * 16.dp.toPx()
                                        compositingStrategy = CompositingStrategy.ModulateAlpha
                                    }
                                ) {
                                    // A list row's second line at 14 sp, the size of the
                                    // panel's other text, rather than the library's 12 sp.
                                    val type = MaterialTheme.typography
                                    MaterialTheme(typography = remember(type) { type.copy(bodySmall = type.bodyMedium) }) {
                                        RightPane(
                                            state, stats, log, dest, actions, rightPane, reveal, appsList,
                                            landOn = if (lastAppIndex < 0) {
                                                null
                                            } else {
                                                state.apps.find { it.pkg == lastApp } ?: state.apps.getOrNull(lastAppIndex)
                                                    ?: state.apps.lastOrNull()
                                            },
                                            from = cameFrom,
                                            fromSite = fromSite,
                                            // Licences opens once its files are read; not if you've left the pane by then.
                                            onOpen = { if (it !is Dest.Licences || rightHasFocus) open(it) },
                                            onAdded = { pkg ->
                                                // Its row leaves this list before its pane opens.
                                                parking = true
                                                tryFocus(panel)
                                                actions.addApp(pkg)
                                                pendingApp = pkg
                                            },
                                            onRemoved = { pkg ->
                                                val i = state.apps.indexOfFirst { it.pkg == pkg }
                                                open(Dest.Apps, back = true)
                                                // Its row is about to go: land on the next one, or the one before.
                                                val next = state.apps.getOrNull(i + 1) ?: state.apps.getOrNull(i - 1)
                                                lastApp = next?.pkg
                                                if (next == null) lastAppIndex = -1
                                                actions.removeApp(pkg)
                                            },
                                            onBack = { dest.parent()?.let { open(it, back = true) } },
                                            onGoTo = { pendingEnter = it },
                                            onLanding = { landing = it }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/**
 * The rail: every destination, always on screen, each with an icon. It fits
 * at normal text sizes, and scrolls only when large text makes it taller. A
 * plain column, so every row exists and can be focused from code.
 */
@Composable
private fun LeftPane(
    state: UiState,
    stats: () -> LiveStats,
    active: () -> Dest,
    showGetStarted: Boolean,
    onFocus: (Dest) -> Unit,
    onEnterRight: () -> Unit,
    onToggleRouting: () -> Unit,
    row: (Dest) -> FocusRequester,
    modifier: Modifier
) {
    val scroll = rememberScrollState()
    var railFocused by remember { mutableStateOf(false) }

    @Composable
    fun Item(
        dest: Dest,
        title: Int,
        icon: @Composable () -> Unit,
        subtitle: String? = null,
        subtitleColor: @Composable (focused: Boolean) -> Color = { Color.Unspecified },
        switch: Boolean? = null,
        onClick: () -> Unit = onEnterRight
    ) {
        var focused by remember { mutableStateOf(false) }
        // Marks where you are whenever focus is elsewhere.
        val here = !railFocused && active() == dest
        ListItem(
            selected = switch ?: here,
            colors = if (here) {
                // The full container colour: at tv-material's 40% it nearly
                // disappears on a TV with raised blacks.
                ListItemDefaults.colors(
                    containerColor = MaterialTheme.colorScheme.secondaryContainer,
                    contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    selectedContainerColor = MaterialTheme.colorScheme.secondaryContainer,
                    selectedContentColor = MaterialTheme.colorScheme.onSecondaryContainer
                )
            } else {
                stateRowColors()
            },
            onClick = onClick,
            headlineContent = { Text(stringResource(title)) },
            supportingContent = subtitle?.let { { Text(it, color = subtitleColor(focused)) } },
            leadingContent = { icon() },
            trailingContent = switch?.let { { Switch(checked = it, onCheckedChange = null) } },
            modifier = Modifier
                .focusRequester(row(dest))
                .then(if (switch != null) Modifier.switchRow(switch) else Modifier)
                .onFocusChanged {
                    focused = it.isFocused
                    if (it.isFocused) onFocus(dest)
                }
        )
    }

    @Composable
    fun Symbol(id: Int) = Icon(painterResource(id), contentDescription = null)

    Box(modifier.onFocusChanged { railFocused = it.hasFocus }) {
        CompositionLocalProvider(LocalBringIntoViewSpec provides clearOfFades()) {
            Column(
                Modifier
                    .fillMaxSize()
                    // However focus comes in (Left, Back, or Android putting it on the
                    // top row when you return with Home), it lands on the row the panel
                    // belongs to. Not focusRestorer: that sends focus to the last
                    // focused row even when code asks for another one.
                    .focusProperties { onEnter = { row(active()).requestFocus() } }
                    .focusGroup()
                    .verticalScroll(scroll)
                    .padding(vertical = 2.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                if (showGetStarted) {
                    val done = listOf(state.countries.isNotEmpty(), state.apps.any { it.country != null }, state.routingOn).count { it }
                    Item(
                        Dest.GetStarted,
                        R.string.get_started,
                        { Symbol(R.drawable.ic_checklist) },
                        pluralStringResource(R.plurals.get_started_progress, done, done, 3)
                    )
                }
                // Handshake ages change every tick; this row only shows how many tunnels there are.
                val tunnelCount by rememberLive(stats) { it.tunnels.size }
                Item(
                    Dest.Routing,
                    R.string.routing,
                    // A vector file, not a path drawn here: the GPU programs for drawing a
                    // path took about 85 ms to build in the first frame on the Streamer.
                    { Symbol(R.drawable.ic_route) },
                    when (state.phase) {
                        RoutingPhase.STARTING -> stringResource(R.string.routing_starting)
                        RoutingPhase.UPDATING -> stringResource(R.string.routing_reconnecting)
                        RoutingPhase.ON -> pluralStringResource(R.plurals.routing_on, tunnelCount, tunnelCount)
                        RoutingPhase.OFF -> stringResource(R.string.routing_off)
                    },
                    switch = state.routingOn || state.phase == RoutingPhase.STARTING,
                    onClick = onToggleRouting
                )
                Item(Dest.Apps, R.string.your_apps, { AppsIcon() })
                Item(Dest.Countries, R.string.countries, { Symbol(R.drawable.ic_flag) })
                val review = state.privacy.toReview(state.apps.mapNotNull { it.country }.toSet())
                Item(
                    Dest.Privacy,
                    R.string.privacy_check,
                    { Symbol(R.drawable.ic_shield) },
                    if (review == 0) {
                        stringResource(R.string.privacy_all_clear)
                    } else {
                        pluralStringResource(R.plurals.privacy_to_review, review, review)
                    },
                    // Red is kept for apps that lost their network. A review can stay
                    // open for good, and a red that never clears stops being read.
                    { focused -> if (review == 0) statusOk(focused) else Color.Unspecified }
                )
                Item(Dest.Permissions, R.string.permissions, { Symbol(R.drawable.ic_key) })
                // Updates are in Diagnostics; its row says so only when there's news.
                val busy = updateBusyText(state.update)
                val news = busy ?: state.update.available?.let { stringResource(R.string.update_available_short, it) }
                Item(
                    Dest.Diagnostics,
                    R.string.diagnostics,
                    { Symbol(R.drawable.ic_insights) },
                    news,
                    { focused -> if (busy == null && !focused) MaterialTheme.colorScheme.primary else Color.Unspecified }
                )
            }
        }
        EdgeFades(scroll, MaterialTheme.colorScheme.background)
    }
}

/**
 * The header pill's words. While routing is on it also says what needs you:
 * blocked apps, and privacy checks to review.
 */
internal fun pillText(state: UiState, res: Resources, silent: List<String> = emptyList()): String {
    when (state.phase) {
        RoutingPhase.STARTING -> return res.getString(R.string.routing_starting)
        RoutingPhase.UPDATING -> return res.getString(R.string.routing_reconnecting)
        else -> Unit
    }
    if (!state.routingOn) return res.getString(R.string.status_off)
    val blocked = blockedApps(state, silent)
    val review = state.privacy.toReview(state.apps.mapNotNull { it.country }.toSet())
    val toReview = res.getString(R.string.status_to_review, review)
    return when {
        blocked > 0 && review > 0 ->
            res.getString(R.string.status_and, res.getQuantityString(R.plurals.status_blocked_short, blocked, blocked), toReview)

        blocked > 0 -> res.getQuantityString(R.plurals.status_blocked, blocked, blocked)

        review > 0 -> res.getString(R.string.status_and, res.getString(R.string.status_on), toReview)

        else -> res.getString(R.string.status_on)
    }
}

private fun blockedApps(state: UiState, silent: List<String>): Int =
    state.apps.count { it.routeState(state.routingOn, state.phase, silent).lineStyle() == LineStyle.BROKEN }

/**
 * Header status (glanceable from the sofa): routing state in words with a
 * coloured dot or warning icon. Green container when on, red when an app is
 * blocked, neutral when off or changing. Status only, not focusable: the
 * Routing row is the control (Lists guide: no buttons inside rows; Buttons:
 * one primary action). Text contrast: on/blocked/changing ≥ 7.2:1, off
 * (onSurfaceVariant on surfaceVariant) 5.5:1; all above WCAG's 4.5:1.
 */
@Composable
private fun StatusPill(state: UiState, stats: () -> LiveStats) {
    val cs = MaterialTheme.colorScheme
    val silent by rememberLive(stats) { it.notResponding }
    val blocked = blockedApps(state, silent)
    val (container, content) = when {
        state.phase == RoutingPhase.STARTING || state.phase == RoutingPhase.UPDATING -> cs.secondaryContainer to cs.onSecondaryContainer

        blocked > 0 -> cs.errorContainer to cs.onErrorContainer

        // Something to review doesn't change the colour: routing works, and
        // a check can stay open for good (a time zone you mean to keep).
        state.routingOn -> cs.tertiaryContainer to cs.onTertiaryContainer

        else -> cs.surfaceVariant to cs.onSurfaceVariant
    }
    // Laid out before the state loads too, only invisible and silent: if the
    // pill appeared at load, the header would grow 4dp and the list shrink,
    // and Compose would scroll to keep the then-focused row in view just as
    // initial focus moves: the list jumped 282px on every launch (logged on
    // the TV; 0.14.1).
    Row(
        Modifier
            .then(if (state.loaded) Modifier else Modifier.alpha(0f).clearAndSetSemantics {})
            .clip(CircleShape)
            .background(container)
            // The same height with the warning icon as with the dot, so the panes don't move when it changes.
            .heightIn(min = 36.dp)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (blocked > 0) {
            Icon(painterResource(R.drawable.ic_warning), contentDescription = null, tint = content, modifier = Modifier.size(20.dp))
        } else {
            Box(
                Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(if (state.routingOn && state.phase == RoutingPhase.ON) cs.tertiary else content)
            )
        }
        Text(pillText(state, LocalResources.current, silent), style = MaterialTheme.typography.labelLarge, color = content)
    }
}
