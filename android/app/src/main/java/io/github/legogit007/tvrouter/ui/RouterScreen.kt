package io.github.legogit007.tvrouter.ui

import android.view.accessibility.AccessibilityManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.focusRestorer
import androidx.compose.ui.focus.onFocusChanged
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
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.tv.material3.Icon
import androidx.tv.material3.ListItem
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Surface
import androidx.tv.material3.SurfaceDefaults
import androidx.tv.material3.Switch
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.Privacy
import io.github.legogit007.tvrouter.R

/** Left-pane destinations. The right pane always shows the focused one. */
internal sealed interface Dest {
    data object GetStarted : Dest
    data object Routing : Dest
    data class App(val pkg: String) : Dest
    data object Add : Dest
    data object Countries : Dest
    data object Privacy : Dest
    data object Permissions : Dest
    data object Updates : Dest
    data object Diagnostics : Dest
}

/**
 * Two-pane screen: left list of destinations, right pane
 * with the focused destination's content. Up/down moves within a pane, right
 * enters the right pane, Back returns to the left item, Back again exits.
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
 * in the app, which focuses Get started or the first app (below); previews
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
    val leftList = remember { FocusRequester() }
    val leftFallback = remember { FocusRequester() }
    val rightPane = remember { FocusRequester() }
    val rows = remember { mutableMapOf<Dest, FocusRequester>() }
    fun row(d: Dest) = rows.getOrPut(d) { FocusRequester() }
    var pendingApp by remember { mutableStateOf<String?>(null) }
    var pendingEnter by remember { mutableStateOf<Dest?>(null) }

    val countriesDone = state.countries.isNotEmpty()
    val appDone = state.apps.any { it.country != null }
    val showGetStarted = state.loaded && !(countriesDone && appDone)

    fun tryFocus(r: FocusRequester) = try {
        r.requestFocus()
    } catch (_: IllegalStateException) {
        false
    }

    // After "Add an app": once the new row exists, focus it, then move into its
    // country choice. Two frames let the right pane recompose
    // for the new app before focus is requested there.
    LaunchedEffect(pendingApp, state.apps) {
        val pkg = pendingApp ?: return@LaunchedEffect
        if (state.apps.none { it.pkg == pkg }) return@LaunchedEffect
        withFrameNanos {}
        tryFocus(row(Dest.App(pkg)))
        withFrameNanos {}
        withFrameNanos {}
        tryFocus(rightPane)
        pendingApp = null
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
        var frames = 0
        while (placed != shown && frames++ < 10) withFrameNanos {}
        withFrameNanos {}
        tryFocus(rightPane)
        enterWhenShown = false
    }

    fun enterRight() {
        if (shown != selected || placed != selected) {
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
        tryFocus(row(d))
        withFrameNanos {}
        withFrameNanos {}
        tryFocus(rightPane)
        pendingEnter = null
    }

    // Back from the right pane returns to the item it belongs to
    // (Navigation on TV: "take them to the previous destination"). From the
    // left pane Back isn't handled, so the app exits without confirmation.
    BackHandler(enabled = rightHasFocus && state.phone == null) { leftList.restoreFocusedChild() || leftList.requestFocus() }

    val windowFocused = LocalWindowInfo.current.isWindowFocused

    // Initial focus (focus guide: logical initial focus): Get started while
    // setup is incomplete, else the first app, else "Add an app". Waits for the
    // window to have focus as well as the state: when the app was opened with
    // the screen off, focusing earlier left the list scrolled so the first app
    // sat half above its top edge (reproduced on the TV; 0.14.1).
    LaunchedEffect(state.loaded, windowFocused) {
        if (!state.loaded || !windowFocused || focusedOnce) return@LaunchedEffect
        withFrameNanos {}
        if (start != null) {
            // A preview: keep its pane. Focusing the row would let the list's
            // focus restorer move focus, and the pane, to the first app.
        } else if (showGetStarted) {
            selected = Dest.GetStarted
            tryFocus(row(Dest.GetStarted))
        } else {
            tryFocus(leftFallback)
        }
        focusedOnce = true
    }

    // Returning to the app (Home and back, a system dialog closing, the phone
    // screen closing) puts focus back where it was (Restore focus guide).
    // Verified on the TV for the phone screen closing. Not solved: returning
    // with Home still lands on the top item, because on return Android moves
    // focus to the top item before this runs.
    val phoneOpen = state.phone != null || state.editingKey
    LaunchedEffect(windowFocused, phoneOpen) {
        if (!windowFocused || phoneOpen || !focusedOnce) return@LaunchedEffect
        withFrameNanos {}
        withFrameNanos {}
        if (!(lastRight && tryFocus(rightPane))) tryFocus(row(selected))
    }

    // Dismissing the message bar while it has focus removes the focused
    // item; put focus back on the current row so something is always focused
    // (Navigation on TV: "always have an item in focus").
    LaunchedEffect(state.notice) {
        if (state.notice == null && noticeFocused) {
            noticeFocused = false
            withFrameNanos {}
            tryFocus(row(selected))
        }
    }

    // If the focused app was removed, fall back to the Add item.
    val sel = selected
    if (sel is Dest.App && state.loaded && state.apps.none { it.pkg == sel.pkg }) selected = Dest.Add
    val sh = shown
    if (sh is Dest.App && state.loaded && state.apps.none { it.pkg == sh.pkg }) shown = selected
    // When setup completes, Get started goes away; keep focus on screen.
    LaunchedEffect(showGetStarted) {
        if (!showGetStarted && selected == Dest.GetStarted && state.loaded) {
            selected = Dest.Routing
            withFrameNanos {}
            tryFocus(row(Dest.Routing))
        }
    }

    if (state.editingKey) {
        BackHandler { actions.editProxycheckKey(false) }
        // paneTitle: a screen reader announces the new screen by name as it
        // replaces the two panes; its title text never takes focus.
        val title = stringResource(R.string.proxycheck_key)
        Surface(
            Modifier.fillMaxSize().semantics { paneTitle = title },
            colors = SurfaceDefaults.colors(
                containerColor = MaterialTheme.colorScheme.background,
                contentColor = MaterialTheme.colorScheme.onBackground
            )
        ) {
            Box(Modifier.fillMaxSize().padding(horizontal = 58.dp, vertical = 28.dp)) {
                KeyScreen(state.proxycheckKeySet, actions)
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
                        .semantics(mergeDescendants = true) { heading() }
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
                    StatusPill(state)
                }
                Spacer(Modifier.height(16.dp))
                state.notice?.let { n ->
                    NoticeBar(n, actions::dismissNotice, Modifier.onFocusChanged { noticeFocused = it.isFocused })
                    Spacer(Modifier.height(12.dp))
                }
                Row(Modifier.fillMaxWidth().weight(1f), horizontalArrangement = Arrangement.spacedBy(40.dp)) {
                    LeftPane(
                        state, stats, selected, rightHasFocus, showGetStarted,
                        onFocus = {
                            selected = it
                            lastRight = false
                            // Focus set by code (initial focus, Back, Add an app…)
                            // shows its pane at once; a key move a frame later.
                            if (!keyMove) shown = it
                        },
                        onEnterRight = ::enterRight,
                        onToggleRouting = actions::toggleRouting,
                        listRequester = leftList, fallback = leftFallback, row = ::row,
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
                    Box(
                        Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .onFocusChanged {
                                rightHasFocus = it.hasFocus
                                if (it.hasFocus) lastRight = true
                            }
                    ) {
                        // Empty while Up/Down is held, as Leanback's browse screen is
                        // while its list scrolls: no pane is built for rows passed over.
                        if (!(holding && shown != selected)) {
                            key(shown) {
                                // Material motion: the incoming pane fades in and settles 16dp
                                // from the right (the side it belongs to), 200 ms (M3 token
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
                                val enter = remember { Animatable(0f) }
                                LaunchedEffect(Unit) { enter.animateTo(1f, tween(200, easing = EmphasizedDecelerate)) }
                                Box(
                                    Modifier.fillMaxSize().onPlaced { placed = dest }.graphicsLayer {
                                        alpha = enter.value
                                        translationX = (1f - enter.value) * 16.dp.toPx()
                                        compositingStrategy = CompositingStrategy.ModulateAlpha
                                    }
                                ) {
                                    RightPane(state, stats, log, dest, actions, rightPane, onAdded = { pkg ->
                                        actions.addApp(pkg)
                                        pendingApp = pkg
                                    }, onRemoved = { pkg ->
                                        actions.removeApp(pkg)
                                        leftList.requestFocus()
                                    }, onGoTo = { pendingEnter = it })
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LeftPane(
    state: UiState,
    stats: () -> LiveStats,
    selected: Dest,
    rightHasFocus: Boolean,
    showGetStarted: Boolean,
    onFocus: (Dest) -> Unit,
    onEnterRight: () -> Unit,
    onToggleRouting: () -> Unit,
    listRequester: FocusRequester,
    fallback: FocusRequester,
    row: (Dest) -> FocusRequester,
    modifier: Modifier
) {
    val listState = rememberLazyListState()
    Box(modifier) {
        CompositionLocalProvider(LocalBringIntoViewSpec provides clearOfFades()) {
            LeftList(
                state, stats, selected, rightHasFocus, showGetStarted, onFocus, onEnterRight, onToggleRouting,
                listRequester, fallback, row, listState
            )
        }
        EdgeFades(listState)
    }
}

@Composable
private fun LeftList(
    state: UiState,
    stats: () -> LiveStats,
    selected: Dest,
    rightHasFocus: Boolean,
    showGetStarted: Boolean,
    onFocus: (Dest) -> Unit,
    onEnterRight: () -> Unit,
    onToggleRouting: () -> Unit,
    listRequester: FocusRequester,
    fallback: FocusRequester,
    row: (Dest) -> FocusRequester,
    listState: LazyListState
) {
    LazyColumn(
        Modifier
            .fillMaxSize()
            .focusRequester(listRequester)
            // Remember the focused row when focus leaves (Restore focus guide).
            .focusRestorer(fallback),
        state = listState,
        verticalArrangement = Arrangement.spacedBy(4.dp),
        contentPadding = PaddingValues(vertical = 8.dp)
    ) {
        if (showGetStarted) {
            item(key = "get-started") {
                val done = listOf(state.countries.isNotEmpty(), state.apps.any { it.country != null }, state.routingOn).count { it }
                ListItem(
                    selected = rightHasFocus && selected == Dest.GetStarted,
                    onClick = onEnterRight,
                    headlineContent = { Text(stringResource(R.string.get_started)) },
                    supportingContent = { Text(pluralStringResource(R.plurals.get_started_progress, done, done, 3)) },
                    leadingContent = { Icon(painterResource(R.drawable.ic_checklist), contentDescription = null) },
                    // The list's fallback while shown, as it is initial focus: after
                    // Android's first-run notification prompt closed, focus came back
                    // through the fallback and landed on Add an app, with this row
                    // scrolled out of sight (seen on the TV).
                    modifier = Modifier
                        .focusRequester(fallback)
                        .focusRequester(row(Dest.GetStarted))
                        .onFocusChanged { if (it.isFocused) onFocus(Dest.GetStarted) }
                )
            }
        }
        item(key = "routing") {
            // Handshake ages change every tick; this row only shows how many tunnels there are.
            val tunnelCount by rememberLive(stats) { it.tunnels.size }
            val status = when (state.phase) {
                RoutingPhase.STARTING -> stringResource(R.string.routing_starting)
                RoutingPhase.UPDATING -> stringResource(R.string.routing_reconnecting)
                RoutingPhase.ON -> pluralStringResource(R.plurals.routing_on, tunnelCount, tunnelCount)
                RoutingPhase.OFF -> stringResource(R.string.routing_off)
            }
            ListItem(
                selected = rightHasFocus && selected == Dest.Routing,
                onClick = onToggleRouting,
                headlineContent = { Text(stringResource(R.string.routing)) },
                supportingContent = { Text(status) },
                trailingContent = {
                    Switch(checked = state.routingOn || state.phase == RoutingPhase.STARTING, onCheckedChange = null)
                },
                modifier = Modifier
                    .focusRequester(row(Dest.Routing))
                    .onFocusChanged { if (it.isFocused) onFocus(Dest.Routing) }
            )
        }
        item(key = "apps-header") { SectionHeader(stringResource(R.string.your_apps)) }
        items(state.apps, key = { "app:" + it.pkg }) { app ->
            val dest = Dest.App(app.pkg)
            // The row shows the download speed only from 1 kbit/s, as formatted text.
            val liveSpeed = rememberLive(stats, app.pkg) { it.appSpeeds[app.pkg].shownDown() }.value
            val countryText = when {
                app.country == null && app.filteredHome && state.routingOn -> stringResource(R.string.normal_connection_filtered)

                app.country == null -> stringResource(R.string.normal_connection)

                app.blockedPrivacy && state.routingOn -> stringResource(R.string.blocked_privacy)

                app.blocked && state.routingOn -> stringResource(R.string.blocked_country, countryName(app.country))

                // Live download speed next to the country while it's in use.
                state.routingOn && liveSpeed != null ->
                    stringResource(R.string.app_row_speed, countryName(app.country), liveSpeed)

                else -> countryName(app.country)
            }
            val description = stringResource(R.string.app_row_description, app.label, countryText)
            // A blocked app is a problem you need to fix: error colour on top of
            // the words (Color on TV: not colour alone), allowed two lines so the
            // reason isn't cut off. No trailing icon: on the TV it squeezed the
            // reason to "United Kingdom isn'…"; the header pill carries the icon.
            val problem = state.routingOn && app.country != null && (app.blocked || app.blockedPrivacy)
            var focused by remember { mutableStateOf(false) }
            ListItem(
                selected = rightHasFocus && selected == dest,
                onClick = onEnterRight,
                headlineContent = { Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                supportingContent = {
                    Text(
                        countryText,
                        maxLines = if (problem) 2 else 1,
                        overflow = TextOverflow.Ellipsis,
                        color = if (problem) statusError(focused) else Color.Unspecified
                    )
                },
                leadingContent = { AppIcon(app.icon) },
                modifier = Modifier
                    .then(if (!showGetStarted && app.pkg == state.apps.first().pkg) Modifier.focusRequester(fallback) else Modifier)
                    .focusRequester(row(dest))
                    .semantics(mergeDescendants = true) { contentDescription = description }
                    .onFocusChanged {
                        focused = it.isFocused
                        if (it.isFocused) onFocus(dest)
                    }
            )
        }
        item(key = "add") {
            ListItem(
                selected = rightHasFocus && selected == Dest.Add,
                onClick = onEnterRight,
                headlineContent = { Text(stringResource(R.string.add_app)) },
                leadingContent = { Icon(painterResource(R.drawable.ic_add), contentDescription = null) },
                modifier = Modifier
                    .then(if (!showGetStarted && state.apps.isEmpty()) Modifier.focusRequester(fallback) else Modifier)
                    .focusRequester(row(Dest.Add))
                    .onFocusChanged { if (it.isFocused) onFocus(Dest.Add) }
            )
        }
        item(key = "countries") {
            ListItem(
                selected = rightHasFocus && selected == Dest.Countries,
                onClick = onEnterRight,
                headlineContent = { Text(stringResource(R.string.countries)) },
                leadingContent = { Icon(painterResource(R.drawable.ic_flag), contentDescription = null) },
                modifier = Modifier
                    .focusRequester(row(Dest.Countries))
                    .onFocusChanged { if (it.isFocused) onFocus(Dest.Countries) }
            )
        }
        item(key = "privacy") {
            val review = state.privacy.toReview(state.apps.mapNotNull { it.country }.toSet())
            var focused by remember { mutableStateOf(false) }
            ListItem(
                selected = rightHasFocus && selected == Dest.Privacy,
                onClick = onEnterRight,
                headlineContent = { Text(stringResource(R.string.privacy_check)) },
                supportingContent = {
                    Text(
                        if (review == 0) {
                            stringResource(R.string.privacy_all_clear)
                        } else {
                            pluralStringResource(R.plurals.privacy_to_review, review, review)
                        },
                        // Green for all clear, red for something to review; the words say it too.
                        color = if (review == 0) statusOk(focused) else statusError(focused)
                    )
                },
                leadingContent = { Icon(painterResource(R.drawable.ic_shield), contentDescription = null) },
                modifier = Modifier
                    .focusRequester(row(Dest.Privacy))
                    .onFocusChanged {
                        focused = it.isFocused
                        if (it.isFocused) onFocus(Dest.Privacy)
                    }
            )
        }
        item(key = "permissions") {
            ListItem(
                selected = rightHasFocus && selected == Dest.Permissions,
                onClick = onEnterRight,
                headlineContent = { Text(stringResource(R.string.permissions)) },
                leadingContent = { Icon(painterResource(R.drawable.ic_key), contentDescription = null) },
                modifier = Modifier
                    .focusRequester(row(Dest.Permissions))
                    .onFocusChanged { if (it.isFocused) onFocus(Dest.Permissions) }
            )
        }
        item(key = "updates") {
            val u = state.update
            var focused by remember { mutableStateOf(false) }
            val busy = updateBusyText(u)
            ListItem(
                selected = rightHasFocus && selected == Dest.Updates,
                onClick = onEnterRight,
                headlineContent = { Text(stringResource(R.string.updates)) },
                supportingContent = {
                    Text(
                        when {
                            busy != null -> busy
                            u.available != null -> stringResource(R.string.update_available_short, u.available)
                            else -> stringResource(R.string.update_version, u.current)
                        },
                        // An update waiting is news, in words as well as colour.
                        color = if (u.available != null && busy == null) statusOk(focused) else Color.Unspecified
                    )
                },
                leadingContent = { Icon(painterResource(R.drawable.ic_system_update), contentDescription = null) },
                modifier = Modifier
                    .focusRequester(row(Dest.Updates))
                    .onFocusChanged {
                        focused = it.isFocused
                        if (it.isFocused) onFocus(Dest.Updates)
                    }
            )
        }
        item(key = "diagnostics") {
            ListItem(
                selected = rightHasFocus && selected == Dest.Diagnostics,
                onClick = onEnterRight,
                headlineContent = { Text(stringResource(R.string.diagnostics)) },
                leadingContent = { Icon(painterResource(R.drawable.ic_insights), contentDescription = null) },
                modifier = Modifier
                    .focusRequester(row(Dest.Diagnostics))
                    .onFocusChanged { if (it.isFocused) onFocus(Dest.Diagnostics) }
            )
        }
    }
}

/**
 * Header status (glanceable from the sofa): routing state in words with a
 * coloured dot or warning icon. Green container when on, red when an app is
 * blocked, neutral when off or changing. Status only, not focusable: the
 * Routing row is the control (Lists guide: no buttons inside rows; Buttons:
 * one primary action). Text contrast: on/blocked/changing ≥ 7.2:1, off
 * (onSurfaceVariant on surfaceVariant) 5.5:1; all above WCAG's 4.5:1.
 */
@Composable
private fun StatusPill(state: UiState) {
    val cs = MaterialTheme.colorScheme
    val blocked = if (state.routingOn) state.apps.count { it.country != null && (it.blocked || it.blockedPrivacy) } else 0
    val (container, content, text) = when {
        state.phase == RoutingPhase.STARTING -> Triple(
            cs.secondaryContainer,
            cs.onSecondaryContainer,
            stringResource(R.string.routing_starting)
        )

        state.phase == RoutingPhase.UPDATING -> Triple(
            cs.secondaryContainer,
            cs.onSecondaryContainer,
            stringResource(R.string.routing_reconnecting)
        )

        state.routingOn && blocked > 0 -> Triple(
            cs.errorContainer,
            cs.onErrorContainer,
            pluralStringResource(R.plurals.status_blocked, blocked, blocked)
        )

        state.routingOn -> Triple(cs.tertiaryContainer, cs.onTertiaryContainer, stringResource(R.string.status_on))

        else -> Triple(cs.surfaceVariant, cs.onSurfaceVariant, stringResource(R.string.status_off))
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
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (state.routingOn && blocked > 0) {
            Icon(painterResource(R.drawable.ic_warning), contentDescription = null, tint = content, modifier = Modifier.size(20.dp))
        } else {
            Box(
                Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(if (state.routingOn && state.phase == RoutingPhase.ON) cs.tertiary else content)
            )
        }
        Text(text, style = MaterialTheme.typography.labelLarge, color = content)
    }
}
