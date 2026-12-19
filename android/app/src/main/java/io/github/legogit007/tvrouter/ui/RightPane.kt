package io.github.legogit007.tvrouter.ui

import android.text.format.DateUtils
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.focusRestorer
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.key
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.tv.material3.Icon
import androidx.tv.material3.ListItem
import androidx.tv.material3.LocalContentColor
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.RadioButton
import androidx.tv.material3.Switch
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.AdJump
import io.github.legogit007.tvrouter.Privacy
import io.github.legogit007.tvrouter.R

@Composable
internal fun RightPane(
    state: UiState,
    stats: () -> LiveStats,
    log: () -> List<String>,
    dest: Dest,
    actions: UiActions,
    requester: FocusRequester,
    onAdded: (String) -> Unit,
    onRemoved: (String) -> Unit,
    onGoTo: (Dest) -> Unit
) {
    // First entry lands on the chosen option (or the first row). Every pane
    // attaches `first` to exactly one item, so entering never fails.
    val first = remember { FocusRequester() }

    // The focused row's explanation, shown in the pane's info strip. RightPane
    // is keyed by destination, so each pane starts with an empty one.
    val info = remember { PaneInfo() }

    // Ad jump access (Routing pane): set when "Allow notification access"
    // opens Settings. That row goes away once access is granted, so on the
    // way back focus goes to the ad-jump switch it belongs to instead of the
    // pane's first control (Navigation on TV: "always have an item in focus").
    // focusRestorer sends any focus entering the pane to its fallback, so a
    // request for the switch itself lands on `first` (tested on the TV);
    // the switch is made the fallback for that one entry instead.
    var accessAsked by remember { mutableStateOf(false) }
    var enterAtAdJump by remember { mutableStateOf(false) }
    val adJumpRow = remember { FocusRequester() }
    val list = Modifier.fillMaxSize().focusRequester(requester).focusRestorer(if (enterAtAdJump) adJumpRow else first)
    // Diagnostics: only the number of log lines shown (up to 60) is read in its
    // list content, where a read of the log itself would rebuild every row of
    // the pane on each new line; each log row reads its own line. Derived
    // state is only computed while something reads it.
    val logCount by rememberLive(log) { it.size.coerceAtMost(60) }
    // Routing pane's allowed sites: the list as it was when the pane opened,
    // plus any allowed since, so a site you turn off keeps its row (and the
    // focus on it) until you leave the pane (Navigation on TV: "always have
    // an item in focus"). RightPane is keyed by destination, so each visit
    // starts afresh; state.loaded re-reads it once the first load arrives.
    val allowedAtEntry = remember(state.loaded) { state.allowed }
    val allowedRows = allowedAtEntry + (state.allowed - allowedAtEntry.toSet())

    when (dest) {
        Dest.GetStarted -> {
            val c = state.countries.isNotEmpty()
            val a = state.apps.any { it.country != null }
            val r = state.routingOn
            // Focus starts on the first step that isn't done.
            val firstTodo = listOf(c, a, r).indexOfFirst { !it }.coerceAtLeast(0)
            PaneList(list, stringResource(R.string.get_started)) {
                item { PaneText(stringResource(R.string.get_started_intro)) }
                item {
                    Step(
                        stringResource(R.string.step_country),
                        if (c) {
                            stringResource(R.string.step_country_done, state.countries.joinToString(", ") { countryName(it) })
                        } else {
                            stringResource(R.string.step_country_todo)
                        },
                        done = c,
                        onClick = actions::startPhoneImport,
                        modifier = if (firstTodo == 0) Modifier.focusRequester(first) else Modifier
                    )
                }
                item {
                    Step(
                        stringResource(R.string.step_app),
                        when {
                            a -> stringResource(R.string.step_app_done)
                            state.apps.isEmpty() -> stringResource(R.string.step_app_todo_add)
                            else -> stringResource(R.string.step_app_todo_pick)
                        },
                        done = a,
                        onClick = { onGoTo(state.apps.firstOrNull()?.let { Dest.App(it.pkg) } ?: Dest.Add) },
                        modifier = if (firstTodo == 1) Modifier.focusRequester(first) else Modifier
                    )
                }
                item {
                    Step(
                        stringResource(R.string.step_routing),
                        stringResource(if (r) R.string.step_routing_done else R.string.step_routing_todo),
                        done = r,
                        onClick = { if (!r) actions.toggleRouting() },
                        modifier = if (firstTodo == 2) Modifier.focusRequester(first) else Modifier
                    )
                }
            }
        }

        // Controls only, each with its live status; what each one does is in
        // the info strip while it has focus (Layouts: "present only
        // essential information"; Android Settings guidelines: secondary text
        // "for status", "If the label is sufficient on its own, don't add
        // secondary text", so a switch's own on/off isn't repeated in words,
        // as in Google TV's Settings). Two groups under headings (Settings:
        // "If the settings in a group are closely related, you can add a group
        // heading"). Find new trackers moved to Diagnostics: it's read over adb
        // ("Settings that are not frequently used should be hidden").
        Dest.Routing -> PaneList(list, stringResource(R.string.routing), info, stringResource(R.string.routing_summary)) {
            item { SectionHeader(stringResource(R.string.routing_group_ads)) }
            item {
                val total by rememberLive(stats) { it.blockedByPkg.values.sum() }
                ListItem(
                    selected = false,
                    onClick = actions::toggleBlocking,
                    headlineContent = { Text(stringResource(R.string.blocking)) },
                    supportingContent = when {
                        !state.blockingOn -> null

                        state.routingOn -> {
                            {
                                Text(
                                    pluralStringResource(
                                        R.plurals.blocking_on,
                                        total.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                                        total
                                    )
                                )
                            }
                        }

                        else -> {
                            { Text(stringResource(R.string.blocking_on_idle)) }
                        }
                    },
                    trailingContent = { Switch(checked = state.blockingOn, onCheckedChange = null) },
                    // Entering the pane lands on the first control rather than skipping past it.
                    modifier = Modifier.focusRequester(first).info(info, stringResource(R.string.blocking_explainer))
                )
            }
            item {
                // Same list-item + trailing switch pattern as blocking. Off until
                // you turn it on (Blocking.kt, automatic list downloads).
                val status = when {
                    !state.blockingOn -> stringResource(R.string.finder_needs_blocking)

                    !state.autoListsOn -> null

                    state.listsChecked > 0 -> stringResource(
                        R.string.auto_lists_checked,
                        DateUtils.formatDateTime(
                            LocalContext.current,
                            state.listsChecked,
                            DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH
                        )
                    )

                    else -> stringResource(R.string.auto_lists_waiting)
                }
                ListItem(
                    selected = false,
                    enabled = state.blockingOn,
                    onClick = actions::toggleAutoLists,
                    headlineContent = { Text(stringResource(R.string.auto_lists)) },
                    supportingContent = status?.let { { Text(it) } },
                    trailingContent = { Switch(checked = state.autoListsOn && state.blockingOn, onCheckedChange = null) },
                    modifier = Modifier.info(info, stringResource(R.string.auto_lists_info))
                )
            }
            item {
                // Same list-item + trailing switch pattern as blocking (Lists guide:
                // "Switches: Toggle a control on or off"; no button inside the item).
                // Any connection, routing on or off: ad jump sends no traffic (AdJump.kt).
                val ytAdded = state.apps.any { it.pkg in AdJump.SUPPORTED }
                val jumped by rememberLive(stats) { it.adJumped }
                val windowFocused = LocalWindowInfo.current.isWindowFocused
                // Runs when TV Router is back in front; MainActivity.onResume has
                // already re-read access by then. Three frames: after RouterScreen's
                // own two-frame focus restore, which can't find the removed row.
                LaunchedEffect(windowFocused, state.adJumpAccess) {
                    if (!accessAsked || !windowFocused) return@LaunchedEffect
                    accessAsked = false
                    if (!state.adJumpAccess) return@LaunchedEffect
                    enterAtAdJump = true
                    try {
                        repeat(3) { withFrameNanos {} }
                        requester.requestFocus()
                        withFrameNanos {}
                    } catch (_: IllegalStateException) {
                        // Pane not laid out: RouterScreen's own restore already placed focus.
                    } finally {
                        enterAtAdJump = false
                    }
                }
                val status = when {
                    !state.adJumpOn -> null

                    !state.adJumpAccess -> stringResource(R.string.adjump_no_access)

                    !ytAdded -> stringResource(R.string.adjump_no_youtube)

                    else -> pluralStringResource(
                        R.plurals.adjump_on,
                        jumped.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                        jumped
                    )
                }
                ListItem(
                    selected = false,
                    onClick = actions::toggleAdJump,
                    modifier = Modifier.focusRequester(adJumpRow).info(info, stringResource(R.string.adjump_explainer)),
                    headlineContent = { Text(stringResource(R.string.adjump)) },
                    supportingContent = status?.let { { Text(it) } },
                    // The switch shows what will actually happen: on only with access.
                    trailingContent = { Switch(checked = state.adJumpOn && state.adJumpAccess, onCheckedChange = null) }
                )
            }
            // Shown until access is granted, right under the switch it's for.
            // Settings' direct Notification access link (ACTION_NOTIFICATION_LISTENER_SETTINGS)
            // can't be used with a remote on the Google TV Streamer: Google TV's
            // own row is first and disabled, and focus stays on the page, so no
            // key reaches TV Router's switch (tested 2026-11-29). The same page
            // reached through Settings › Apps › Special app access works with the
            // remote, so this opens Apps and lists the rest. The adb fallback is
            // this row's explanation in the info strip.
            if (state.adJumpOn && !state.adJumpAccess) {
                item {
                    ListItem(
                        selected = false,
                        onClick = {
                            accessAsked = true
                            actions.openNotificationAccess()
                        },
                        headlineContent = { Text(stringResource(R.string.adjump_allow)) },
                        supportingContent = { Text(stringResource(R.string.adjump_allow_steps)) },
                        modifier = Modifier.info(
                            info,
                            stringResource(R.string.adjump_allow_info, stringResource(R.string.adjump_access_cmd))
                        )
                    )
                }
            }
            // Sites you allowed (Blocking.setAllowed), each with its switch, so
            // one can be blocked again. Shown while blocking is on.
            if (state.blockingOn && allowedRows.isNotEmpty()) {
                item { SectionHeader(stringResource(R.string.allowed_sites_header)) }
                items(allowedRows, key = { "allow:$it" }) { name ->
                    val on = name in state.allowed
                    ListItem(
                        selected = false,
                        onClick = { actions.setAllowed(name, !on) },
                        headlineContent = { Text(name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        supportingContent = if (on) null else ({ Text(stringResource(R.string.allowed_site_off)) }),
                        trailingContent = { Switch(checked = on, onCheckedChange = null) },
                        modifier = Modifier.info(info, stringResource(R.string.allowed_site_info))
                    )
                }
            }
            item { SectionHeader(stringResource(R.string.routing_group_home)) }
            item {
                ListItem(
                    selected = false,
                    enabled = state.localDevicesSupported,
                    onClick = actions::toggleLocalDevices,
                    headlineContent = { Text(stringResource(R.string.local_devices)) },
                    supportingContent = if (state.localDevicesSupported) {
                        null
                    } else {
                        { Text(stringResource(R.string.local_devices_unsupported)) }
                    },
                    trailingContent = { Switch(checked = state.localDevices, onCheckedChange = null) },
                    modifier = Modifier.info(info, stringResource(R.string.local_devices_explainer))
                )
            }
        }

        is Dest.App -> {
            val app = state.apps.firstOrNull { it.pkg == dest.pkg } ?: return
            // Read here, outside the list content (LazyListScope isn't
            // composable); changes only when this app's list does, not on
            // every tick. Order is first sighting, so rows don't move.
            val recent by rememberLive(stats, app.pkg) { it.recentBlocked[app.pkg].orEmpty() }
            // The app is the pane's title; its two choices sit under matching
            // headers, so the stats line no longer reads as part of "Connect
            // through" (Settings guidelines: "If the settings in a group
            // are closely related, you can add a group heading").
            PaneList(list, app.label, info) {
                // Live speed, traffic, blocked and jumped counts on one line.
                if (state.routingOn && ((app.country != null && !app.blocked) || app.filteredHome)) {
                    item {
                        val live by rememberLive(stats, app.pkg) {
                            Triple(it.appSpeeds[app.pkg], it.blockedByPkg[app.pkg] ?: 0L, it.adJumped)
                        }
                        val (sp, blocked, jumped) = live
                        val parts = listOfNotNull(
                            if (sp == null) {
                                stringResource(R.string.app_stats_none)
                            } else {
                                stringResource(
                                    R.string.app_stats,
                                    formatBps(sp.downBps),
                                    formatBps(sp.upBps),
                                    formatBytes(sp.totalDown + sp.totalUp)
                                )
                            },
                            if (state.blockingOn) stringResource(R.string.app_stats_blocked, blocked) else null,
                            if (app.pkg in AdJump.SUPPORTED && state.adJumpOn && state.adJumpAccess) {
                                stringResource(R.string.app_stats_jumped, jumped)
                            } else {
                                null
                            }
                        )
                        PaneText(parts.joinToString(" · "))
                    }
                }
                item { SectionHeader(stringResource(R.string.connect_through)) }
                val options = listOf<String?>(null) + state.countries
                // Entering lands on the chosen option; on Normal connection if
                // the chosen country is no longer in the list, so `first` is
                // always attached and entering the pane never fails.
                val landOn = app.country.takeIf { it in options }
                items(options, key = { it ?: "normal" }) { cc ->
                    val chosen = app.country == cc
                    ListItem(
                        selected = false,
                        onClick = { actions.setCountry(app.pkg, cc) },
                        headlineContent = { Text(if (cc == null) stringResource(R.string.normal_connection) else countryName(cc)) },
                        // Selection shown by a radio icon, not colour alone (Lists guide).
                        // onClick = null: the row is the single focus/TalkBack target.
                        trailingContent = { RadioButton(selected = chosen, onClick = null) },
                        modifier = (if (cc == landOn) Modifier.focusRequester(first) else Modifier)
                            .info(info, if (cc == null) stringResource(R.string.normal_connection_info) else null)
                    )
                }
                if (state.countries.isEmpty()) item { PaneText(stringResource(R.string.no_countries_yet)) }
                // Per-app blocking level and "Something broke". An app on the normal
                // connection has its own level (Off by default): any other level
                // puts it in the VPN on the direct exit, still on the normal connection.
                if (state.blockingOn) {
                    val home = app.country == null
                    item { SectionHeader(stringResource(R.string.app_blocking_header)) }
                    // Titles only; what each level blocks is in the info strip.
                    // For an app on the normal connection, the two
                    // blocking levels also say it stays on that connection.
                    val levels = listOf(
                        Triple(0, R.string.app_level_off, if (home) R.string.app_level_off_home_hint else R.string.app_level_off_hint),
                        Triple(1, R.string.app_level_trackers, R.string.app_level_trackers_hint),
                        Triple(2, R.string.app_level_ads, R.string.app_level_ads_hint)
                    )
                    items(levels, key = { "lvl" + it.first }) { (code, title, explain) ->
                        val text = stringResource(explain)
                        ListItem(
                            selected = false,
                            onClick = { actions.setBlockLevel(app.pkg, code) },
                            headlineContent = { Text(stringResource(title)) },
                            trailingContent = { RadioButton(selected = app.blockLevel == code, onClick = null) },
                            modifier = Modifier.info(
                                info,
                                if (home && code != 0) text + " " + stringResource(R.string.app_blocking_home_note) else text
                            )
                        )
                    }
                    if (app.blockLevel != 0) {
                        item {
                            val paused = app.pausedUntil > 0
                            ListItem(
                                selected = false,
                                onClick = { actions.togglePause(app.pkg) },
                                headlineContent = { Text(stringResource(if (paused) R.string.app_paused else R.string.app_pause)) },
                                supportingContent = {
                                    Text(
                                        if (paused) {
                                            stringResource(
                                                R.string.app_paused_hint,
                                                java.text.DateFormat.getTimeInstance(
                                                    java.text.DateFormat.SHORT
                                                ).format(java.util.Date(app.pausedUntil))
                                            )
                                        } else {
                                            stringResource(R.string.app_pause_hint)
                                        }
                                    )
                                },
                                leadingContent = { Icon(painterResource(R.drawable.ic_warning), contentDescription = null) },
                                modifier = Modifier.info(info, stringResource(R.string.app_pause_info))
                            )
                        }
                    }
                    // What the filter blocked for this app recently, each with an
                    // Allowed switch (for every app). A switch you turn on keeps its
                    // row: an allowed name is no longer blocked, but the router keeps
                    // it in the list for this routing session.
                    if (app.blockLevel != 0 && recent.isNotEmpty()) {
                        item { SectionHeader(stringResource(R.string.blocked_recently_header)) }
                        items(recent, key = { "blk:" + it.name }) { site ->
                            val parent = allowedParent(site.name, state.allowed)
                            val exact = site.name in state.allowed
                            ListItem(
                                selected = false,
                                // Allowed through a parent name: that switch is on the Routing pane.
                                enabled = exact || parent == null,
                                onClick = { actions.setAllowed(site.name, !exact) },
                                headlineContent = { Text(site.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                supportingContent = {
                                    Text(
                                        when {
                                            exact -> stringResource(R.string.blocked_site_allowed)

                                            parent != null -> stringResource(R.string.blocked_site_allowed_with, parent)

                                            else -> pluralStringResource(
                                                R.plurals.blocked_site_count,
                                                site.count.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                                                site.count
                                            )
                                        }
                                    )
                                },
                                trailingContent = { Switch(checked = exact || parent != null, onCheckedChange = null) },
                                modifier = Modifier.info(info, stringResource(R.string.blocked_site_info))
                            )
                        }
                    }
                }
                item { FooterDivider() }
                item {
                    ListItem(
                        selected = false,
                        onClick = { onRemoved(app.pkg) },
                        headlineContent = { Text(stringResource(R.string.remove_from_list)) },
                        leadingContent = { Icon(painterResource(R.drawable.ic_delete), contentDescription = null) },
                        modifier = Modifier.info(info, stringResource(R.string.remove_info))
                    )
                }
            }
        }

        Dest.Add -> PaneList(list, stringResource(R.string.add_app), info) {
            item { PaneText(stringResource(R.string.add_app_hint)) }
            if (state.candidates.isEmpty()) item { PaneText(stringResource(R.string.add_app_empty)) }
            items(state.candidates, key = { it.pkg }) { app ->
                ListItem(
                    selected = false,
                    onClick = { onAdded(app.pkg) },
                    headlineContent = { Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    leadingContent = { AppIcon(app.icon) },
                    modifier = if (app == state.candidates.first()) Modifier.focusRequester(first) else Modifier
                )
            }
            // Last, so focus still lands on the first app as before; with no
            // apps to add, entering lands here.
            item(key = "show_all") {
                // Switching adds or removes apps above this row while the list
                // keeps its scroll position, which pushed the focused row off
                // screen: once the new list is laid out, scroll it back.
                val bring = remember { BringIntoViewRequester() }
                var focused by remember { mutableStateOf(false) }
                LaunchedEffect(state.candidates) {
                    if (focused) {
                        withFrameNanos { }
                        bring.bringIntoView()
                    }
                }
                ListItem(
                    selected = false,
                    onClick = actions::toggleShowAllApps,
                    headlineContent = { Text(stringResource(R.string.show_all_apps)) },
                    supportingContent = {
                        Text(stringResource(if (state.showAllApps) R.string.show_all_apps_on else R.string.show_all_apps_off))
                    },
                    trailingContent = { Switch(checked = state.showAllApps, onCheckedChange = null) },
                    modifier = (if (state.candidates.isEmpty()) Modifier.focusRequester(first) else Modifier)
                        .bringIntoViewRequester(bring)
                        .onFocusChanged { focused = it.isFocused }
                        .info(info, stringResource(R.string.show_all_apps_info))
                )
            }
        }

        Dest.Countries -> PaneList(list, stringResource(R.string.countries), info) {
            if (state.countries.isEmpty()) item { PaneText(stringResource(R.string.countries_empty)) }
            item {
                ListItem(
                    selected = false,
                    onClick = actions::startPhoneImport,
                    headlineContent = { Text(stringResource(R.string.phone_send)) },
                    supportingContent = { Text(stringResource(R.string.phone_send_hint)) },
                    leadingContent = { Icon(painterResource(R.drawable.ic_add), contentDescription = null) },
                    // Entering lands here, the pane's first control, rather
                    // than on a country's status row.
                    modifier = Modifier.focusRequester(first).info(info, stringResource(R.string.phone_send_info))
                )
            }
            item {
                ListItem(
                    selected = false,
                    onClick = actions::startPhoneBackup,
                    headlineContent = { Text(stringResource(R.string.backup_phone)) },
                    supportingContent = { Text(stringResource(R.string.backup_phone_hint)) },
                    leadingContent = { Icon(painterResource(R.drawable.ic_key), contentDescription = null) },
                    modifier = Modifier.info(info, stringResource(R.string.backup_phone_info))
                )
            }
            // Test each country's tunnel speed (routing must be off).
            if (state.countries.isNotEmpty()) {
                item {
                    ListItem(
                        selected = false,
                        onClick = actions::testSpeed,
                        headlineContent = { Text(stringResource(R.string.speed_test)) },
                        supportingContent = {
                            Text(stringResource(if (state.speedTesting) R.string.speed_testing else R.string.speed_test_hint))
                        },
                        leadingContent = { Icon(painterResource(R.drawable.ic_speed), contentDescription = null) },
                        modifier = Modifier.info(info, stringResource(R.string.speed_test_info))
                    )
                }
            }
            item {
                ListItem(
                    selected = false,
                    onClick = actions::toggleLocationCheck,
                    headlineContent = { Text(stringResource(R.string.location_check)) },
                    supportingContent = {
                        Text(stringResource(if (state.locationOn) R.string.location_check_on else R.string.location_check_off))
                    },
                    leadingContent = { Icon(painterResource(R.drawable.ic_flag), contentDescription = null) },
                    trailingContent = { Switch(checked = state.locationOn, onCheckedChange = null) },
                    modifier = Modifier.info(info, stringResource(R.string.location_check_info))
                )
            }
            if (state.locationOn && state.countries.isNotEmpty()) {
                item {
                    ListItem(
                        selected = false,
                        onClick = actions::checkLocations,
                        headlineContent = { Text(stringResource(R.string.location_check_now)) },
                        supportingContent = {
                            Text(
                                stringResource(
                                    if (state.locationChecking) R.string.location_checking else R.string.location_check_now_hint
                                )
                            )
                        },
                        modifier = Modifier.info(info, stringResource(R.string.location_check_now_info))
                    )
                }
                item {
                    ListItem(
                        selected = false,
                        onClick = { actions.editProxycheckKey(true) },
                        headlineContent = { Text(stringResource(R.string.proxycheck_key)) },
                        supportingContent = {
                            Text(stringResource(if (state.proxycheckKeySet) R.string.proxycheck_key_set else R.string.proxycheck_key_none))
                        },
                        modifier = Modifier.info(info, stringResource(R.string.proxycheck_key_info))
                    )
                }
            }
            items(state.countries, key = { it }) { cc ->
                // Shown: whether a handshake is still awaited (not its age),
                // whether the server stopped answering, and the download speed
                // from 1 kbit/s, as formatted text.
                val live by rememberLive(stats, cc) { s ->
                    Triple(s.tunnels[cc]?.let { it < 0 }, cc in s.notResponding, s.countrySpeeds[cc].shownDown())
                }
                val (waiting, down, liveSpeed) = live
                val inUse by rememberLive(stats, cc) { it.onSpare[cc] }
                val spareCount = state.spares[cc] ?: 0
                // One short status; handshake ages are in Diagnostics › Routing
                // status. Live download speed only when there is traffic;
                // last speed test result.
                val base = when {
                    !state.routingOn -> stringResource(R.string.country_routing_off)

                    waiting == null -> stringResource(R.string.country_unused)

                    // Before "waiting": a tunnel that never got a handshake while
                    // sending is not waiting for traffic, it isn't answered.
                    down -> stringResource(R.string.country_not_responding)

                    waiting -> stringResource(R.string.country_waiting)

                    liveSpeed != null -> stringResource(R.string.country_live, liveSpeed)

                    else -> stringResource(R.string.country_connected_short)
                }
                val spareInUse = inUse
                val withSpares = when {
                    // Config 2 is the first spare.
                    state.routingOn && spareInUse != null -> stringResource(R.string.country_on_spare, base, spareInUse - 1, spareCount)

                    spareCount > 0 -> pluralStringResource(R.plurals.country_spares, spareCount, base, spareCount)

                    else -> base
                }
                val (withPsk, total) = state.psk[cc] ?: (0 to 0)
                val quantumLine = pskLine(withPsk, total)
                val withPskNote = if (quantumLine?.resistant == true) {
                    stringResource(R.string.country_quantum_resistant, withSpares)
                } else {
                    withSpares
                }
                val status = state.speedResults[cc]?.let { stringResource(R.string.country_last_test, withPskNote, it) } ?: withPskNote
                // Status only, nothing to press: a status row (see Readable),
                // not a button that does nothing.
                Readable {
                    Column {
                        Text(countryName(cc), style = MaterialTheme.typography.titleMedium)
                        // Red, with words, when the server doesn't answer (Color on
                        // TV: "Avoid relying solely on color"); Readable gives a
                        // focused row inverseOnSurface, where the plain colour stays.
                        val focusedRow = LocalContentColor.current == MaterialTheme.colorScheme.inverseOnSurface
                        Text(
                            status,
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (down) statusError(focusedRow) else Color.Unspecified
                        )
                        if (quantumLine != null && !quantumLine.resistant) {
                            Text(
                                if (quantumLine.total == 1) {
                                    stringResource(R.string.country_psk_missing_single)
                                } else {
                                    pluralStringResource(
                                        R.plurals.country_psk_missing,
                                        quantumLine.missing,
                                        quantumLine.missing,
                                        quantumLine.total
                                    )
                                },
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        if (state.locationOn) state.locations[cc]?.let { LocationLines(it, focusedRow) }
                    }
                }
            }
            // The adb route is the empty state's how-to; once a country exists
            // it moves to Diagnostics › How it works.
            if (state.countries.isEmpty()) addCountryHowTo()
            // Both lines are said once, not on every row; the caveat comes first
            // so the label is never read without it.
            if (state.countries.any { cc -> state.psk[cc]?.let { (with, total) -> total > 0 && with >= total } == true }) {
                item { PaneText(stringResource(R.string.country_quantum_caveat)) }
            }
            if (state.countries.any { cc -> state.psk[cc]?.let { (with, total) -> total > 0 && with < total } == true }) {
                item { PaneText(stringResource(R.string.country_psk_howto)) }
            }
        }

        Dest.Privacy -> PrivacyPane(state, stats, actions, first, list, info)

        Dest.Permissions -> PermissionsPane(state, first, list, info)

        Dest.Updates -> UpdatesPane(state.update, actions, first, list, info)

        // Tools first, then How it works as titled topics (each says what it's
        // about; 0.17.8), then the log. What each setting does is no longer
        // repeated here: it's in the info strip on the setting itself.
        Dest.Diagnostics -> PaneList(list, stringResource(R.string.diagnostics), info) {
            item {
                ListItem(
                    selected = false,
                    onClick = actions::routingStatus,
                    headlineContent = { Text(stringResource(R.string.routing_status)) },
                    supportingContent = { Text(stringResource(R.string.routing_status_hint)) },
                    modifier = Modifier.focusRequester(first).info(info, stringResource(R.string.routing_status_info))
                )
            }
            item {
                ListItem(
                    selected = false,
                    onClick = actions::checkExitIps,
                    headlineContent = { Text(stringResource(R.string.check_exit_ips)) },
                    supportingContent = { Text(stringResource(R.string.check_exit_ips_hint)) },
                    modifier = Modifier.info(info, stringResource(R.string.check_exit_ips_info))
                )
            }
            item { FinderRow(state, stats, actions, info) }
            item {
                ListItem(
                    selected = false,
                    onClick = actions::clearLog,
                    headlineContent = { Text(stringResource(R.string.clear_log)) }
                )
            }
            item { SectionHeader(stringResource(R.string.how_it_works)) }
            item {
                Topic(
                    stringResource(R.string.routing),
                    stringResource(R.string.routing_explainer),
                    stringResource(R.string.routing_leak_rule)
                )
            }
            item { Topic(stringResource(R.string.topic_restart), stringResource(R.string.auto_restart_note)) }
            if (state.lists.hagezi.isNotEmpty()) {
                item {
                    val l = state.lists
                    Topic(
                        stringResource(R.string.topic_lists),
                        stringResource(
                            R.string.blocking_lists,
                            l.hagezi,
                            stringResource(if (l.hageziUpdated) R.string.lists_updated else R.string.lists_builtin),
                            l.own,
                            stringResource(if (l.ownUpdated) R.string.lists_updated else R.string.lists_builtin)
                        )
                    )
                }
            }
            item { Topic(stringResource(R.string.topic_vpn_address), stringResource(R.string.privacy_exit)) }
            item { Topic(stringResource(R.string.topic_not_covered), stringResource(R.string.privacy_escapes)) }
            item { Topic(stringResource(R.string.topic_accounts), stringResource(R.string.privacy_accounts)) }
            addCountryHowTo()
            item { SectionHeader(stringResource(R.string.log_header)) }
            if (logCount == 0) item { ReadableText(stringResource(R.string.log_empty), reference = true) }
            // Newest first. Each line can take focus while the pane is longer
            // than the screen, so the D-pad scrolls through the whole log.
            items(logCount) { i ->
                // A row may read once more after Clear log, before the list drops it.
                val line by rememberLive(log, i) { it.newestFirst(i) }
                ReadableText(line, mono = true, reference = true)
            }
        }
    }
}

/** What a country's row says about preshared keys: all configs have one, or [missing] of [total] don't. */
internal data class PskLine(val resistant: Boolean, val missing: Int, val total: Int)

/** Null when the country has no configs. */
internal fun pskLine(withPsk: Int, total: Int): PskLine? =
    if (total <= 0) null else PskLine(withPsk >= total, (total - withPsk).coerceAtLeast(0), total)

/**
 * A country's location check: where each service places the exit IP, in
 * words, with the ones that place it elsewhere or flag it as a VPN in the
 * warning colour (and said in words, not by colour alone).
 */
@Composable
private fun LocationLines(row: io.github.legogit007.tvrouter.LocationCheck.Row, focused: Boolean) {
    val style = MaterialTheme.typography.bodyMedium
    // No exit IP: the tunnel didn't answer, so the other services weren't asked.
    val failed = row.error ?: if (row.ip == null) row.seen.firstOrNull()?.error ?: "?" else null
    if (failed != null) {
        Text(stringResource(R.string.location_failed, failed), style = style, color = statusError(focused))
        return
    }
    val parts = row.seen.map { s ->
        val where = when {
            s.error != null -> stringResource(R.string.location_source_error, s.error)
            s.country != null -> countryName(s.country)
            s.name != null -> s.name
            else -> stringResource(R.string.location_unknown)
        }
        val flags = listOfNotNull(
            stringResource(R.string.location_flag_vpn).takeIf { s.vpn },
            stringResource(R.string.location_flag_proxy).takeIf { s.proxy },
            stringResource(R.string.location_flag_hosting).takeIf { s.hosting },
            s.operator
        )
        "${s.source}: $where" + if (flags.isEmpty()) "" else " (${flags.joinToString(", ")})"
    }
    Text(
        stringResource(R.string.location_seen, row.ip ?: "?", parts.joinToString(" · ")),
        style = style
    )
    val elsewhere = row.elsewhere
    if (elsewhere.isNotEmpty()) {
        Text(
            stringResource(
                R.string.location_elsewhere,
                elsewhere.joinToString(", ") { "${it.source} (${countryName(it.country!!)})" }
            ),
            style = style,
            color = statusError(focused)
        )
    } else if (row.flagged) {
        Text(stringResource(R.string.location_flagged), style = style, color = statusError(focused))
    }
}

/** Adding a country over adb: the Countries empty state, and Diagnostics › How it works. */
private fun LazyListScope.addCountryHowTo() {
    item {
        Readable(reference = true) {
            Column {
                Text(stringResource(R.string.countries_howto_title), style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(4.dp))
                Text(stringResource(R.string.countries_howto), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
    item { ReadableText(stringResource(R.string.countries_howto_cmd, importAuthority()), mono = true, reference = true) }
    item { ReadableText(stringResource(R.string.countries_howto_after), reference = true) }
}

/**
 * "Find new trackers" (Diagnostics, 0.17.8; it was on the Routing pane). Its
 * list is read over adb, so it sits with the other tools. Unavailable while
 * blocking is off, and then says so (Android Settings guidelines: "a brief
 * explanation of why the dependent setting is unavailable").
 */
@Composable
private fun FinderRow(state: UiState, stats: () -> LiveStats, actions: UiActions, info: PaneInfo) {
    val found by rememberLive(stats) { it.finderCount }
    val status = when {
        !state.blockingOn -> stringResource(R.string.finder_needs_blocking)
        !state.finderOn -> null
        !state.routingOn -> stringResource(R.string.finder_idle)
        else -> pluralStringResource(R.plurals.finder_on, found.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), found)
    }
    ListItem(
        selected = false,
        enabled = state.blockingOn,
        onClick = actions::toggleFinder,
        headlineContent = { Text(stringResource(R.string.finder)) },
        supportingContent = status?.let { { Text(it) } },
        trailingContent = { Switch(checked = state.finderOn && state.blockingOn, onCheckedChange = null) },
        modifier = Modifier.info(
            info,
            stringResource(R.string.finder_explainer, stringResource(R.string.finder_read_cmd, importAuthority()))
        )
    )
}

/**
 * The import provider's authority as the manifest builds it (`${applicationId}.import`), so the
 * commands shown on screen address this copy of the app, including the separate test copy.
 */
@Composable
private fun importAuthority(): String = LocalContext.current.packageName + ".import"
