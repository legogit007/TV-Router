package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.key
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.tv.material3.ListItem
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Switch
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.Privacy
import io.github.legogit007.tvrouter.R

/**
 * Privacy check: every way a routed app could learn the TV's real
 * location outside the VPN, each with its state in words and an icon (never
 * colour alone), and the system screen where you can change it.
 */
@Composable
internal fun PrivacyPane(state: UiState, stats: () -> LiveStats, actions: UiActions, first: Landing, modifier: Modifier, info: PaneInfo) {
    val p = state.privacy
    val routed = state.apps.mapNotNull { it.country }.toSet()
    // Read in the list's content, so only this list (not the pane) follows it;
    // it changes only with a config, not every tick.
    val noIpv6 by rememberLive(stats) { it.noIpv6 }
    // What the pane is for is the info strip's text until a check has focus;
    // entering lands on the first check you can act on.
    PaneList(modifier, first, stringResource(R.string.privacy_check), info, stringResource(R.string.privacy_intro)) {
        item { SectionHeader(stringResource(R.string.privacy_this_tv)) }
        item {
            CheckRow(
                ok = !p.locationOn,
                title = stringResource(R.string.privacy_location),
                detail = stringResource(if (p.locationOn) R.string.privacy_location_on else R.string.privacy_location_off),
                onClick = actions::openLocationSettings,
                modifier = Modifier.landing(first).info(info, stringResource(R.string.privacy_location_info))
            )
        }
        item {
            val mismatch = p.tzMismatch(routed)
            CheckRow(
                ok = !mismatch,
                title = stringResource(R.string.privacy_time_zone),
                detail = stringResource(if (mismatch) R.string.privacy_tz_mismatch else R.string.privacy_tz_ok, p.timeZone),
                onClick = actions::openDateSettings,
                modifier = Modifier.info(info, stringResource(R.string.privacy_tz_info))
            )
        }
        item { FactRow(stringResource(R.string.privacy_language_tv, p.deviceLanguage)) }

        if (p.apps.isEmpty()) item { PaneText(stringResource(R.string.privacy_no_routed_apps)) }
        p.apps.forEach { a ->
            item(key = "h:" + a.pkg) { SectionHeader(stringResource(R.string.privacy_app_header, a.label, countryName(a.country))) }
            item(key = "acc:" + a.pkg) {
                val has = listOfNotNull(
                    stringResource(R.string.privacy_perm_location).takeIf { a.location },
                    stringResource(R.string.privacy_perm_nearby).takeIf { a.nearby }
                )
                CheckRow(
                    ok = has.isEmpty(),
                    title = stringResource(R.string.privacy_app_access),
                    detail = if (has.isEmpty()) {
                        stringResource(R.string.privacy_app_access_none)
                    } else {
                        stringResource(R.string.privacy_app_access_has, has.joinToString(", "))
                    },
                    onClick = { actions.openAppSettings(a.pkg) },
                    modifier = Modifier.info(info, stringResource(R.string.privacy_app_access_info))
                )
            }
            item(key = "lang:" + a.pkg) {
                // Android doesn't let one app read another app's language
                // choice, so this is a suggestion, not a pass/fail check.
                ListItem(
                    selected = false,
                    onClick = { actions.openAppLanguage(a.pkg) },
                    headlineContent = { Text(stringResource(R.string.privacy_app_language)) },
                    supportingContent = { Text(stringResource(R.string.privacy_app_language_hint, a.suggestedLanguage)) },
                    leadingContent = { RowIcon(R.drawable.ic_info) },
                    modifier = Modifier.info(info, stringResource(R.string.privacy_app_language_info))
                )
            }
        }

        item { SectionHeader(stringResource(R.string.privacy_network)) }
        if (!state.routingOn) {
            item { PaneText(stringResource(R.string.privacy_network_off)) }
        } else {
            item {
                val dns by rememberLive(stats) { it.dnsLookups }
                CheckRead(stringResource(R.string.privacy_dns, dns))
            }
            item {
                val dot by rememberLive(stats) { it.dotRefused }
                CheckRead(stringResource(R.string.privacy_dot, dot))
            }
            item {
                if (state.localDevices) {
                    // Your own choice, so a fact and not a passed check.
                    FactRow(stringResource(R.string.privacy_ipv6_lan_allowed))
                } else {
                    CheckRead(stringResource(R.string.privacy_ipv6_lan))
                }
            }
            noIpv6.forEach { cc -> item(key = "v6:$cc") { CheckRead(stringResource(R.string.privacy_no_ipv6, countryName(cc))) } }
            item {
                val dropped by rememberLive(stats) { it.dropped }
                CheckRead(stringResource(R.string.privacy_dropped, dropped))
            }
        }
        item { SectionHeader(stringResource(R.string.privacy_strict_header)) }
        item {
            ListItem(
                selected = p.strict,
                colors = stateRowColors(),
                onClick = { actions.setStrict(!p.strict) },
                headlineContent = { Text(stringResource(R.string.privacy_strict)) },
                trailingContent = { Switch(checked = p.strict, onCheckedChange = null) },
                modifier = Modifier.switchRow(p.strict).info(info, stringResource(R.string.privacy_strict_info))
            )
        }
    }
}

/**
 * Permissions (transparency): everything TV Router itself may do, read from
 * Android at run time (Permissions.kt), so it always matches the installed
 * app, library-added permissions included. Status only, nothing to press:
 * readable rows like the country rows.
 *
 * Laid out like Google TV's own app permissions screen (Settings › Apps ›
 * an app › Permissions, seen on the Google TV Streamer: one line per
 * permission, its name and status): grouped Allowed / Not allowed, with a
 * second line only where there's something to do. Which feature
 * uses each one, and the exact Android name to check against
 * `adb shell dumpsys package`, are in the info strip while the row has focus.
 */
@Composable
internal fun PermissionsPane(state: UiState, first: Landing, modifier: Modifier, info: PaneInfo) {
    val pkg = LocalContext.current.packageName
    val (asks, install) = state.permissions.partition { it.asksUser || !it.onThisAndroid }
    // Granted by you in a system dialog or over adb, then those Android asks
    // about, then those allowed at install: the order of the earlier groups.
    val rows = buildList {
        add(
            PermEntry(
                "vpn",
                stringResource(R.string.perm_vpn),
                state.vpnAllowed,
                if (state.vpnAllowed) null else stringResource(R.string.perm_vpn_not_yet),
                stringResource(R.string.perm_vpn_why)
            )
        )
        add(
            PermEntry(
                "notification-access",
                stringResource(R.string.perm_notification_access),
                state.adJumpAccess,
                if (state.adJumpAccess) null else stringResource(R.string.perm_notification_access_ask),
                stringResource(R.string.perm_notification_access_why)
            )
        )
        (asks + install).forEach { add(permEntry(it, pkg)) }
    }
    val (allowed, notAllowed) = rows.partition { it.allowed }
    // Entering lands on the first row shown, whichever group it's in.
    val firstKey = (allowed + notAllowed).first().key
    PaneList(modifier, first, stringResource(R.string.permissions), info, stringResource(R.string.permissions_intro)) {
        if (allowed.isNotEmpty()) {
            item { SectionHeader(stringResource(R.string.perm_allowed)) }
            items(allowed, key = { "p:" + it.key }) { PermissionRow(it, info, it.key == firstKey, first) }
        }
        if (notAllowed.isNotEmpty()) {
            item { SectionHeader(stringResource(R.string.perm_not_allowed)) }
            items(notAllowed, key = { "p:" + it.key }) { PermissionRow(it, info, it.key == firstKey, first) }
        }
    }
}

/** One row of the Permissions pane: [status] only when there's something to know or do. */
private class PermEntry(val key: String, val title: String, val allowed: Boolean, val status: String?, val info: String)

@Composable
private fun permEntry(p: UiPermission, pkg: String): PermEntry {
    val (title, why) = when (p.name) {
        "android.permission.INTERNET" -> R.string.perm_internet to R.string.perm_internet_why
        "android.permission.ACCESS_NETWORK_STATE" -> R.string.perm_network_state to R.string.perm_network_state_why
        "android.permission.FOREGROUND_SERVICE" -> R.string.perm_fgs to R.string.perm_fgs_why
        "android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED" -> R.string.perm_fgs_exempt to R.string.perm_fgs_exempt_why
        "android.permission.RECEIVE_BOOT_COMPLETED" -> R.string.perm_boot to R.string.perm_boot_why
        "android.permission.ACCESS_LOCAL_NETWORK" -> R.string.perm_local_network to R.string.perm_local_network_why
        "android.permission.POST_NOTIFICATIONS" -> R.string.perm_notifications to R.string.perm_notifications_why
        "android.permission.REQUEST_INSTALL_PACKAGES" -> R.string.perm_install to R.string.perm_install_why
        "android.permission.UPDATE_PACKAGES_WITHOUT_USER_ACTION" -> R.string.perm_update_quietly to R.string.perm_update_quietly_why
        "$pkg.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" -> R.string.perm_androidx to R.string.perm_androidx_why
        else -> null to R.string.perm_unknown_why
    }
    val status = when {
        !p.onThisAndroid -> stringResource(R.string.perm_not_on_android)

        p.granted -> null

        // Requested only when you open Send from phone (MainActivity.startPhone).
        p.name == "android.permission.ACCESS_LOCAL_NETWORK" -> stringResource(R.string.perm_local_network_ask)

        // Asked once (MainActivity.askNotificationsOnce).
        p.name == "android.permission.POST_NOTIFICATIONS" -> stringResource(R.string.perm_notifications_off)

        // Allowed in Settings (Diagnostics › Updates › Allow installs).
        p.name == "android.permission.REQUEST_INSTALL_PACKAGES" -> stringResource(R.string.perm_install_ask)

        else -> null
    }
    // The exact Android name goes on its own line after the reason, unless
    // the title already is that name (a permission TV Router doesn't know).
    val reason = stringResource(why)
    return PermEntry(
        p.name,
        title?.let { stringResource(it) } ?: p.name,
        p.granted && p.onThisAndroid,
        status,
        if (title != null) reason + "\n" + p.name else reason
    )
}

@Composable
private fun PermissionRow(e: PermEntry, info: PaneInfo, isFirst: Boolean, first: Landing) {
    Readable((if (isFirst) Modifier.landing(first) else Modifier).info(info, e.info)) {
        Column {
            Text(e.title, style = MaterialTheme.typography.titleMedium)
            if (e.status != null) Text(e.status, style = MaterialTheme.typography.bodyMedium)
        }
    }
}
