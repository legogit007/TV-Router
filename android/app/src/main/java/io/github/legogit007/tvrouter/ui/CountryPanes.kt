package io.github.legogit007.tvrouter.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.tv.material3.ListItem
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.R

/** A config kind's own name, as Tvroute.configKind gives it; "" when the config can't be read. */
private fun kindName(kind: String) = when (kind) {
    "wireguard" -> "WireGuard"
    "amneziawg" -> "AmneziaWG"
    SHADOWSOCKS -> "Shadowsocks"
    SOCKS5 -> "SOCKS5"
    HYSTERIA2 -> "Hysteria 2"
    else -> kind
}

@Composable
private fun configName(index: Int) = if (index == 0) stringResource(R.string.config_main) else stringResource(R.string.config_spare, index)

/** "WireGuard · server:port". Never a key: the screen isn't given any. */
@Composable
private fun UiConfig.summary(): String = if (kind.isEmpty()) stringResource(R.string.config_unreadable) else "${kindName(kind)} · $server"

/** One country's configs, each opening its own pane, and removing the country. */
@Composable
internal fun CountryPane(
    country: String,
    state: UiState,
    stats: () -> LiveStats,
    first: Landing,
    modifier: Modifier,
    info: PaneInfo,
    from: Dest?,
    onOpen: (Dest) -> Unit
) {
    // Kept while the country goes away, so focus has a row to be on until the pane changes.
    val last = remember { arrayOfNulls<CountryConfigs>(1) }
    val configs = state.configs[country]?.also { last[0] = it } ?: last[0] ?: return
    // Which one carries the traffic now; null while the country has no tunnel.
    val inUse by rememberLive(stats, country) { s -> if (country in s.tunnels) (s.onSpare[country] ?: 1) - 1 else null }
    val landOn = when (from) {
        is Dest.Config -> from.index.coerceAtMost(configs.list.lastIndex)
        is Dest.RemoveConfig -> -1
        else -> 0
    }
    PaneList(modifier, first, countryName(country), info, stringResource(R.string.country_about)) {
        item { SectionHeader(stringResource(R.string.country_configs)) }
        items(configs.list.size, key = { "config$it" }) { i ->
            val config = configs.list[i]
            ListItem(
                selected = false,
                onClick = { onOpen(Dest.Config(country, i)) },
                headlineContent = { Text(configName(i)) },
                supportingContent = {
                    val text = config.summary()
                    Text(
                        if (state.routingOn && inUse == i) stringResource(R.string.config_in_use, text) else text,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                leadingContent = { RowIcon(R.drawable.ic_key) },
                modifier = (if (i == landOn) Modifier.landing(first) else Modifier)
                    .info(info, stringResource(if (i == 0) R.string.config_main_info else R.string.config_spare_info))
            )
        }
        item { FooterDivider() }
        item(key = "remove") {
            ListItem(
                selected = false,
                onClick = { onOpen(Dest.RemoveConfig(country, null)) },
                headlineContent = { Text(stringResource(R.string.country_remove)) },
                leadingContent = { RowIcon(R.drawable.ic_delete) },
                modifier = (if (landOn == -1) Modifier.landing(first) else Modifier)
                    .info(info, stringResource(R.string.country_remove_info))
            )
        }
    }
}

/**
 * The configs [country] had when the pane opened. Once they are others
 * (the change made here is done, or one came in over adb), "spare 2" may be
 * another config, so the pane gives way to the country's own ([onGoTo]). When the
 * country itself is gone, RouterScreen moves on to Countries.
 */
@Composable
private fun configsOnOpening(country: String, state: UiState, onGoTo: (Dest) -> Unit): CountryConfigs {
    val seen = remember { state.configs[country] ?: CountryConfigs() }
    val now = state.configs[country]?.stamp
    LaunchedEffect(now) { if (now != null && now != seen.stamp) onGoTo(Dest.Country(country)) }
    return seen
}

/** One config: what it is, making it the main one, and removing it. */
@Composable
internal fun ConfigPane(
    dest: Dest.Config,
    state: UiState,
    actions: UiActions,
    first: Landing,
    modifier: Modifier,
    info: PaneInfo,
    from: Dest?,
    onOpen: (Dest) -> Unit,
    onGoTo: (Dest) -> Unit
) {
    val configs = configsOnOpening(dest.country, state, onGoTo)
    val config = configs.list.getOrNull(dest.index) ?: return
    val spare = dest.index > 0
    val landOnRemove = !spare || from is Dest.RemoveConfig
    PaneList(modifier, first, stringResource(R.string.config_title, countryName(dest.country), configName(dest.index)), info) {
        item { PaneText(config.summary()) }
        if (spare) {
            item {
                ListItem(
                    selected = false,
                    onClick = { actions.makeMain(dest.country, dest.index, configs.stamp) },
                    headlineContent = { Text(stringResource(R.string.config_make_main)) },
                    leadingContent = { RowIcon(R.drawable.ic_check) },
                    modifier = (if (landOnRemove) Modifier else Modifier.landing(first))
                        .info(info, stringResource(R.string.config_make_main_info))
                )
            }
        }
        item {
            ListItem(
                selected = false,
                onClick = { onOpen(Dest.RemoveConfig(dest.country, dest.index)) },
                headlineContent = { Text(stringResource(R.string.config_remove)) },
                leadingContent = { RowIcon(R.drawable.ic_delete) },
                modifier = if (landOnRemove) Modifier.landing(first) else Modifier
            )
        }
    }
}

/** Asks before a config, or the whole country, is removed. Focus starts on Cancel. */
@Composable
internal fun RemoveConfigPane(
    dest: Dest.RemoveConfig,
    state: UiState,
    actions: UiActions,
    first: Landing,
    modifier: Modifier,
    onBack: () -> Unit,
    onGoTo: (Dest) -> Unit
) {
    val country = countryName(dest.country)
    val configs = configsOnOpening(dest.country, state, onGoTo)
    // The only config is the country.
    val index = dest.index?.takeIf { configs.list.size > 1 }
    val users = remember { state.apps.filter { it.country == dest.country } }
    val what = if (index == null) country else stringResource(R.string.config_title, country, configName(index))
    PaneList(modifier, first, stringResource(R.string.remove_title, what)) {
        when {
            index == null -> {
                item { PaneText(pluralStringResource(R.plurals.remove_country_text, configs.list.size, configs.list.size)) }
                if (users.isNotEmpty()) {
                    item { PaneText(stringResource(R.string.remove_country_apps, users.joinToString(", ") { it.label })) }
                }
            }

            index == 0 -> item { PaneText(stringResource(R.string.remove_main_text)) }

            else -> item { PaneText(stringResource(R.string.remove_spare_text)) }
        }
        item {
            ListItem(
                selected = false,
                onClick = onBack,
                headlineContent = { Text(stringResource(R.string.remove_cancel)) },
                modifier = Modifier.landing(first)
            )
        }
        item {
            ListItem(
                selected = false,
                onClick = { actions.removeConfig(dest.country, index, configs.stamp) },
                headlineContent = { Text(stringResource(R.string.remove_confirm)) }
            )
        }
    }
}
