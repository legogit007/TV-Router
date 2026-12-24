package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.tv.material3.ListItem
import androidx.tv.material3.ListItemDefaults
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.Backup
import io.github.legogit007.tvrouter.ConfigStore
import io.github.legogit007.tvrouter.R
import kotlinx.coroutines.delay

/**
 * "Send from phone": QR code + address, or, once a config
 * arrives, the confirmation. Focus starts on "Don't import" so a stray OK
 * press can't import a config you didn't look at. Only the buttons take
 * focus; the instructions are a [ScrollingText], which becomes a focus stop
 * only if it doesn't fit (large text sizes), so it's still all reachable.
 */
@Composable
internal fun PhoneScreen(phone: PhoneUi, actions: UiActions) {
    // The screensaver would stop the activity, and leaving the app closes
    // the port (MainActivity.onStop), so keep the screen on while waiting.
    val view = LocalView.current
    DisposableEffect(view) {
        view.keepScreenOn = true
        onDispose { view.keepScreenOn = false }
    }
    val focus = remember { FocusRequester() }
    val pending = phone.pending
    LaunchedEffect(pending, phone.ask, phone.restore, phone.working) {
        withFrameNanos {}
        try {
            focus.requestFocus()
        } catch (_: IllegalStateException) {}
    }

    Column(Modifier.fillMaxSize()) {
        Text(
            stringResource(if (phone.backup) R.string.backup_phone else R.string.phone_send),
            style = MaterialTheme.typography.headlineSmall,
            modifier = Modifier.semantics { heading() }
        )
        Spacer(Modifier.height(16.dp))
        phone.ask?.let { ask ->
            PhoneQuestion(
                lines = listOf(
                    stringResource(R.string.backup_ask_title) to true,
                    stringResource(R.string.backup_ask_code) to false,
                    ask.code to true,
                    stringResource(R.string.phone_confirm_from, ask.fromIp) to false,
                    stringResource(R.string.backup_ask_check) to false
                ),
                no = stringResource(R.string.backup_dont_allow) to { actions.answerBackup(false) },
                yes = stringResource(R.string.backup_allow) to { actions.answerBackup(true) },
                focus = focus
            )
            return@Column
        }
        phone.restore?.let { r ->
            val sum = r.summary
            val socks5 = if (sum.socks5.isEmpty()) {
                emptyList()
            } else {
                listOf(
                    stringResource(R.string.restore_socks5, sum.socks5.joinToString(", ") { countryName(it) }) to false,
                    stringResource(R.string.socks5_warning) to false
                )
            }
            PhoneQuestion(
                lines = listOf(
                    stringResource(R.string.restore_title) to true,
                    stringResource(R.string.phone_confirm_from, r.fromIp) to false,
                    stringResource(R.string.restore_made, Backup.madeOn(sum.created), sum.appVersion) to false,
                    stringResource(
                        R.string.restore_countries,
                        sum.countries.entries.joinToString(", ") { (cc, n) -> "${countryName(cc)} ($n)" }
                    ) to false,
                    *socks5.toTypedArray(),
                    pluralStringResource(R.plurals.restore_apps, sum.apps, sum.apps, sum.routes) to false,
                    stringResource(R.string.restore_replaces) to false
                ),
                no = stringResource(R.string.restore_dont) to { actions.answerRestore(false) },
                yes = stringResource(R.string.restore_do) to { actions.answerRestore(true) },
                focus = focus
            )
            return@Column
        }
        if (phone.working) {
            PaneText(stringResource(R.string.backup_working))
            return@Column
        }
        if (pending != null) {
            Column(Modifier.fillMaxWidth(0.7f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                // The question's details: read, not pressed.
                ScrollingText(Modifier.weight(1f, fill = false)) {
                    PaneText(
                        stringResource(R.string.phone_confirm_title, countryName(pending.country), pending.country),
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        heading = true
                    )
                    PaneText(stringResource(R.string.phone_confirm_from, pending.fromIp))
                    PaneText(stringResource(R.string.phone_confirm_server, pending.endpoints.joinToString(", ")))
                    when (pending.kind) {
                        SHADOWSOCKS -> PaneText(stringResource(R.string.phone_confirm_shadowsocks))

                        HYSTERIA2 -> PaneText(stringResource(R.string.phone_confirm_hysteria2))

                        SOCKS5 -> PaneText(stringResource(R.string.socks5_warning), color = MaterialTheme.colorScheme.onSurface)

                        else -> {
                            PaneText(stringResource(R.string.phone_confirm_address, pending.addresses.joinToString(", ")))
                            PaneText(stringResource(if (pending.psk) R.string.phone_confirm_psk_yes else R.string.phone_confirm_psk_no))
                        }
                    }
                    val canSpareText = pending.spares < ConfigStore.MAX_SPARES
                    if (pending.replaces) {
                        PaneText(
                            if (canSpareText) {
                                stringResource(R.string.phone_confirm_replaces, countryName(pending.country))
                            } else {
                                pluralStringResource(
                                    R.plurals.phone_confirm_spares_full,
                                    ConfigStore.MAX_SPARES,
                                    countryName(pending.country),
                                    ConfigStore.MAX_SPARES
                                )
                            }
                        )
                    }
                    PaneText(stringResource(R.string.phone_confirm_check))
                }
                Spacer(Modifier.height(8.dp))
                val canSpare = pending.replaces && pending.spares < ConfigStore.MAX_SPARES
                ListItem(
                    selected = false,
                    onClick = { actions.answerPhoneImport(false, false) },
                    headlineContent = { Text(stringResource(R.string.phone_reject)) },
                    modifier = Modifier.focusRequester(focus)
                )
                ListItem(
                    selected = false,
                    onClick = { actions.answerPhoneImport(true, false) },
                    headlineContent = { Text(stringResource(if (pending.replaces) R.string.phone_replace else R.string.phone_accept)) }
                )
                if (canSpare) {
                    ListItem(
                        selected = false,
                        onClick = { actions.answerPhoneImport(true, true) },
                        headlineContent = { Text(stringResource(R.string.phone_add_spare)) },
                        supportingContent = {
                            Text(pluralStringResource(R.plurals.phone_spare_count, pending.spares, pending.spares))
                        }
                    )
                }
            }
            return@Column
        }
        Row(horizontalArrangement = Arrangement.spacedBy(40.dp)) {
            val qr = remember(phone.qr) { phone.qr.asImageBitmap() }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                // QR codes need a light background with a quiet zone; the bitmap includes both.
                Image(qr, contentDescription = stringResource(R.string.phone_qr_description), modifier = Modifier.size(260.dp))
                Spacer(Modifier.height(12.dp))
                Text(
                    if (phone.connectedFrom != null) {
                        stringResource(R.string.phone_connected, phone.connectedFrom)
                    } else {
                        stringResource(R.string.phone_waiting)
                    },
                    style = MaterialTheme.typography.titleSmall,
                    color = if (phone.connectedFrom != null) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    modifier = Modifier.width(260.dp).semantics { liveRegion = LiveRegionMode.Polite }
                )
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                ScrollingText(Modifier.weight(1f, fill = false)) {
                    PhoneStep(stringResource(R.string.phone_step1_title))
                    PaneText(stringResource(R.string.phone_step1))
                    // The address to type: full contrast, monospace.
                    PaneText(
                        phone.url,
                        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    PhoneStep(stringResource(if (phone.backup) R.string.backup_step2_title else R.string.phone_step2_title))
                    if (phone.backup) {
                        PaneText(stringResource(R.string.backup_step2))
                        PaneText(stringResource(R.string.backup_encrypted))
                    } else {
                        PaneText(stringResource(R.string.phone_step2))
                        PaneText(stringResource(R.string.phone_encrypted))
                    }
                    if (phone.connectedFrom == null) PaneText(stringResource(R.string.phone_trouble))
                    phone.message?.let { PaneText(it) }
                }
                TimeLeft(phone.expiresAtMillis)
                ListItem(
                    selected = false,
                    onClick = actions::stopPhoneImport,
                    headlineContent = { Text(stringResource(R.string.phone_stop)) },
                    modifier = Modifier.focusRequester(focus),
                    // A wide row: the usual 1.05 would cross the screen's safe margin.
                    scale = ListItemDefaults.scale(focusedScale = 1.025f)
                )
            }
        }
    }
}

/**
 * The phone session's countdown. Its own composable, so the once-a-second
 * tick redraws this row only, not the whole phone screen (Compose
 * performance: "Defer reads as long as possible").
 */
@Composable
private fun TimeLeft(expiresAtMillis: Long) {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(expiresAtMillis) {
        while (true) {
            now = System.currentTimeMillis()
            delay(1000)
        }
    }
    val left = ((expiresAtMillis - now) / 1000).coerceAtLeast(0)
    PaneText(stringResource(R.string.phone_time_left, left / 60, left % 60))
}

/**
 * A yes/no question on the phone screen: details to read (pairs of text and
 * whether it's shown large; the first line is the question's heading), then
 * the buttons, with focus on [no] so a stray press changes nothing.
 */
@Composable
private fun PhoneQuestion(
    lines: List<Pair<String, Boolean>>,
    no: Pair<String, () -> Unit>,
    yes: Pair<String, () -> Unit>,
    focus: FocusRequester
) {
    Column(Modifier.fillMaxWidth(0.7f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        ScrollingText(Modifier.weight(1f, fill = false)) {
            lines.forEachIndexed { i, (text, big) ->
                if (big) {
                    PaneText(
                        text,
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        heading = i == 0
                    )
                } else {
                    PaneText(text)
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        ListItem(
            selected = false,
            onClick = no.second,
            headlineContent = { Text(no.first) },
            modifier = Modifier.focusRequester(focus)
        )
        ListItem(selected = false, onClick = yes.second, headlineContent = { Text(yes.first) })
    }
}

/**
 * Something typed with the TV's on-screen keyboard: a title, what to type, the
 * field, then [buttons]. Focus starts in the field, which takes only the
 * characters in [keep], [max] of them at most. Others are dropped rather than the
 * whole edit refused, so a pasted text with a stray space still goes in.
 */
@Composable
private fun TypeScreen(
    title: String,
    text: String,
    keep: (Char) -> Boolean,
    max: Int,
    keyboard: KeyboardType,
    onDone: (String) -> Unit,
    buttons: @Composable (typed: String) -> Unit
) {
    val field = rememberTextFieldState()
    val focus = remember { FocusRequester() }
    var typing by remember { mutableStateOf(false) }
    val focusManager = LocalFocusManager.current
    LaunchedEffect(Unit) {
        withFrameNanos {}
        try {
            focus.requestFocus()
        } catch (_: IllegalStateException) {}
    }
    Column(Modifier.fillMaxWidth(0.7f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(title, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
        PaneText(text)
        BasicTextField(
            state = field,
            inputTransformation = {
                val kept = asCharSequence().filter(keep).take(max)
                if (!kept.contentEquals(asCharSequence())) replace(0, length, kept)
            },
            lineLimits = TextFieldLineLimits.SingleLine,
            textStyle = MaterialTheme.typography.titleMedium.copy(
                color = MaterialTheme.colorScheme.onSurface,
                fontFamily = FontFamily.Monospace
            ),
            cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = keyboard, imeAction = ImeAction.Done),
            onKeyboardAction = { onDone(field.text.toString()) },
            modifier = Modifier
                .fillMaxWidth()
                .focusRequester(focus)
                .onFocusChanged { typing = it.isFocused }
                // A text field keeps the D-pad's Down on TV; move on to the buttons.
                .onPreviewKeyEvent { e ->
                    if (e.type == KeyEventType.KeyDown && e.key == Key.DirectionDown) {
                        focusManager.moveFocus(FocusDirection.Down)
                    } else {
                        false
                    }
                }
                .border(
                    2.dp,
                    if (typing) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.border,
                    RoundedCornerShape(12.dp)
                )
                .padding(16.dp)
                // The field has no visible label of its own: its name is the
                // screen's title, so a screen reader says what to type.
                .semantics { contentDescription = title }
        )
        buttons(field.text.toString())
    }
}

/** Your proxycheck.io key: only what one can hold (ASCII letters, digits, hyphens), so Save can't fail. */
@Composable
internal fun KeyScreen(keySet: Boolean, actions: UiActions) = TypeScreen(
    stringResource(R.string.proxycheck_key),
    stringResource(R.string.proxycheck_key_screen),
    keep = { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' },
    max = 64,
    KeyboardType.Password,
    actions::saveProxycheckKey
) { typed ->
    ListItem(
        selected = false,
        enabled = typed.isNotEmpty(),
        onClick = { actions.saveProxycheckKey(typed) },
        headlineContent = { Text(stringResource(R.string.proxycheck_key_save)) }
    )
    if (keySet) {
        ListItem(
            selected = false,
            onClick = { actions.saveProxycheckKey("") },
            headlineContent = { Text(stringResource(R.string.proxycheck_key_remove)) }
        )
    }
    ListItem(
        selected = false,
        onClick = { actions.editProxycheckKey(false) },
        headlineContent = { Text(stringResource(R.string.proxycheck_key_cancel)) }
    )
}

/** A site to block, or an address copied from a browser: the site's name is taken from it. */
@Composable
internal fun SiteScreen(error: String?, actions: UiActions) = TypeScreen(
    stringResource(R.string.block_site),
    stringResource(R.string.block_site_screen),
    keep = { it in '!'..'~' },
    max = 500,
    KeyboardType.Uri,
    actions::blockSite
) { typed ->
    error?.let {
        Text(
            it,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.error,
            modifier = Modifier.padding(horizontal = 16.dp).semantics { liveRegion = LiveRegionMode.Polite }
        )
    }
    ListItem(
        selected = false,
        enabled = typed.isNotEmpty(),
        onClick = { actions.blockSite(typed) },
        headlineContent = { Text(stringResource(R.string.block_site_confirm)) }
    )
    ListItem(
        selected = false,
        onClick = { actions.addBlockedSite(false) },
        headlineContent = { Text(stringResource(R.string.block_site_cancel)) }
    )
}

/** A numbered step heading on the phone screen, in the primary colour. */
@Composable
private fun PhoneStep(text: String) {
    Box(Modifier.padding(top = 8.dp)) {
        PaneText(text, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary, heading = true)
    }
}
