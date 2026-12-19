package io.github.legogit007.tvrouter.ui

import android.text.format.DateUtils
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
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.key
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.tv.material3.Icon
import androidx.tv.material3.ListItem
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Switch
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.R

/** What the updater is busy with, in words; null when it's idle. */
@Composable
internal fun updateBusyText(u: UpdateUi): String? = when (u.phase) {
    UpdatePhase.IDLE -> null
    UpdatePhase.CHECKING -> stringResource(R.string.update_checking)
    UpdatePhase.DOWNLOADING -> stringResource(R.string.update_downloading, u.progress.coerceIn(0, 100))
    UpdatePhase.VERIFYING -> stringResource(R.string.update_verifying)
    UpdatePhase.INSTALLING -> stringResource(R.string.update_installing)
}

/**
 * Updates (Updater.kt): a note when TV Router came from F-Droid, this
 * version, Check for updates, the newer release with its notes and Install,
 * the "Install unknown apps" permission it needs, and the opt-in daily
 * check. Entering lands on Install when there's an update, else on Check
 * for updates.
 */
@Composable
internal fun UpdatesPane(u: UpdateUi, actions: UiActions, first: FocusRequester, modifier: Modifier, info: PaneInfo) {
    val busy = updateBusyText(u)
    val checkedText = if (u.checkedAt > 0) {
        stringResource(
            R.string.auto_lists_checked,
            DateUtils.formatDateTime(
                LocalContext.current,
                u.checkedAt,
                DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH
            )
        )
    } else {
        null
    }
    // A check that finds an update adds the Install row above Check for
    // updates; if you're on Check, move to Install, so it's in view.
    var checkFocused by remember { mutableStateOf(false) }
    LaunchedEffect(u.available) {
        if (u.available != null && checkFocused) {
            withFrameNanos {} // the new row is composed by the next frame
            try {
                first.requestFocus()
            } catch (_: IllegalStateException) {}
        }
    }
    PaneList(modifier, stringResource(R.string.updates), info, stringResource(R.string.updates_about)) {
        if (!u.supported) {
            item { PaneText(stringResource(R.string.update_unsupported, u.current)) }
            // Entering must land somewhere: the explanation, as a status row.
            item {
                Readable(Modifier.focusRequester(first)) {
                    Text(stringResource(R.string.update_unsupported_hint), style = MaterialTheme.typography.bodyMedium)
                }
            }
            return@PaneList
        }
        if (u.fromFDroid) item(key = "fdroid") { PaneText(stringResource(R.string.update_from_fdroid)) }
        val offer = u.available
        if (offer != null) {
            item(key = "install") {
                val needsPermission = !u.canInstall
                ListItem(
                    selected = false,
                    // Stays enabled while busy so D-pad focus stays on it; the actions
                    // do nothing while a check or install runs.
                    onClick = if (needsPermission) actions::allowInstalls else actions::installUpdate,
                    headlineContent = {
                        Text(
                            stringResource(
                                if (needsPermission) R.string.update_allow else R.string.update_install,
                                offer
                            )
                        )
                    },
                    supportingContent = {
                        val failed = u.installFailed && u.error != null && u.phase == UpdatePhase.IDLE
                        Text(
                            busy ?: if (failed) {
                                stringResource(R.string.update_failed, u.error.orEmpty())
                            } else if (needsPermission) {
                                stringResource(R.string.update_allow_steps)
                            } else {
                                stringResource(R.string.update_install_hint, formatBytes(u.sizeBytes))
                            },
                            color = if (failed) MaterialTheme.colorScheme.error else Color.Unspecified
                        )
                    },
                    leadingContent = { Icon(painterResource(R.drawable.ic_system_update), contentDescription = null) },
                    modifier = Modifier.focusRequester(first).info(
                        info,
                        if (needsPermission) {
                            stringResource(R.string.update_allow_info, stringResource(R.string.update_allow_cmd))
                        } else {
                            stringResource(R.string.update_install_info)
                        }
                    )
                )
            }
        }
        item(key = "check") {
            ListItem(
                selected = false,
                onClick = actions::checkForUpdates,
                headlineContent = { Text(stringResource(R.string.update_check)) },
                supportingContent = {
                    val checkError = u.error.takeUnless { u.installFailed }
                    val line = when {
                        u.phase == UpdatePhase.CHECKING -> busy
                        checkError != null -> stringResource(R.string.update_failed, checkError)
                        u.upToDate -> stringResource(R.string.update_up_to_date, u.current)
                        else -> checkedText ?: stringResource(R.string.update_version, u.current)
                    }
                    val failed = checkError != null && u.phase == UpdatePhase.IDLE
                    Text(line.orEmpty(), color = if (failed) MaterialTheme.colorScheme.error else Color.Unspecified)
                },
                modifier = (if (offer == null) Modifier.focusRequester(first) else Modifier)
                    .onFocusChanged { checkFocused = it.isFocused }
                    .info(info, stringResource(R.string.update_check_info))
            )
        }
        item(key = "daily") {
            ListItem(
                selected = false,
                onClick = actions::toggleDailyUpdates,
                headlineContent = { Text(stringResource(R.string.update_daily)) },
                supportingContent = if (u.daily && checkedText != null) ({ Text(checkedText) }) else null,
                trailingContent = { Switch(checked = u.daily, onCheckedChange = null) },
                modifier = Modifier.info(info, stringResource(R.string.update_daily_info))
            )
        }
        if (offer != null && u.notes.isNotBlank()) {
            item(key = "notes-header") { SectionHeader(stringResource(R.string.update_whats_new, offer)) }
            item(key = "notes") { ReadableText(u.notes, reference = true) }
        }
    }
}
