package io.github.legogit007.tvrouter.ui

import android.graphics.Bitmap
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.foundation.Image
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.gestures.animateScrollBy
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Stable
import androidx.compose.runtime.State
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.structuralEqualityPolicy
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.takeOrElse
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.layout.boundsInRoot
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.tv.material3.ClickableSurfaceDefaults
import androidx.tv.material3.Icon
import androidx.tv.material3.ListItem
import androidx.tv.material3.ListItemColors
import androidx.tv.material3.ListItemDefaults
import androidx.tv.material3.LocalContentColor
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.RadioButton
import androidx.tv.material3.RadioButtonDefaults
import androidx.tv.material3.Surface
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.R
import kotlin.math.abs
import kotlinx.coroutines.launch

/**
 * One value picked from a fast-changing source (LiveStats, the log). The
 * reader recomposes only when the picked value changes, not on every tick
 * (Compose performance: "Use derivedStateOf to limit recompositions").
 * [key]: whatever [pick] captures besides the source, such as a package name.
 */
@Composable
internal fun <S, T> rememberLive(source: () -> S, key: Any? = null, pick: (S) -> T): State<T> =
    remember(source, key) { derivedStateOf(structuralEqualityPolicy()) { pick(source()) } }

/**
 * Pane title stays fixed above the list, so scrolling never hides it.
 * With [info], an info strip under the list explains the focused row, or
 * shows [about] (what the pane is for) while no row with an explanation has
 * focus (see InfoStrip).
 */
@Composable
internal fun PaneList(
    modifier: Modifier,
    first: Landing,
    title: String,
    info: PaneInfo? = null,
    about: String? = null,
    content: LazyListScope.() -> Unit
) {
    BoxWithConstraints(Modifier.fillMaxSize()) {
        // The info strip may take at most half the pane. At the largest text
        // size a TV screen is about 540 dp tall: half the pane is about five
        // lines of explanation, and the list keeps room for the focused row
        // clear of its faded edges.
        val stripMax = maxHeight * 0.5f
        PaneColumn(modifier, title, info, about, stripMax, first.list, content)
    }
}

@Composable
internal fun PaneTitle(title: String) {
    // A heading. With a screen reader on it also takes focus (Up from the
    // pane's first control), so the pane's name can be read; otherwise
    // TalkBack on TV, which follows D-pad focus, never reaches it.
    if (LocalScreenReader.current) {
        Readable(Modifier.padding(bottom = 2.dp), heading = true) {
            Text(title, style = MaterialTheme.typography.titleLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    } else {
        Text(
            title,
            style = MaterialTheme.typography.titleLarge,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            // On the same left edge as the rows and text under it.
            modifier = Modifier.padding(start = RowText, bottom = 8.dp).semantics { heading() }
        )
    }
}

@Composable
private fun PaneColumn(
    modifier: Modifier,
    title: String,
    info: PaneInfo?,
    about: String?,
    stripMax: Dp,
    listState: LazyListState,
    content: LazyListScope.() -> Unit
) {
    Column(Modifier.fillMaxSize()) {
        PaneTitle(title)
        val focusManager = LocalFocusManager.current
        val scope = rememberCoroutineScope()
        Box(Modifier.fillMaxWidth().weight(1f)) {
            CompositionLocalProvider(LocalPaneList provides listState, LocalBringIntoViewSpec provides clearOfFades()) {
                LazyColumn(
                    // Up on the pane's first control: nothing above takes focus
                    // (intro text, headers), and a focused row is only scrolled
                    // just into view, so text above it could stay hidden. Reached
                    // here only when no row used the key; Up moves focus as it
                    // would anyway, and where there's nowhere to go, the list
                    // scrolls back to its top instead (Navigation on TV: the D-pad
                    // must "scroll the whole list").
                    modifier.onKeyEvent { e ->
                        if (e.key != Key.DirectionUp || e.type != KeyEventType.KeyDown) return@onKeyEvent false
                        if (!focusManager.moveFocus(FocusDirection.Up) && listState.canScrollBackward) {
                            scope.launch { listState.animateScrollToItem(0) }
                        }
                        true
                    },
                    state = listState,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    contentPadding = PaddingValues(vertical = 8.dp)
                ) {
                    content()
                }
            }
            EdgeFades(listState, MaterialTheme.colorScheme.surface)
        }
        if (info != null) InfoStrip(info, about, stripMax)
    }
}

/**
 * The explanation for the row that has focus. Google TV's own
 * Settings explain the focused item in an info panel next to the list (seen
 * on the Google TV Streamer, Settings › Network and internet), and Android's
 * Settings guidelines keep a row to its title and status and put longer
 * explanations elsewhere ("If a setting requires a longer explanation, add a
 * description on a second screen"). One per pane, created with the pane, so
 * it starts empty on every destination change.
 */
@Stable
internal class PaneInfo {
    var text by mutableStateOf<String?>(null)
}

/**
 * Shows [text] in the pane's info strip while this row has focus. Clears it
 * when the row loses focus, so a row without an explanation never shows the
 * previous row's.
 */
internal fun Modifier.info(holder: PaneInfo, text: String?): Modifier = if (text == null) {
    this
} else {
    onFocusChanged {
        if (it.isFocused) {
            holder.text = text
        } else if (holder.text == text) {
            holder.text = null
        }
    }
}

/**
 * Info strip under a pane's list: ⓘ and the explanation, sized to its text.
 * It starts at two lines at the default text size, so the list keeps the room.
 * A longer explanation grows it, up to [max], beyond which the text ends in an
 * ellipsis, and it stays that tall until you leave the pane, so the list
 * doesn't move back and forth with focus. When the list gets shorter, it
 * scrolls to keep the focused row in view. Only this composable
 * reads [PaneInfo.text], so a focus move redraws the strip and nothing else
 * (Compose performance: "Defer reads as long as possible"). TalkBack
 * announces a new explanation as a polite live region, after the row itself
 * (WCAG 2.2 SC 4.1.3).
 */
@Composable
private fun InfoStrip(info: PaneInfo, about: String?, max: Dp) {
    val cs = MaterialTheme.colorScheme
    // Nothing to say: no empty band. Panes whose rows only sometimes have an
    // explanation pass [about], so the strip doesn't come and go, and the list
    // doesn't change height, as focus moves.
    var tallest by remember { mutableIntStateOf(0) }
    val text = info.text ?: about ?: return
    val style = MaterialTheme.typography.bodyMedium
    // Two lines at the default text size, measured as Text measures minLines
    // but with font scaling left out, so it stays the same height at larger
    // sizes.
    val density = LocalDensity.current
    val measurer = rememberTextMeasurer()
    val minText = remember(style, density.density) {
        val unscaled = Density(density.density, fontScale = 1f)
        val height = measurer.measure("H\nH", style, density = unscaled).size.height
        with(density) { height.toDp() }
    }
    Column(Modifier.fillMaxWidth().padding(top = 8.dp)) {
        Box(
            Modifier
                .padding(horizontal = RowText)
                .fillMaxWidth()
                .height(1.dp)
                .background(cs.borderVariant)
        )
        Row(
            Modifier
                .fillMaxWidth()
                .heightIn(max = max)
                .padding(start = RowText, end = RowText, top = 12.dp)
                .semantics { liveRegion = LiveRegionMode.Polite },
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                painterResource(R.drawable.ic_info),
                contentDescription = null,
                tint = cs.onSurfaceVariant,
                modifier = Modifier.size(24.dp)
            )
            Text(
                text,
                style = style,
                color = cs.onSurfaceVariant,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier
                    .onSizeChanged { tallest = maxOf(tallest, it.height) }
                    .heightIn(min = maxOf(minText, with(density) { tallest.toDp() }))
            )
        }
    }
}

/** A titled paragraph (or several) for Diagnostics › How it works: the title says what it's about. */
@Composable
internal fun Topic(title: String, vararg paragraphs: String) {
    Readable(reference = true) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            paragraphs.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
        }
    }
}

/** One Get started step: number and name, what to do, and a check icon when done. */
@Composable
internal fun Step(title: String, detail: String, done: Boolean, onClick: () -> Unit, modifier: Modifier) {
    ListItem(
        selected = false,
        onClick = onClick,
        headlineContent = { Text(title) },
        supportingContent = { Text(detail) },
        // Done is shown by an icon plus the word "Done", not colour alone.
        trailingContent = {
            if (done) Icon(painterResource(R.drawable.ic_check), contentDescription = stringResource(R.string.step_done_description))
        },
        modifier = modifier
    )
}

/**
 * Message bar under the title. TalkBack announces it as a polite
 * live region (WCAG 2.2 SC 4.1.3 Status Messages) without moving focus to it;
 * it can be reached with Up and dismissed with OK, and clears on the next action.
 */
@Composable
internal fun NoticeBar(text: String, onDismiss: () -> Unit, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    Surface(
        onClick = onDismiss,
        modifier = modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
        shape = ClickableSurfaceDefaults.shape(RoundedCornerShape(12.dp)),
        colors = ClickableSurfaceDefaults.colors(
            containerColor = cs.secondaryContainer,
            contentColor = cs.onSecondaryContainer,
            focusedContainerColor = cs.inverseSurface,
            focusedContentColor = cs.inverseOnSurface
        ),
        scale = ClickableSurfaceDefaults.scale(focusedScale = 1.02f)
    ) {
        Row(
            Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(painterResource(R.drawable.ic_info), contentDescription = null)
            Text(text, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
            Text(stringResource(R.string.notice_dismiss), style = MaterialTheme.typography.labelLarge)
        }
    }
}

/**
 * A group's name above its rows, marked as a heading. With a screen reader
 * on it takes focus, so the group is announced on the way into it (TalkBack
 * evaluation for TV: row headings are announced).
 */
@Composable
internal fun SectionHeader(text: String) {
    if (LocalScreenReader.current) {
        Readable(Modifier.padding(top = 6.dp), heading = true) {
            // A focused Readable is near-white, where primary would lose contrast.
            val focused = LocalContentColor.current == MaterialTheme.colorScheme.inverseOnSurface
            Text(
                text,
                style = MaterialTheme.typography.labelLarge,
                color = if (focused) LocalContentColor.current else MaterialTheme.colorScheme.primary
            )
        }
        return
    }
    Text(
        text,
        style = MaterialTheme.typography.labelLarge,
        // Primary, as Android's own Settings colours its category headers, so
        // groups stand apart from the rows under them (16 sp+ label, 10.9:1).
        color = MaterialTheme.colorScheme.primary,
        // 16dp: the same start as list items' text (RowText), so a group's
        // header, rows and text share one left edge (measured on the TV, 0.17.7).
        modifier = Modifier.padding(start = RowText, top = 12.dp, bottom = 4.dp).semantics { heading() }
    )
}

/**
 * Thin line that closes a group of controls: above a pane's footer text or
 * its last, separate action (Settings guidelines: dividers "cluster settings
 * in a group"; "The footer should always have a divider at the top"). Not
 * focusable. borderVariant is tv-material's outlineVariant, Material's colour
 * for decorative dividers.
 */
@Composable
internal fun FooterDivider() {
    Box(
        Modifier
            .padding(horizontal = RowText, vertical = 8.dp)
            .fillMaxWidth()
            .height(1.dp)
            .background(MaterialTheme.colorScheme.borderVariant)
    )
}

/** The pane list around a row (PaneList); read by [Readable]. */
private val LocalPaneList = compositionLocalOf<LazyListState?> { null }

/** Where tv-material ListItem puts its text: 16dp in from the row's edge (measured with uiautomator on the TV). */
private val RowText = 16.dp

/**
 * Scrolls long text [direction] by half the list's height; less per repeat
 * while the key is held, so it runs smoothly. When no more than that is
 * [hidden], it scrolls to the text's end and [margin] past it.
 */
internal suspend fun LazyListState.scrollText(direction: Int, held: Boolean, hidden: Float = Float.MAX_VALUE, margin: Float = 0f) {
    val half = layoutInfo.viewportSize.height / 2f
    val step = if (held) half / 4 else half
    val by = direction * if (hidden <= step) hidden + margin else step
    if (held) scrollBy(by) else animateScrollBy(by)
}

/**
 * A row that can take D-pad focus without being a control. Only for two
 * things: a status row in a list (a country, a permission, a passed check),
 * the way Google TV's Settings › About lists Model and version as rows; and
 * long reference text at the end of a pane with no control after it
 * (Diagnostics › How it works, the log, how to add a country over adb, the
 * notes on preshared keys),
 * which the D-pad couldn't scroll to otherwise (Navigation on TV: up and
 * down must "scroll the whole list"). [reference] text is a focus stop only
 * while its list is longer than the screen. Text taller than the list (long
 * release notes, or a note at the largest text size) is scrolled by Up and
 * Down before they move on.
 * Explanations next to controls use [PaneText], which never takes focus.
 * Focus uses the same inverse highlight as tv-material list items. Not clickable.
 * [heading]: the row is a title or a group's name.
 */
@Composable
internal fun Readable(
    modifier: Modifier = Modifier,
    reference: Boolean = false,
    heading: Boolean = false,
    content: @Composable () -> Unit
) {
    var focused by remember { mutableStateOf(false) }
    val cs = MaterialTheme.colorScheme
    // Reference text is a focus stop only while its list is longer than the
    // screen (a pane that fits shows it all without one).
    val list = LocalPaneList.current
    val overflows = list == null || list.canScrollForward || list.canScrollBackward
    val scope = rememberCoroutineScope()
    val screenReader = LocalScreenReader.current
    val fade = with(LocalDensity.current) { EdgeFade.toPx() }
    val place = remember { arrayOfNulls<LayoutCoordinates>(1) }
    Box(
        modifier
            .fillMaxWidth()
            .semantics(mergeDescendants = true) { if (heading) heading() }
            .onGloballyPositioned { place[0] = it }
            .onFocusChanged { focused = it.isFocused }
            .onKeyEvent { e ->
                val at = place[0]?.takeIf { it.isAttached }
                // A screen reader has read the whole text, so there the keys move on.
                if (list == null || at == null || screenReader || e.type != KeyEventType.KeyDown) return@onKeyEvent false
                // Only text that can't fit between the fades: a row that fits
                // may still be scrolling into view, and must not hold up the keys.
                if (at.size.height <= list.layoutInfo.viewportSize.height - 2 * fade) return@onKeyEvent false
                val seen = at.boundsInRoot()
                val top = at.positionInRoot().y
                val (direction, hidden) = when (e.key) {
                    Key.DirectionDown -> 1 to top + at.size.height - seen.bottom
                    Key.DirectionUp -> -1 to seen.top - top
                    else -> return@onKeyEvent false
                }
                if (hidden <= 1) return@onKeyEvent false
                // The last step brings the text's end clear of the fade.
                scope.launch { list.scrollText(direction, held = e.nativeKeyEvent.repeatCount > 0, hidden, fade) }
                true
            }
            .focusable(enabled = !reference || overflows || screenReader)
            .clip(RoundedCornerShape(8.dp))
            .background(if (focused) cs.inverseSurface else Color.Transparent)
            .padding(horizontal = RowText, vertical = 6.dp)
    ) {
        CompositionLocalProvider(LocalContentColor provides if (focused) cs.inverseOnSurface else cs.onSurfaceVariant) {
            content()
        }
    }
}

/**
 * Text that explains a pane or a control: never takes focus, so the focus
 * highlight only ever sits on something you can act on (Navigation on TV:
 * "always have an item in focus that a user can take action on"; Google
 * TV's own Settings keep explanations out of the focus order too). Same
 * padding and colour as [ReadableText], so swapping one for the other
 * doesn't move anything on screen.
 */
@Composable
internal fun PaneText(
    text: String,
    style: TextStyle = MaterialTheme.typography.bodyMedium,
    color: Color = Color.Unspecified,
    heading: Boolean = false
) {
    // With a screen reader on, the text takes focus as it used to, so it's read.
    if (LocalScreenReader.current) {
        Readable(heading = heading) { Text(text, style = style) }
        return
    }
    Text(
        text,
        style = style,
        color = color.takeOrElse { MaterialTheme.colorScheme.onSurfaceVariant },
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = RowText, vertical = 6.dp)
            .then(if (heading) Modifier.semantics { heading() } else Modifier)
    )
}

/**
 * Text that may be taller than its space (the phone screen at large text
 * sizes). It takes focus only while it actually overflows, so normally it's
 * plain text and focus stays on the controls; when it does overflow, it's one
 * focus stop whose Up/Down scroll it a third of its height at a time, and
 * Up/Down at either end move focus on as usual (Navigation on TV: the D-pad
 * must "scroll the whole list"). A focus outline marks it while focused.
 * With a screen reader on, each line inside takes focus instead ([PaneText])
 * and the column scrolls to the focused line, so it isn't a stop itself.
 */
@Composable
internal fun ScrollingText(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val scroll = rememberScrollState()
    val scope = rememberCoroutineScope()
    var focused by remember { mutableStateOf(false) }
    var height by remember { mutableIntStateOf(0) }
    val cs = MaterialTheme.colorScheme
    val screenReader = LocalScreenReader.current
    Column(
        modifier
            .fillMaxWidth()
            .onSizeChanged { height = it.height }
            .onFocusChanged { focused = it.isFocused }
            .onPreviewKeyEvent { e ->
                if (!focused || e.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                val step = height / 3f
                when {
                    e.key == Key.DirectionDown && scroll.canScrollForward -> {
                        scope.launch { scroll.animateScrollBy(step) }
                        true
                    }

                    e.key == Key.DirectionUp && scroll.canScrollBackward -> {
                        scope.launch { scroll.animateScrollBy(-step) }
                        true
                    }

                    else -> false
                }
            }
            .focusable(enabled = scroll.maxValue > 0 && !screenReader)
            .border(2.dp, if (focused) cs.border else Color.Transparent, RoundedCornerShape(12.dp))
            .verticalScroll(scroll),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        CompositionLocalProvider(LocalContentColor provides cs.onSurfaceVariant) {
            content()
        }
    }
}

@Composable
internal fun ReadableText(text: String, modifier: Modifier = Modifier, mono: Boolean = false, reference: Boolean = false) {
    Readable(modifier, reference) {
        Text(
            text,
            // Monospace text uses body size too, not 12 sp small print.
            style = if (mono) {
                MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace)
            } else {
                MaterialTheme.typography.bodyMedium
            }
        )
    }
}

/** A check you can act on: icon + "OK"/"Check" in words, opens the system screen. */
@Composable
internal fun CheckRow(ok: Boolean, title: String, detail: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    ListItem(
        selected = false,
        onClick = onClick,
        modifier = modifier,
        headlineContent = { Text(title) },
        supportingContent = { Text(detail) },
        leadingContent = {
            // No red: that is for apps that lost their network. The triangle says "check this".
            RowIcon(
                if (ok) R.drawable.ic_check else R.drawable.ic_warning,
                stringResource(if (ok) R.string.privacy_ok else R.string.privacy_check_needed)
            )
        }
    )
}

/**
 * A passing check with nothing to change: readable text with a check icon.
 * The same icon slot, and 8dp before the text, so icon and text line up with
 * CheckRow's ListItem above them.
 */
@Composable
internal fun CheckRead(text: String) {
    Readable { IconLine(R.drawable.ic_check, stringResource(R.string.privacy_ok), text) }
}

/** A fact with an icon in the same column as the checks around it. Not a focus stop unless a screen reader is on. */
@Composable
internal fun FactRow(text: String) {
    if (LocalScreenReader.current) {
        Readable { IconLine(R.drawable.ic_info, null, text) }
    } else {
        CompositionLocalProvider(LocalContentColor provides MaterialTheme.colorScheme.onSurfaceVariant) {
            Box(Modifier.padding(horizontal = RowText, vertical = 6.dp)) { IconLine(R.drawable.ic_info, null, text) }
        }
    }
}

@Composable
private fun IconLine(icon: Int, description: String?, text: String) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        RowIcon(icon, description)
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
internal fun AppIcon(bitmap: Bitmap, size: Dp = 40.dp) {
    val image = remember(bitmap) { bitmap.asImageBitmap() }
    Image(image, contentDescription = null, modifier = Modifier.size(size).clip(RoundedCornerShape(size / 5)))
}

/** M3 motion token "emphasized decelerate": entering elements (m3.material.io, Easing and duration). */
internal val EmphasizedDecelerate = CubicBezierEasing(0.05f, 0.7f, 0.1f, 1f)

/**
 * Status colour for supporting text and icons. Only while the row isn't
 * focused: a focused row is near-white (inverseSurface), where these tones
 * would lose contrast, so it keeps the row's own content colour (10.2:1).
 */
@Composable
internal fun statusError(focused: Boolean): Color = if (focused) LocalContentColor.current else MaterialTheme.colorScheme.error

/**
 * What a screen reader says a row with a switch is, and whether it's on: the
 * switch itself isn't a control of its own. The row's `selected` must be the
 * same value: ListItem always reports it, and a screen reader takes it as
 * whether the row is checked.
 */
internal fun Modifier.switchRow(on: Boolean): Modifier = semantics {
    role = Role.Switch
    toggleableState = ToggleableState(on)
}

/** The same for a row that is one of several choices. */
internal fun Modifier.choiceRow(): Modifier = semantics { role = Role.RadioButton }

/** Colours of a row whose switch or radio icon shows its state: `selected` is only for the screen reader. */
@Composable
internal fun stateRowColors(): ListItemColors = ListItemDefaults.colors(
    selectedContainerColor = Color.Transparent,
    selectedContentColor = MaterialTheme.colorScheme.onSurface
)

/** A row's icon, centred in the width of an app's icon, so text starts in one column in every pane. */
@Composable
internal fun RowIcon(id: Int, description: String? = null) {
    Box(Modifier.size(40.dp), Alignment.Center) { Icon(painterResource(id), contentDescription = description) }
}

/** The radio icon of a choice. Its own colours are too pale for the near-white focused row, where it takes the text's. */
@Composable
internal fun ChoiceMark(chosen: Boolean) {
    val cs = MaterialTheme.colorScheme
    val focused = LocalContentColor.current == cs.inverseOnSurface
    RadioButton(
        selected = chosen,
        onClick = null,
        colors = RadioButtonDefaults.colors(
            selectedColor = if (focused) cs.inverseOnSurface else cs.primary,
            unselectedColor = if (focused) cs.inverseOnSurface else cs.onSurfaceVariant
        )
    )
}

@Composable
internal fun statusOk(focused: Boolean): Color = if (focused) LocalContentColor.current else MaterialTheme.colorScheme.tertiary

/**
 * Soft edges on a scrolling list: a 24dp fade into the background where more
 * rows are hidden, instead of a hard cut through a row. Shown only on a side
 * that can still scroll, so it also says "there's more". Drawn as a background
 * overlay, not a mask, so focused rows that grow past the list's sides aren't
 * clipped (Layouts: allow for "the size increase of focused states").
 */
@Composable
internal fun BoxScope.EdgeFades(listState: LazyListState, bg: Color) = EdgeFades(bg, listState::hiddenAtTop, listState::hiddenAtBottom)

/** The same for a column that scrolls as a whole. */
@Composable
internal fun BoxScope.EdgeFades(scroll: ScrollState, bg: Color) = EdgeFades(
    bg,
    { fade -> (scroll.value / fade).coerceAtMost(1f) },
    { fade -> ((scroll.maxValue - scroll.value) / fade).coerceAtMost(1f) }
)

/** [top] and [bottom]: how much is hidden there (0–1) for a fade of the given height. */
@Composable
private fun BoxScope.EdgeFades(bg: Color, top: (Float) -> Float, bottom: (Float) -> Float) {
    val topBrush = remember(bg) { Brush.verticalGradient(listOf(bg, bg.copy(alpha = 0f))) }
    val bottomBrush = remember(bg) { Brush.verticalGradient(listOf(bg.copy(alpha = 0f), bg)) }
    // Strength is read inside graphicsLayer, so scrolling only redraws the two
    // strips; nothing recomposes per frame (A/B-measured on the TV, 0.14.0).
    Box(
        Modifier
            .align(Alignment.TopCenter)
            .fillMaxWidth()
            .height(EdgeFade)
            .graphicsLayer { alpha = top(EdgeFade.toPx()) }
            .background(topBrush)
    )
    Box(
        Modifier
            .align(Alignment.BottomCenter)
            .fillMaxWidth()
            .height(EdgeFade)
            .graphicsLayer { alpha = bottom(EdgeFade.toPx()) }
            .background(bottomBrush)
    )
}

private val EdgeFade = 24.dp

/**
 * Where a list scrolls to show the focused row: the least distance that
 * puts it at least one [EdgeFade] inside both edges, so the fade only ever
 * covers the rows beyond it. Otherwise a row scrolled just into view sits
 * under the fade, which is most visible at large text sizes, where the list
 * has room for little more than that row. A row too tall for the margins
 * keeps whatever margin fits; one taller than the list, which can't fit
 * anyway, starts clear of the fade.
 */
@Composable
internal fun clearOfFades(): BringIntoViewSpec {
    val margin = with(LocalDensity.current) { EdgeFade.toPx() }
    return remember(margin) {
        object : BringIntoViewSpec {
            override fun calculateScrollDistance(offset: Float, size: Float, containerSize: Float): Float {
                val m = if (size > containerSize) margin else minOf(margin, (containerSize - size) / 2)
                val leading = offset - m
                val trailing = offset + size + m - containerSize
                return when {
                    leading >= 0 && trailing <= 0 -> 0f
                    leading < 0 && trailing > 0 -> 0f
                    abs(leading) < abs(trailing) -> leading
                    else -> trailing
                }
            }
        }
    }
}

/**
 * 0–1: how much of a row is hidden past the top edge, relative to the fade
 * height, so a row cut by a few pixels isn't dimmed as if disabled (seen on the TV).
 */
private fun LazyListState.hiddenAtTop(fadePx: Float): Float {
    val info = layoutInfo
    val first = info.visibleItemsInfo.firstOrNull() ?: return 0f
    if (first.index > 0) return 1f
    return ((info.viewportStartOffset + info.beforeContentPadding - first.offset) / fadePx).coerceIn(0f, 1f)
}

private fun LazyListState.hiddenAtBottom(fadePx: Float): Float {
    val info = layoutInfo
    val last = info.visibleItemsInfo.lastOrNull() ?: return 0f
    if (last.index < info.totalItemsCount - 1) return 1f
    return ((last.offset + last.size - (info.viewportEndOffset - info.afterContentPadding)) / fadePx).coerceIn(0f, 1f)
}
