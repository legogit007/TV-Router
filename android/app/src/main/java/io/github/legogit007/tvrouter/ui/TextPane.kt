package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.tv.material3.MaterialTheme
import io.github.legogit007.tvrouter.sentences
import kotlinx.coroutines.launch

/** One paragraph of a [TextPane]. [mono]: a command, which is never split. */
internal data class Paragraph(val text: String, val heading: Boolean = false, val mono: Boolean = false)

/**
 * A page of text to read: a licence, or How it works. A paragraph can be taller
 * than the screen, so the text is one focus stop that Up and Down scroll,
 * instead of a stop per paragraph. With a screen reader on, each paragraph
 * takes focus, so it's read.
 */
@Composable
internal fun TextPane(title: String, text: List<Paragraph>, first: Landing, requester: FocusRequester) {
    val screenReader = LocalScreenReader.current
    val scope = rememberCoroutineScope()
    var focused by remember { mutableStateOf(false) }
    val cs = MaterialTheme.colorScheme
    val list = first.list

    // With large text a long paragraph is taller than the screen, and a screen
    // reader's focus can't scroll inside it, so it's split.
    val split = screenReader && LocalDensity.current.fontScale > 1f
    val paragraphs = remember(text, split) {
        if (split) text.flatMap { p -> if (p.heading || p.mono) listOf(p) else sentences(p.text, 250).map { Paragraph(it) } } else text
    }

    fun scroll(direction: Int, held: Boolean) = scope.launch { list.scrollText(direction, held) }
    Column(Modifier.fillMaxSize()) {
        PaneTitle(title)
        Box(
            Modifier
                .fillMaxWidth()
                .weight(1f)
                .padding(bottom = 4.dp)
                .clip(RoundedCornerShape(12.dp))
                .border(2.dp, if (focused) cs.border else Color.Transparent, RoundedCornerShape(12.dp))
                .padding(vertical = 2.dp)
        ) {
            CompositionLocalProvider(LocalBringIntoViewSpec provides clearOfFades()) {
                LazyColumn(
                    Modifier
                        .fillMaxSize()
                        .focusRequester(requester)
                        .landing(first)
                        .onFocusChanged {
                            focused = it.isFocused
                            if (it.hasFocus) first.entered = true
                        }
                        .onKeyEvent { e ->
                            if (!focused || e.type != KeyEventType.KeyDown) return@onKeyEvent false
                            val held = e.nativeKeyEvent.repeatCount > 0
                            when {
                                e.key == Key.DirectionDown && list.canScrollForward -> scroll(1, held)
                                e.key == Key.DirectionUp && list.canScrollBackward -> scroll(-1, held)
                                else -> return@onKeyEvent false
                            }
                            true
                        }
                        .focusable(enabled = !screenReader),
                    state = list,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    contentPadding = PaddingValues(vertical = 8.dp)
                ) {
                    items(paragraphs) {
                        val type = MaterialTheme.typography
                        PaneText(
                            it.text,
                            style = when {
                                it.heading -> type.titleMedium
                                it.mono -> type.bodyMedium.copy(fontFamily = FontFamily.Monospace)
                                else -> type.bodyMedium
                            },
                            color = if (it.heading) cs.onSurface else Color.Unspecified,
                            heading = it.heading
                        )
                    }
                }
            }
            EdgeFades(list, cs.surface)
        }
    }
}
