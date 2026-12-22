package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.gestures.animateScrollBy
import androidx.compose.foundation.gestures.scrollBy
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.tv.material3.ListItem
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.AllLicences
import io.github.legogit007.tvrouter.Licence
import io.github.legogit007.tvrouter.R
import io.github.legogit007.tvrouter.isLicenceHeading
import io.github.legogit007.tvrouter.sentences
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Opens Licences once its files are read, so the pane has its rows, and somewhere for focus, from the start. */
@Composable
internal fun rememberOpenLicences(onOpen: (Dest) -> Unit): () -> Unit {
    val assets = LocalContext.current.assets
    val scope = rememberCoroutineScope()
    val own = stringResource(R.string.licence_own)
    val notice = stringResource(R.string.licence_own_notice)
    val lists = stringResource(R.string.licence_lists)
    return { scope.launch { onOpen(Dest.Licences(withContext(Dispatchers.IO) { AllLicences.read(assets, own, notice, lists) })) } }
}

/** A licence's name in words; the texts' own headings use its short code. */
@Composable
private fun licenceName(code: String) = when (code) {
    "BSD-3-Clause" -> stringResource(R.string.licence_bsd)
    "MIT" -> stringResource(R.string.licence_mit)
    "Apache-2.0" -> stringResource(R.string.licence_apache)
    else -> stringResource(R.string.licence_gpl)
}

/**
 * TV Router's licence and those of the software in it; each row opens its
 * text. Lands on the row of the licence you come back [from], else on the first.
 */
@Composable
internal fun LicencesPane(all: AllLicences, from: Licence?, first: Landing, modifier: Modifier, onOpen: (Licence) -> Unit) {
    val landOn = from ?: all.own
    val info = remember { PaneInfo() }
    val about = stringResource(R.string.licences_about)

    @Composable
    fun Row(l: Licence) = ListItem(
        selected = false,
        onClick = { onOpen(l) },
        headlineContent = { Text(l.shortTitle) },
        supportingContent = { Text(licenceName(l.name)) },
        modifier = (if (l === landOn) Modifier.landing(first) else Modifier).info(info, if (l === all.own) about else l.title)
    )
    PaneList(modifier, first, stringResource(R.string.licences), info, about) {
        item { Row(all.own) }
        item { SectionHeader(stringResource(R.string.licences_included)) }
        items(all.included) { Row(it) }
    }
}

/**
 * A licence's text. A paragraph can be taller than the screen, so the text is
 * one focus stop that Up and Down scroll, instead of a stop per paragraph. With
 * a screen reader on, each paragraph takes focus, so it's read.
 */
@Composable
internal fun LicencePane(licence: Licence, first: Landing, requester: FocusRequester) {
    val screenReader = LocalScreenReader.current
    val scope = rememberCoroutineScope()
    var focused by remember { mutableStateOf(false) }
    val cs = MaterialTheme.colorScheme
    val list = first.list

    // With large text a long paragraph is taller than the screen, and a screen
    // reader's focus can't scroll inside it, so it's split.
    val split = screenReader && LocalDensity.current.fontScale > 1f
    val paragraphs = remember(licence, split) {
        if (split) licence.paragraphs.flatMap { sentences(it, 250) } else licence.paragraphs
    }

    /** Scrolls [direction] by half the text's height; less per repeat while the key is held, so it runs smoothly. */
    fun scroll(direction: Int, held: Boolean) = scope.launch {
        val half = direction * list.layoutInfo.viewportSize.height / 2f
        if (held) list.scrollBy(half / 4) else list.animateScrollBy(half)
    }
    Column(Modifier.fillMaxSize()) {
        PaneTitle(licence.shortTitle)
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
                        val heading = isLicenceHeading(it)
                        val type = MaterialTheme.typography
                        PaneText(
                            it,
                            style = if (heading) type.titleMedium else type.bodyMedium,
                            color = if (heading) cs.onSurface else Color.Unspecified,
                            heading = heading
                        )
                    }
                }
            }
            EdgeFades(list, cs.surface)
        }
    }
}
