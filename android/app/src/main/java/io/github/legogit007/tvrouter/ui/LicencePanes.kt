package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.tv.material3.ListItem
import androidx.tv.material3.Text
import io.github.legogit007.tvrouter.AllLicences
import io.github.legogit007.tvrouter.Licence
import io.github.legogit007.tvrouter.R
import io.github.legogit007.tvrouter.isLicenceHeading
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

/** A licence's text. */
@Composable
internal fun LicencePane(licence: Licence, first: Landing, requester: FocusRequester) = TextPane(
    licence.shortTitle,
    remember(licence) { licence.paragraphs.map { Paragraph(it, heading = isLicenceHeading(it)) } },
    first,
    requester
)
