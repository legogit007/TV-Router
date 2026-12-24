package io.github.legogit007.tvrouter.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.res.stringResource
import io.github.legogit007.tvrouter.Blocking
import io.github.legogit007.tvrouter.R

/** What routing does and doesn't do, as titled topics, and adding a country from a computer. Opened from Diagnostics. */
@Composable
internal fun HowItWorksPane(lists: Blocking.ListsInfo, first: Landing, requester: FocusRequester) {
    val text = buildList {
        fun topic(title: String, vararg paragraphs: String) {
            add(Paragraph(title, heading = true))
            paragraphs.forEach { add(Paragraph(it)) }
        }
        topic(
            stringResource(R.string.routing),
            stringResource(R.string.routing_explainer),
            stringResource(R.string.routing_leak_rule)
        )
        topic(stringResource(R.string.topic_restart), stringResource(R.string.auto_restart_note))
        if (lists.hagezi.isNotEmpty()) {
            topic(
                stringResource(R.string.topic_lists),
                stringResource(
                    R.string.blocking_lists,
                    lists.hagezi,
                    stringResource(if (lists.hageziUpdated) R.string.lists_updated else R.string.lists_builtin),
                    lists.own,
                    stringResource(if (lists.ownUpdated) R.string.lists_updated else R.string.lists_builtin)
                )
            )
        }
        topic(stringResource(R.string.topic_vpn_address), stringResource(R.string.privacy_exit))
        topic(stringResource(R.string.topic_not_covered), stringResource(R.string.privacy_escapes))
        topic(stringResource(R.string.topic_accounts), stringResource(R.string.privacy_accounts))
        topic(stringResource(R.string.countries_howto_title), stringResource(R.string.countries_howto))
        add(Paragraph(stringResource(R.string.countries_howto_cmd, importAuthority()), mono = true))
        add(Paragraph(stringResource(R.string.countries_howto_after)))
    }
    TextPane(stringResource(R.string.how_it_works), text, first, requester)
}
