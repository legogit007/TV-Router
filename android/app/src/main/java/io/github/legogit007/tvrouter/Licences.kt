package io.github.legogit007.tvrouter

import android.content.res.AssetManager

/** One licence text and what it covers: [title] is the software, [name] the licence. */
internal class Licence(val title: String, val name: String, val paragraphs: List<String>) {
    /** Fits a row: a title that lists many packages names the first. The info strip and the text have them all. */
    val shortTitle = title.split(", ").let { if (it.size > 2) "${it[0]} and ${it.size - 1} more" else title }
}

/** What the Licences screen shows, read from the files the app ships so the two can't differ. */
internal class AllLicences(val own: Licence, val included: List<Licence>) {
    companion object {
        /** Reads files: not on the main thread. */
        fun read(assets: AssetManager, ownTitle: String, ownNotice: String, listsTitle: String): AllLicences {
            fun text(name: String) = assets.open(name).bufferedReader().use { it.readText() }
            val gpl = paragraphs(text("licenses/GPL-3.0.txt"))
            return AllLicences(
                own = Licence(ownTitle, "GPL-3.0-only", paragraphs(ownNotice) + gpl),
                included = parseNotices(text("licenses/THIRD-PARTY-NOTICES.txt")) +
                    Licence(listsTitle, "GPL-3.0", paragraphs(text("blocklists/NOTICE.txt")) + gpl)
            )
        }
    }
}

private val rule = Regex("\n?={70,}\n")
private val blankLine = Regex("\n[ \t]*\n")

// Two or more: replacing every single space took a second on a TV.
private val gap = Regex(" {2,}")
private val inBrackets = Regex("\\s*\\([^)]*\\)")

/**
 * The sections of THIRD-PARTY-NOTICES.txt: a heading between two rules
 * ("MIT — WireGuard-go", then any copyright lines), and the licence's text up
 * to the next one. The heading is kept with the text, as some copyright lines
 * are only there.
 */
internal fun parseNotices(notices: String): List<Licence> = notices.split(rule).drop(1).chunked(2) { (heading, body) ->
    val (name, software) = heading.split(" — ", limit = 2)
    val title = software.substringBefore("\nCopyright").replace("\n", " ").replace(inBrackets, "")
    Licence(title, name, paragraphs(heading) + paragraphs(body))
}

/**
 * Splits [text] at its blank lines and joins the lines that were wrapped at a
 * fixed width, which would break unevenly on the TV. A line keeps its own line
 * when the one before it ends short, and when it starts a list item, a
 * copyright notice or, in a list of files, the next file.
 */
internal fun paragraphs(text: String): List<String> = text.split(blankLine).mapNotNull { block ->
    val lines = block.lines().filter { it.isNotBlank() }
    val joined = StringBuilder()
    lines.forEachIndexed { i, line ->
        val words = line.trim()
        if (i > 0) {
            val before = lines[i - 1]
            val own =
                before.length < WRAPPED || words.startsWith("* ") || words.startsWith("Copyright") || ".txt  " in line ||
                    indent(before) - indent(line) >= HANGING
            joined.append(if (own) '\n' else ' ')
        }
        joined.append(if ("  " in words) words.replace(gap, " ") else words)
    }
    joined.toString().ifEmpty { null }
}

private fun indent(line: String) = line.length - line.trimStart().length

/** A line at least this long was wrapped, not ended. */
private const val WRAPPED = 50

/** The next line starts this much further left: a new entry after a hanging indent. */
private const val HANGING = 8

private val licenceHeading = Regex("^(\\d+\\. [^.]*\\.|Preamble|TERMS AND CONDITIONS.*|How to Apply.*)$")

/** The title of a section inside a licence, such as "15. Disclaimer of Warranty.". */
internal fun isLicenceHeading(paragraph: String) = licenceHeading.matches(paragraph)

/** Splits [text] at the ends of sentences and clauses into parts of about [longest] characters. */
internal fun sentences(text: String, longest: Int): List<String> = text.split(Regex("(?<=[.;:,]) ")).fold(listOf()) { parts, next ->
    val last = parts.lastOrNull()
    if (last != null && last.length + next.length < longest) parts.dropLast(1) + "$last $next" else parts + next
}
