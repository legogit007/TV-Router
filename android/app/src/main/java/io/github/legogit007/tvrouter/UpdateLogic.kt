package io.github.legogit007.tvrouter

import java.net.URI
import java.util.Locale

/**
 * The parts of the in-app updater (Updater.kt) that need no Android: version
 * order, reading SHA256SUMS and GitHub's asset digests, which addresses a
 * download may come from, and the release notes shown on the TV. Kept apart
 * so local unit tests can run them (src/test).
 */
object UpdateLogic {
    /** "0.19.1" or "v0.19.1" → [0, 19, 1]; null unless it's exactly MAJOR.MINOR.PATCH. */
    fun parseVersion(v: String): List<Int>? {
        val m = VERSION.matchEntire(v.trim().removePrefix("v")) ?: return null
        return m.groupValues.drop(1).map { it.toIntOrNull() ?: return null }
    }

    /** True when [candidate] is a later version than [current]; false when either can't be read. */
    fun isNewer(candidate: String, current: String): Boolean {
        val a = parseVersion(candidate) ?: return false
        val b = parseVersion(current) ?: return false
        for (i in 0 until 3) if (a[i] != b[i]) return a[i] > b[i]
        return false
    }

    /** The APK's name in a release, as scripts/release.sh uploads it. */
    fun apkName(version: String) = "tv-router-$version.apk"

    /**
     * The SHA-256 that a SHA256SUMS file (shasum -a 256 output: "<hex>  <name>",
     * or "<hex> *<name>" in binary mode) gives for [fileName], in lower case.
     * Null when the file names it zero times or more than once, or the hash
     * isn't 64 hex digits.
     */
    fun sha256FromSums(text: String, fileName: String): String? {
        val found = text.lineSequence().mapNotNull { line ->
            val m = SUMS_LINE.matchEntire(line.trimEnd('\r')) ?: return@mapNotNull null
            if (m.groupValues[2] == fileName) m.groupValues[1].lowercase(Locale.ROOT) else null
        }.toList()
        return found.singleOrNull()
    }

    /** GitHub's asset "digest" ("sha256:<hex>") → the hex in lower case; null for any other form. */
    fun sha256FromDigest(digest: String?): String? {
        if (digest == null || !digest.startsWith("sha256:")) return null
        val hex = digest.removePrefix("sha256:").lowercase(Locale.ROOT)
        return hex.takeIf { HEX64.matches(it) }
    }

    /**
     * Whether the updater may fetch [url]: HTTPS on the default port, no user
     * name or password in it, and a GitHub host. The API is api.github.com;
     * a release file's address is on github.com and redirects to GitHub's
     * file host (release-assets.githubusercontent.com, seen 2026-12-11).
     * GitHub documents that a file download may redirect but not to which
     * host, so any githubusercontent.com host is accepted.
     */
    fun allowedUrl(url: String): Boolean {
        val u = try {
            URI(url)
        } catch (_: Exception) {
            return false
        }
        val host = u.host?.lowercase(Locale.ROOT) ?: return false
        // The connection is opened with java.net.URL: both parsers must see the same host.
        val opened = try {
            java.net.URL(url).host.lowercase(Locale.ROOT)
        } catch (_: Exception) {
            return false
        }
        if (opened != host) return false
        if (!"https".equals(u.scheme, ignoreCase = true) || u.rawUserInfo != null) return false
        if (u.port != -1 && u.port != 443) return false
        return host == "github.com" || host == "api.github.com" || host.endsWith(".githubusercontent.com")
    }

    /**
     * Release notes as the TV shows them: the changelog part of a release's
     * text, without the Install and Verify sections release.sh adds after it,
     * with Markdown headings, bold and code marks taken out, and at most
     * [max] characters.
     */
    fun releaseNotes(body: String, max: Int = 3000): String {
        val lines = body.replace("\r\n", "\n").lines()
        val end = lines.indexOfFirst { it.trim() == "### Install" }.let { if (it < 0) lines.size else it }
        // An indented line that isn't a new list item continues the line above
        // (a wrapped list item in the release notes): joined, it wraps on screen.
        val joined = mutableListOf<String>()
        for (line in lines.take(end)) {
            val t = line.trim()
            val continues = line.startsWith(" ") && t.isNotEmpty() && !t.startsWith("- ") && !t.startsWith("* ")
            if (continues && joined.isNotEmpty() && joined.last().isNotBlank()) {
                joined[joined.size - 1] = joined.last().trimEnd() + " " + t
            } else {
                joined += line
            }
        }
        val text = joined.joinToString("\n") { line ->
            line.replace(HEADING, "").replace("**", "").replace("`", "")
        }.trim().replace(BLANKS, "\n\n")
        return if (text.length <= max) text else text.take(max).trimEnd() + "…"
    }

    /** Lower-case hex of [bytes]. */
    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    /**
     * Apps that install from F-Droid's repository: F-Droid's own clients, its
     * privileged extension (which installs as itself), Droid-ify and Neo
     * Store. TV Router is in no other repository they use, so installed by
     * one of them, the app is also updated by F-Droid.
     */
    val F_DROID_CLIENTS =
        setOf(
            "org.fdroid.fdroid",
            "org.fdroid.basic",
            "org.fdroid.fdroid.privileged",
            "com.looker.droidify",
            "com.machiav3lli.fdroid"
        )

    /**
     * The F-Droid client TV Router was first installed with: [recorded] once
     * known, else [installer] if it is one. Once TV Router installs an update
     * itself it becomes the installer of record, so the first store has to be
     * remembered rather than read again.
     */
    fun firstStore(recorded: String?, installer: String?): String? = recorded ?: installer?.takeIf { it in F_DROID_CLIENTS }

    private val VERSION = Regex("""(\d{1,6})\.(\d{1,6})\.(\d{1,6})""")
    private val SUMS_LINE = Regex("""([0-9a-fA-F]{64}) [ *](\S+)""")
    private val HEX64 = Regex("[0-9a-f]{64}")
    private val HEADING = Regex("""^#{1,6}\s+""")
    private val BLANKS = Regex("""\n{3,}""")
}
