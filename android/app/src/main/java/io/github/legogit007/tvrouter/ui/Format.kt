package io.github.legogit007.tvrouter.ui

import androidx.compose.foundation.layout.size
import io.github.legogit007.tvrouter.Privacy
import java.util.Locale

/** "6.2 Mbit/s", "480 kbit/s" (network speeds are quoted in bits). */
fun formatBps(bps: Long): String = when {
    bps >= 1_000_000 -> "%.1f Mbit/s".format(bps / 1e6)
    bps >= 1_000 -> "${bps / 1000} kbit/s"
    else -> "$bps bit/s"
}

/** "1.2 GB", "35 MB", "800 kB" (decimal units, as Android's Settings shows data). */
fun formatBytes(b: Long): String = when {
    b >= 1_000_000_000 -> "%.1f GB".format(b / 1e9)
    b >= 1_000_000 -> "${b / 1_000_000} MB"
    else -> "${b / 1000} kB"
}

/** Live download speed as a row shows it: only from 1 kbit/s; null otherwise. */
fun Speed?.shownDown(): String? = this?.downBps?.takeIf { it >= 1000 }?.let(::formatBps)

/** Log line [i] counting from the newest; "" if the log has since got shorter (Clear log). */
fun List<String>.newestFirst(i: Int): String = getOrNull(size - 1 - i).orEmpty()

/** For the log: how long ago the server was last heard. A proxy has no handshakes, only answers. */
internal fun lastHeard(kind: String, ageSec: Long): String =
    (if (isProxy(kind)) "last answer " else "handshake ") + if (ageSec < 0) "none" else "${ageSec}s ago"

/** Whether a config of this kind (Tvroute.configKind) is a proxy link. */
internal fun isProxy(kind: String): Boolean = kind == SHADOWSOCKS || kind == SOCKS5 || kind == HYSTERIA2

/** How many privacy checks need you. */
fun PrivacyUi.toReview(routedCountries: Set<String>): Int = (if (locationOn) 1 else 0) +
    (if (tzMismatch(routedCountries)) 1 else 0) +
    apps.count { it.location || it.nearby }

/** The TV's time zone isn't in any routed country. */
fun PrivacyUi.tzMismatch(routedCountries: Set<String>): Boolean = routedCountries.isNotEmpty() && tzRegion != null &&
    routedCountries.none { Privacy.isoRegion(it) == tzRegion }

/**
 * "United Kingdom" for "GB", in the TV's language. Rows call this on every
 * recomposition (the app and country rows recompose with their live speed),
 * so names are kept per language instead of building a Locale each time.
 */
fun countryName(cc: String): String {
    val lang = Locale.getDefault()
    return countryNames.getOrPut(lang to cc) { Locale.Builder().setRegion(cc).build().getDisplayCountry(lang) }
}

private val countryNames = java.util.concurrent.ConcurrentHashMap<Pair<Locale, String>, String>()

/**
 * The allowed name that covers [name] other than [name] itself (an allowed
 * name also allows its subdomains, as in filter.List.Match), or null. A name
 * in [blocked] that is closer to [name] wins, as in the router.
 */
internal fun allowedParent(name: String, allowed: List<String>, blocked: List<String> = emptyList()): String? {
    val parent = allowed.filter { name.endsWith(".$it") }.maxByOrNull { it.length } ?: return null
    return parent.takeIf { blocked.none { (it == name || name.endsWith(".$it")) && it.length > parent.length } }
}
