package io.github.legogit007.tvrouter.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.setValue
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.type
import io.github.legogit007.tvrouter.AdJump
import io.github.legogit007.tvrouter.Blocking
import io.github.legogit007.tvrouter.ConfigStore
import io.github.legogit007.tvrouter.Privacy

/** Everything the screen shows. Built by RouterViewModel; no logic in here. */
data class UiApp(
    val pkg: String,
    val label: String,
    val icon: Bitmap,
    val country: String?,
    val blocked: Boolean,
    /** Blocked by strict mode because it can see location. */
    val blockedPrivacy: Boolean = false,
    /** Blocking level code (Blocking.Level): 0 off, 1 trackers, 2 ads too. */
    val blockLevel: Int = 1,
    /** Wall-clock ms until which blocking is paused for this app; 0 = not paused. */
    val pausedUntil: Long = 0,
    /** No country, and filtered on the normal connection right now (router's direct exit). */
    val filteredHome: Boolean = false
)

/** Live speed in bits per second, and totals in bytes since routing started. */
data class Speed(val downBps: Long, val upBps: Long, val totalDown: Long, val totalUp: Long)

/** A name the filter blocked for an app recently, and how often (golib/tvroute/blockedrecent.go). */
data class BlockedSite(val name: String, val count: Long)

/** One routed app's location-related access and suggested language. */
data class AppPrivacy(
    val pkg: String,
    val label: String,
    val country: String,
    val location: Boolean,
    val nearby: Boolean,
    val suggestedLanguage: String
)

/** Privacy check. Its network counters are in LiveStats. */
data class PrivacyUi(
    val locationOn: Boolean = false,
    val timeZone: String = "",
    val tzRegion: String? = null,
    val deviceLanguage: String = "",
    val apps: List<AppPrivacy> = emptyList(),
    val strict: Boolean = false
)

/** One permission TV Router declares, as Android reports it (Permissions.kt). */
data class UiPermission(val name: String, val granted: Boolean, val asksUser: Boolean, val onThisAndroid: Boolean)

/** What the in-app updater is doing (Updater.Phase). */
enum class UpdatePhase { IDLE, CHECKING, DOWNLOADING, VERIFYING, INSTALLING }

/** The Updates group in Diagnostics (Updater.kt). */
data class UpdateUi(
    /** An official release build, which can update itself. */
    val supported: Boolean = false,
    /** This version (versionName). */
    val current: String = "",
    /** First installed from F-Droid, which offers each release too. */
    val fromFDroid: Boolean = false,
    /** "Check daily" is on. */
    val daily: Boolean = false,
    /** TV Router may install apps ("Install unknown apps"). */
    val canInstall: Boolean = false,
    val phase: UpdatePhase = UpdatePhase.IDLE,
    /** A newer release's version, its APK size in bytes and its notes; null when none is known. */
    val available: String? = null,
    val sizeBytes: Long = 0,
    val notes: String = "",
    /** The last check found nothing newer. */
    val upToDate: Boolean = false,
    /** Download progress 0–100, -1 when not downloading. */
    val progress: Int = -1,
    /** When a check last reached GitHub (0 = never). */
    val checkedAt: Long = 0,
    /** Why the last check or install failed. */
    val error: String? = null,
    /** [error] is from an install (shown on the Install row), not a check. */
    val installFailed: Boolean = false
)

/** Config kinds that are proxy links, as Tvroute.configKind names them. */
internal const val SHADOWSOCKS = "shadowsocks"
internal const val SOCKS5 = "socks5"
internal const val HYSTERIA2 = "hysteria2"

/** A country's configs, spares included: [keyed] are WireGuard and AmneziaWG ones, [withPsk] of them with a preshared key. */
data class ConfigCount(val withPsk: Int = 0, val keyed: Int = 0, val shadowsocks: Int = 0, val socks5: Int = 0, val hysteria2: Int = 0) {
    val proxies: Int get() = shadowsocks + socks5 + hysteria2
    val total: Int get() = keyed + proxies
}

/** Counts [configs], each its kind and whether it has a preshared key. */
internal fun countConfigs(configs: List<Pair<String, Boolean>>): ConfigCount {
    val (proxies, keyed) = configs.partition { isProxy(it.first) }
    fun of(kind: String) = proxies.count { it.first == kind }
    return ConfigCount(keyed.count { it.second }, keyed.size, of(SHADOWSOCKS), of(SOCKS5), of(HYSTERIA2))
}

/** One stored config as the screen names it; [kind] is "" when it can't be read. No key material. */
data class UiConfig(val kind: String = "", val psk: Boolean = false, val server: String = "")

/** A country's configs, main one first, and the ConfigStore.stamp they were read at. */
data class CountryConfigs(val stamp: Long = 0, val list: List<UiConfig> = emptyList())

/** What routing is doing right now, as reported by the VPN service. */
enum class RoutingPhase { OFF, STARTING, ON, UPDATING }

data class UiState(
    val routingOn: Boolean = false,
    val phase: RoutingPhase = RoutingPhase.OFF,
    val countries: List<String> = emptyList(),
    val apps: List<UiApp> = emptyList(),
    val candidates: List<UiApp> = emptyList(),
    /** "Show all apps" on the Add an app pane: system and phone-only apps too. */
    val showAllApps: Boolean = false,
    /** Ad and tracker blocking wanted. */
    val blockingOn: Boolean = true,
    /** List versions in use and whether each came from a signed update ("" = unknown). */
    val lists: Blocking.ListsInfo = Blocking.ListsInfo("", false, "", false),
    /** Ad jump (AdJump.kt): wanted, and notification access granted. */
    val adJumpOn: Boolean = true,
    val adJumpAccess: Boolean = false,
    /** "Find new trackers" (Blocking.finderEnabled): wanted. */
    val finderOn: Boolean = false,
    /** "Update lists automatically" (Blocking.autoUpdateEnabled), and when it last checked (0 = never). */
    val autoListsOn: Boolean = false,
    val listsChecked: Long = 0L,
    /** "Update lists now": a check is running, and what the last one found ("" before one ran). */
    val listsChecking: Boolean = false,
    val listsResult: String = "",
    /** "Local network access" (LocalNetwork.kt): wanted, and whether this Android supports it. */
    val localDevices: Boolean = false,
    val localDevicesSupported: Boolean = true,
    val loaded: Boolean = false,
    /** "Send from phone" session; null when none is running. */
    val phone: PhoneUi? = null,
    /** Message about the last action or problem, shown on screen. */
    val notice: String? = null,
    val privacy: PrivacyUi = PrivacyUi(),
    val speedTesting: Boolean = false,
    /** Country → last speed-test result text. */
    val speedResults: Map<String, String> = emptyMap(),
    /** TV Router's own permissions, read from Android (Permissions pane). */
    val permissions: List<UiPermission> = emptyList(),
    /** The user accepted Android's VPN request (VpnService.prepare returned null). */
    val vpnAllowed: Boolean = false,
    /** Sites you allowed for every app (Blocking.sites), in the order allowed. */
    val allowed: List<String> = emptyList(),
    /** Sites you blocked yourself, in the order blocked. */
    val blockedSites: List<String> = emptyList(),
    /** The screen for typing a site to block is open, and what was wrong with the last one typed. */
    val addingSite: Boolean = false,
    val siteError: String? = null,
    /** Country → its configs (ConfigStore.configs). */
    val configs: Map<String, CountryConfigs> = emptyMap(),
    /** Country → spare configs it has (ConfigStore.spareCount); countries with none are left out. */
    val spares: Map<String, Int> = emptyMap(),
    /** Country → (configs with a preshared key, configs that can have one), spares included; proxies are in [proxies]. */
    val psk: Map<String, Pair<Int, Int>> = emptyMap(),
    /** Country → its configs by kind, only for countries with a proxy link among them. */
    val proxies: Map<String, ConfigCount> = emptyMap(),
    val update: UpdateUi = UpdateUi(),
    /** Location check (LocationCheck.kt): wanted, running, last results by country. */
    val locationOn: Boolean = false,
    /** The exit IP log is wanted; only ever true with [locationOn]. */
    val exitLogOn: Boolean = false,
    val locationChecking: Boolean = false,
    val locations: Map<String, io.github.legogit007.tvrouter.LocationCheck.Row> = emptyMap(),
    val proxycheckKeySet: Boolean = false,
    /** The proxycheck.io key screen is open. */
    val editingKey: Boolean = false
)

/**
 * The router's counters, replaced every status tick (2 s) while routing runs.
 * Kept out of UiState and read only in the rows that show them (through
 * rememberLive), so the tick recomposes those rows and nothing else
 * (developer.android.com/develop/ui/compose/performance/bestpractices:
 * "Defer reads as long as possible", "Use derivedStateOf to limit recompositions").
 */
data class LiveStats(
    /** Country code → seconds since last handshake, or a proxy's last answer (-1 = none yet), only while routing. */
    val tunnels: Map<String, Long> = emptyMap(),
    /** Countries sending with no reply from their server (golib/tvroute/tunnelwatch.go), sorted. */
    val notResponding: List<String> = emptyList(),
    /** Those of [notResponding] whose proxy answers, but not the DNS server in its link. */
    val dnsNotResponding: List<String> = emptyList(),
    /** Country → config in use (2 = its first spare), only for countries running on a spare (golib/tvroute/spares.go). */
    val onSpare: Map<String, Int> = emptyMap(),
    val appSpeeds: Map<String, Speed> = emptyMap(),
    val countrySpeeds: Map<String, Speed> = emptyMap(),
    /** Package → items blocked since routing started. */
    val blockedByPkg: Map<String, Long> = emptyMap(),
    /** Package → names blocked for it recently, in order of first sighting. */
    val recentBlocked: Map<String, List<BlockedSite>> = emptyMap(),
    /** Ads jumped (AdJump.kt). */
    val adJumped: Long = 0,
    /** "Find new trackers": names found so far. */
    val finderCount: Long = 0,
    /** Privacy check network counters. */
    val dnsLookups: Long = 0,
    val dotRefused: Long = 0,
    val dropped: Long = 0,
    /** Countries whose config has no IPv6 (apps there are told there's none). */
    val noIpv6: List<String> = emptyList()
)

/** Shown on the TV while a phone can send a config (docs/send-from-phone.md). */
data class PhoneUi(
    /** The address to type; the QR code also carries the session key. */
    val url: String,
    val qr: Bitmap,
    val expiresAtMillis: Long,
    /** Address of a phone that opened the page, once one has. */
    val connectedFrom: String? = null,
    val pending: PendingUi? = null,
    val message: String? = null,
    /** "Back up with phone" rather than "Send from phone". */
    val backup: Boolean = false,
    /** A phone asked for a backup: Allow / Don't allow. */
    val ask: BackupAskUi? = null,
    /** A backup to restore: Restore / Don't restore. */
    val restore: RestoreUi? = null,
    /** Encrypting a backup or restoring one. */
    val working: Boolean = false
)

/** A phone's backup request, with the code its page shows. */
data class BackupAskUi(val code: String, val fromIp: String)

/** What a restore would bring. No key material. */
data class RestoreUi(val summary: io.github.legogit007.tvrouter.Backup.Summary, val fromIp: String)

/** A received config awaiting Import / Don't import. No key material. */
data class PendingUi(
    val country: String,
    val endpoints: List<String>,
    val addresses: List<String>,
    val fromIp: String,
    val replaces: Boolean,
    /** Spares the country already has; a new one can be added below ConfigStore.MAX_SPARES. */
    val spares: Int = 0,
    /** The config carries a preshared key for every peer. */
    val psk: Boolean = false,
    /** What kind of config it is (Tvroute.configKind); "" for not known. */
    val kind: String = ""
)

interface UiActions {
    fun toggleRouting()
    fun setCountry(pkg: String, country: String?)
    fun addApp(pkg: String)
    fun removeApp(pkg: String)
    fun toggleShowAllApps()
    fun toggleBlocking()

    /** Per-app blocking level (Blocking.Level code). */
    fun setBlockLevel(pkg: String, level: Int)

    /** "Something broke": pause blocking for this app for 15 minutes, or end the pause. */
    fun togglePause(pkg: String)

    /** Allow [name] for every app, or leave it to the lists again. */
    fun setAllowed(name: String, allow: Boolean)

    /** Open or close the screen for typing a site to block. */
    fun addBlockedSite(open: Boolean)

    /** Block the site in [text], as typed or pasted, for every app with blocking on. */
    fun blockSite(text: String)

    /** Block [name], one of your sites, again, or stop blocking it. */
    fun setBlocked(name: String, block: Boolean)

    /** Check both list sources now. */
    fun updateLists()

    /** Make config [index] of [country] (0 is the main one) the main config. [seen]: [CountryConfigs.stamp]. */
    fun makeMain(country: String, index: Int, seen: Long)

    /** Remove config [index] of [country], or ([index] null) the country with all its configs. */
    fun removeConfig(country: String, index: Int?, seen: Long)
    fun toggleAdJump()

    /** Opens Settings › Apps, the way to Notification access that works with a remote. */
    fun openNotificationAccess()
    fun toggleFinder()
    fun toggleAutoLists()
    fun toggleLocalDevices()
    fun routingStatus()
    fun checkExitIps()

    /** Location check: turn it on or off (off by default). */
    fun toggleLocationCheck()

    /** Exit IP log: turn it on or off (off by default). */
    fun toggleExitLog()

    /** Ask the location services about every country's exit IP, through its tunnel. */
    fun checkLocations()

    /** Open or close the proxycheck.io key screen. */
    fun editProxycheckKey(open: Boolean)

    /** Save your proxycheck.io key ("" removes it). */
    fun saveProxycheckKey(key: String)
    fun clearLog()
    fun startPhoneImport()

    /** "Back up with phone": make an encrypted backup on the phone, or restore one. */
    fun startPhoneBackup()
    fun stopPhoneImport()

    /** Allow the phone's backup request (encrypt and hand it over), or don't. */
    fun answerBackup(allow: Boolean)

    /** Replace this TV's setup with the phone's backup, or don't. */
    fun answerRestore(restore: Boolean)

    /** Import the phone's config ([asSpare]: as a spare for a country you have), or don't. */
    fun answerPhoneImport(import: Boolean, asSpare: Boolean)
    fun dismissNotice()
    fun openLocationSettings()
    fun openDateSettings()
    fun openAppSettings(pkg: String)
    fun openAppLanguage(pkg: String)
    fun setStrict(on: Boolean)
    fun testSpeed()
    fun checkForUpdates()
    fun installUpdate()
    fun toggleDailyUpdates()

    /** Opens Settings › Install unknown apps for TV Router. */
    fun allowInstalls()
}
