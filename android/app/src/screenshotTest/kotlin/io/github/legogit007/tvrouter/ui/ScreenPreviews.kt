package io.github.legogit007.tvrouter.ui

import android.graphics.Bitmap
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import com.android.tools.screenshot.PreviewTest
import io.github.legogit007.tvrouter.AllLicences
import io.github.legogit007.tvrouter.PhoneImport
import io.github.legogit007.tvrouter.R
import kotlinx.coroutines.awaitCancellation

/*
 * Previews of every pane, and the screenshot tests that render them
 * (developer.android.com/studio/preview/compose-screenshot-testing-with-testsuites).
 * Android Studio shows them while you edit; `./gradlew testDebugScreenshotTestDefaultTestSuite`
 * fails when one no longer matches its reference image in src/screenshotTestDefaultDebug/reference.
 *
 * Each preview feeds the screen made-up state, the way the app's own state
 * reaches it: the screen only draws what it's given (UiState.kt), so no
 * ViewModel, VPN or network is needed (Compose previews guide: previews can't
 * build a ViewModel; pass the screen its state instead).
 */

/**
 * A 1080p TV. Android gives 1080p TVs xhdpi density (Compose for TV layouts
 * guide, developer.android.com/training/tv/playback/compose/layouts), 320 dpi,
 * so the screen is 960 x 540 dp: the size TV layouts are designed for (TV
 * design guide, Layouts: "design at MDPI resolution at 960px * 540px").
 * Devices.TV_1080p would be 1920 x 1080 dp, twice the size a real TV gives.
 */
@Preview(name = "TV 1080p", device = "spec:width=1920px,height=1080px,dpi=320", showBackground = true, backgroundColor = 0xFF101415)
annotation class TvPreview

/**
 * The same TV, but tall enough that a pane's whole list fits: the country
 * rows sit below a 540 dp screen, so a normal preview never draws them.
 */
@Preview(name = "TV 1080p, tall", device = "spec:width=1920px,height=2400px,dpi=320", showBackground = true, backgroundColor = 0xFF101415)
annotation class TallTvPreview

@PreviewTest
@TvPreview
@Composable
fun FirstRun() = Screen(UiState(loaded = true))

@PreviewTest
@TvPreview
@Composable
fun RoutingOn() = Screen(running(), start = Dest.Routing)

@PreviewTest
@TvPreview
@Composable
fun RoutingOff() = Screen(running().copy(routingOn = false, phase = RoutingPhase.OFF), start = Dest.Routing)

@PreviewTest
@TvPreview
@Composable
fun YourApps() = Screen(running(), start = Dest.Apps)

/** Every way an app's route can look, with long names. */
@PreviewTest
@TvPreview
@Composable
fun YourAppsEveryState() = Screen(everyState(), start = Dest.Apps)

@PreviewTest
@TvPreview
@Composable
fun YourAppsConnecting() = Screen(running().copy(routingOn = false, phase = RoutingPhase.STARTING), start = Dest.Apps)

@PreviewTest
@Preview(
    name = "TV, largest text",
    device = "spec:width=1920px,height=1080px,dpi=320",
    fontScale = 2f,
    showBackground = true,
    backgroundColor = 0xFF101415
)
@Composable
fun YourAppsLargeText() = Screen(everyState(), start = Dest.Apps)

@PreviewTest
@TvPreview
@Composable
fun YourAppsEmpty() = Screen(running().copy(apps = emptyList()), start = Dest.Apps)

@PreviewTest
@TvPreview
@Composable
fun AppDetailBlocked() = Screen(everyState(), start = Dest.App("com.example.sport"))

@PreviewTest
@TvPreview
@Composable
fun AppDetail() = Screen(running(), start = Dest.App("com.example.news"))

@PreviewTest
@TvPreview
@Composable
fun AddAnApp() = Screen(running(), start = Dest.Add)

@PreviewTest
@TvPreview
@Composable
fun Countries() = Screen(running(), start = Dest.Countries)

/** One country's tunnel never started: its row says so, not "Not in use". */
@PreviewTest
@TvPreview
@Composable
fun CountriesOneFailed() = TvRouterTheme {
    val s = running()
    val failed = s.copy(apps = s.apps.map { if (it.country == "NZ") it.copy(blocked = true) else it })
    RouterScreenContent(failed, { sampleStats.copy(tunnels = sampleStats.tunnels - "NZ") }, { sampleLog }, NoActions, Dest.Countries)
}

@PreviewTest
@TvPreview
@Composable
fun PrivacyCheck() = Screen(running(), start = Dest.Privacy)

@PreviewTest
@TvPreview
@Composable
fun Permissions() = Screen(running().copy(adJumpAccess = true, permissions = onePermissionOff), start = Dest.Permissions)

private val onePermissionOff = listOf(
    UiPermission("android.permission.POST_NOTIFICATIONS", granted = false, asksUser = true, onThisAndroid = true),
    UiPermission("android.permission.INTERNET", granted = true, asksUser = false, onThisAndroid = true)
)

@PreviewTest
@TvPreview
@Composable
fun DiagnosticsWithUpdate() = Screen(running(), start = Dest.Diagnostics)

@PreviewTest
@TvPreview
@Composable
fun Diagnostics() = Screen(running().let { it.copy(update = it.update.copy(available = null, notes = "")) }, start = Dest.Diagnostics)

@PreviewTest
@TvPreview
@Composable
fun HowItWorks() = Screen(running(), start = Dest.HowItWorks)

@PreviewTest
@TvPreview
@Composable
fun Licences() = Screen(running(), start = licences())

@PreviewTest
@TvPreview
@Composable
fun LicenceText() = Screen(running(), start = licences().let { Dest.LicenceText(it.all.own, it) })

@Composable
private fun licences(): Dest.Licences {
    val assets = LocalContext.current.assets
    val own = stringResource(R.string.licence_own)
    val notice = stringResource(R.string.licence_own_notice)
    val lists = stringResource(R.string.licence_lists)
    return remember { Dest.Licences(AllLicences.read(assets, own, notice, lists)) }
}

@PreviewTest
@TvPreview
@Composable
fun Notice() = Screen(running().copy(notice = "Couldn't reach the update server. Check the TV's connection and try again."))

@PreviewTest
@TvPreview
@Composable
fun SendFromPhone() {
    val url = "http://192.168.1.20:34455"
    val qr = remember { PhoneImport.qrBitmap(url, 520) }
    // Ten minutes, as the app gives a phone, plus half a second so the
    // countdown still reads 10:00 when the render starts a few ms later.
    val phone = PhoneUi(url = url, qr = qr, expiresAtMillis = System.currentTimeMillis() + 600_500)
    Screen(running().copy(phone = phone))
}

@PreviewTest
@TallTvPreview
@Composable
fun CountriesQuantumResistant() = Screen(running().copy(psk = mapOf("NZ" to (2 to 2), "GB" to (1 to 1))), start = Dest.Countries)

@PreviewTest
@TallTvPreview
@Composable
fun CountriesSomeWithoutPsk() = Screen(running().copy(psk = mapOf("NZ" to (1 to 2), "GB" to (1 to 1))), start = Dest.Countries)

/** SOCKS5 as one country's only config and another's spare, beside a Shadowsocks one, which has no warning. */
@PreviewTest
@TallTvPreview
@Composable
fun CountriesWithProxies() = Screen(
    running().copy(
        psk = mapOf("NZ" to (1 to 1), "GB" to (0 to 0), "JP" to (0 to 0)),
        proxies = mapOf(
            "NZ" to ConfigCount(withPsk = 1, keyed = 1, socks5 = 1),
            "GB" to ConfigCount(socks5 = 1),
            "JP" to ConfigCount(shadowsocks = 1)
        )
    ),
    start = Dest.Countries
)

/** The question before a SOCKS5 link is imported. */
@PreviewTest
@TvPreview
@Composable
fun ImportSocks5() {
    val url = "http://192.168.1.20:34455"
    val qr = remember { PhoneImport.qrBitmap(url, 520) }
    val pending = PendingUi("NZ", listOf("192.0.2.9:1080"), emptyList(), "192.168.1.30", replaces = false, kind = SOCKS5)
    // Not counted down here: the question replaces the countdown.
    Screen(running().copy(phone = PhoneUi(url = url, qr = qr, expiresAtMillis = 0, pending = pending)))
}

/** The question before a Hysteria 2 link is imported. */
@PreviewTest
@TvPreview
@Composable
fun ImportHysteria2() {
    val url = "http://192.168.1.20:34455"
    val qr = remember { PhoneImport.qrBitmap(url, 520) }
    val pending = PendingUi("NZ", listOf("192.0.2.9:443"), emptyList(), "192.168.1.30", replaces = false, kind = HYSTERIA2)
    Screen(running().copy(phone = PhoneUi(url = url, qr = qr, expiresAtMillis = 0, pending = pending)))
}

@PreviewTest
@TvPreview
@Composable
fun ProxycheckKey() = Screen(running().copy(editingKey = true))

@PreviewTest
@TvPreview
@Composable
fun Country() = Screen(running(), start = Dest.Country("NZ"))

@PreviewTest
@TvPreview
@Composable
fun CountrySpare() = Screen(running(), start = Dest.Config("NZ", 1))

@PreviewTest
@TvPreview
@Composable
fun CountryRemove() = Screen(running(), start = Dest.RemoveConfig("NZ", null))

@PreviewTest
@TvPreview
@Composable
fun BlockASite() = Screen(
    running().copy(addingSite = true, siteError = "That isn’t a site’s name. It needs a dot, as in ads.example.com.")
)

/**
 * Without the keyboard: a preview has none to show, and asking for it starts a
 * background thread of Android's that the renderer can end at the same moment.
 * Every later preview with a text field then fails.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
private fun Screen(state: UiState, start: Dest? = null) = InterceptPlatformTextInput({ _, _ -> awaitCancellation() }) {
    TvRouterTheme {
        RouterScreenContent(state, { sampleStats }, { sampleLog }, NoActions, start)
    }
}

@Composable
private fun running(): UiState {
    val icon = remember { Bitmap.createBitmap(48, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(0xFF34656F.toInt()) } }
    return UiState(
        loaded = true,
        routingOn = true,
        phase = RoutingPhase.ON,
        vpnAllowed = true,
        countries = listOf("NZ", "GB", "JP"),
        spares = mapOf("NZ" to 1),
        configs = mapOf(
            "NZ" to
                CountryConfigs(
                    1,
                    listOf(UiConfig("wireguard", true, "192.0.2.10:51820"), UiConfig("hysteria2", false, "nz.example.net:443"))
                ),
            "GB" to CountryConfigs(1, listOf(UiConfig("amneziawg", false, "198.51.100.20:51820"))),
            "JP" to CountryConfigs(1, listOf(UiConfig("wireguard", false, "203.0.113.30:51820")))
        ),
        apps = listOf(
            UiApp("com.example.news", "News Player", icon, country = "GB", blocked = false),
            UiApp("com.example.sport", "Sport Live", icon, country = "NZ", blocked = false, blockLevel = 2),
            UiApp("com.example.music", "Music", icon, country = null, blocked = false, filteredHome = true),
            UiApp("com.example.anime", "Anime Now", icon, country = "JP", blocked = false)
        ),
        candidates = listOf(UiApp("com.example.films", "Films", icon, country = null, blocked = false)),
        speedResults = mapOf("GB" to "48 Mbit/s down, 12 Mbit/s up"),
        privacy = PrivacyUi(
            locationOn = false,
            timeZone = "Australia/Melbourne",
            tzRegion = "AU",
            deviceLanguage = "English (Australia)",
            apps = listOf(
                AppPrivacy(
                    "com.example.news",
                    "News Player",
                    "GB",
                    location = false,
                    nearby = false,
                    suggestedLanguage = "English (United Kingdom)"
                )
            )
        ),
        permissions = listOf(
            UiPermission("android.permission.POST_NOTIFICATIONS", granted = true, asksUser = true, onThisAndroid = true),
            UiPermission("android.permission.INTERNET", granted = true, asksUser = false, onThisAndroid = true)
        ),
        update = UpdateUi(
            supported = true,
            current = "0.20.0",
            available = "0.21.0",
            sizeBytes = 70_204_820,
            notes = "Faster start-up.",
            canInstall = true
        )
    )
}

/** An app in each route state: connected, blocked twice over, normal, and a name too long for its row. */
@Composable
private fun everyState(): UiState = running().let { s ->
    val (news, sport, music) = s.apps
    s.copy(
        apps = listOf(
            news,
            sport.copy(blocked = true),
            UiApp("com.example.films", "Films", news.icon, country = "GB", blocked = false, blockedPrivacy = true),
            music,
            UiApp("com.example.long", "The International Documentary Channel", news.icon, country = "NZ", blocked = false)
        )
    )
}

private val sampleStats = LiveStats(
    tunnels = mapOf("NZ" to 12L, "GB" to 30L, "JP" to 20L),
    appSpeeds = mapOf("com.example.news" to Speed(4_200_000, 120_000, 52_000_000, 1_400_000)),
    countrySpeeds = mapOf("GB" to Speed(4_200_000, 120_000, 52_000_000, 1_400_000), "NZ" to Speed(1_900_000, 40_000, 9_000_000, 300_000)),
    blockedByPkg = mapOf("com.example.news" to 37L, "com.example.sport" to 12L),
    recentBlocked = mapOf("com.example.news" to listOf(BlockedSite("ads.example.net", 21), BlockedSite("metrics.example.com", 16))),
    adJumped = 4,
    dnsLookups = 812,
    dotRefused = 3,
    dropped = 0
)

private val sampleLog = listOf("Routing on: 3 countries, 4 apps.", "GB: handshake 30 s ago.")

private object NoActions : UiActions {
    override fun toggleRouting() = Unit
    override fun setCountry(pkg: String, country: String?) = Unit
    override fun addApp(pkg: String) = Unit
    override fun removeApp(pkg: String) = Unit
    override fun toggleShowAllApps() = Unit
    override fun toggleBlocking() = Unit
    override fun setBlockLevel(pkg: String, level: Int) = Unit
    override fun togglePause(pkg: String) = Unit
    override fun setAllowed(name: String, allow: Boolean) = Unit
    override fun addBlockedSite(open: Boolean) = Unit
    override fun blockSite(text: String) = Unit
    override fun setBlocked(name: String, block: Boolean) = Unit
    override fun updateLists() = Unit
    override fun makeMain(country: String, index: Int, seen: Long) = Unit
    override fun removeConfig(country: String, index: Int?, seen: Long) = Unit
    override fun toggleAdJump() = Unit
    override fun openNotificationAccess() = Unit
    override fun toggleFinder() = Unit
    override fun toggleAutoLists() = Unit
    override fun toggleLocalDevices() = Unit
    override fun routingStatus() = Unit
    override fun checkExitIps() = Unit
    override fun toggleLocationCheck() = Unit
    override fun toggleExitLog() = Unit
    override fun checkLocations() = Unit
    override fun editProxycheckKey(open: Boolean) = Unit
    override fun saveProxycheckKey(key: String) = Unit
    override fun clearLog() = Unit
    override fun startPhoneImport() = Unit
    override fun startPhoneBackup() = Unit
    override fun stopPhoneImport() = Unit
    override fun answerBackup(allow: Boolean) = Unit
    override fun answerRestore(restore: Boolean) = Unit
    override fun answerPhoneImport(import: Boolean, asSpare: Boolean) = Unit
    override fun dismissNotice() = Unit
    override fun openLocationSettings() = Unit
    override fun openDateSettings() = Unit
    override fun openAppSettings(pkg: String) = Unit
    override fun openAppLanguage(pkg: String) = Unit
    override fun setStrict(on: Boolean) = Unit
    override fun testSpeed() = Unit
    override fun checkForUpdates() = Unit
    override fun installUpdate() = Unit
    override fun toggleDailyUpdates() = Unit
    override fun allowInstalls() = Unit
}
