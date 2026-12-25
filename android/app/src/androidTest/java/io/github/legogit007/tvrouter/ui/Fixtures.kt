package io.github.legogit007.tvrouter.ui

import android.graphics.Bitmap
import androidx.core.graphics.createBitmap

/*
 * Made-up state for the on-device screen tests, as the screenshot previews
 * use: the screen draws only what it's given (UiState.kt), so no ViewModel,
 * VPN or network is needed.
 */

internal fun icon(): Bitmap = createBitmap(48, 48).apply { eraseColor(0xFF34656F.toInt()) }

/** Routing on, two countries, three apps: what a set-up TV shows. */
internal fun running(): UiState {
    val icon = icon()
    return UiState(
        loaded = true,
        routingOn = true,
        phase = RoutingPhase.ON,
        vpnAllowed = true,
        countries = listOf("NZ", "GB"),
        configs = mapOf(
            "NZ" to CountryConfigs(
                7,
                listOf(UiConfig("wireguard", true, "192.0.2.10:51820"), UiConfig("socks5", false, "192.0.2.11:1080"))
            ),
            "GB" to CountryConfigs(8, listOf(UiConfig("wireguard", true, "198.51.100.20:51820")))
        ),
        apps = listOf(
            UiApp("com.example.news", "News Player", icon, country = "GB", blocked = false),
            UiApp("com.example.sport", "Sport Live", icon, country = "NZ", blocked = false, blockLevel = 2),
            UiApp("com.example.music", "Music", icon, country = null, blocked = false)
        ),
        candidates = listOf(UiApp("com.example.films", "Films", icon, country = null, blocked = false)),
        permissions = listOf(
            UiPermission("android.permission.INTERNET", granted = true, asksUser = false, onThisAndroid = true)
        ),
        update = UpdateUi(supported = true, current = "0.21.1")
    )
}

/** Records the actions the tests look for; every other action does nothing. */
internal class RecordingActions : UiActions {
    val calls = mutableListOf<String>()

    override fun toggleRouting() {
        calls += "toggleRouting"
    }

    override fun setCountry(pkg: String, country: String?) {
        calls += "setCountry $pkg $country"
    }

    override fun addApp(pkg: String) {
        calls += "addApp $pkg"
    }

    override fun removeApp(pkg: String) {
        calls += "removeApp $pkg"
    }

    override fun toggleShowAllApps() = Unit
    override fun toggleBlocking() = Unit
    override fun setBlockLevel(pkg: String, level: Int) = Unit
    override fun togglePause(pkg: String) = Unit
    override fun setAllowed(name: String, allow: Boolean) = Unit
    override fun addBlockedSite(open: Boolean) = Unit
    override fun blockSite(text: String) = Unit
    override fun setBlocked(name: String, block: Boolean) = Unit
    override fun updateLists() = Unit

    override fun makeMain(country: String, index: Int, seen: Long) {
        calls += "makeMain $country $index $seen"
    }

    override fun removeConfig(country: String, index: Int?, seen: Long) {
        calls += "removeConfig $country $index $seen"
    }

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
