package io.github.legogit007.tvrouter

import android.Manifest
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.legogit007.tvrouter.ui.RouterScreen
import io.github.legogit007.tvrouter.ui.TvRouterTheme
import io.github.legogit007.tvrouter.ui.UiActions
import kotlinx.coroutines.launch

/**
 * Main TV screen (Compose for TV, two panes). The screen's state and most
 * actions live in [RouterViewModel]; the ui package only draws it. This
 * class keeps what needs an Activity: Android's VPN and permission dialogs,
 * system Settings screens, the update confirmation, and the lifecycle
 * (routing comes back on when the app opens, the phone port closes when it
 * leaves the screen).
 */
class MainActivity : ComponentActivity() {

    private val vm: RouterViewModel by viewModels {
        viewModelFactory { initializer { RouterViewModel(application) } }
    }

    /** Between onResume and onPause: an activity in front may start Android's install confirmation. */
    private var resumed = false

    /** Android asking to confirm an update. Progress itself is in the ViewModel's state. */
    private val updateListener: () -> Unit = { runOnUiThread { if (resumed) showUpdateConfirm() } }

    // VpnService reference: call prepare() and launch the returned intent, if non-null.
    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            vm.startRouting()
        } else {
            vm.notice(getString(R.string.notice_vpn_declined))
        }
    }

    /** The next phone session is "Back up with phone" (kept across the permission question). */
    private var phoneBackup = false

    // Local network protection: runtime permission, API 37+ only.
    private val localNetworkPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) vm.startPhoneSession(phoneBackup) else vm.notice(getString(R.string.phone_no_permission))
    }

    // Notification permission, API 33+ (developer.android.com/develop/ui/
    // views/notifications/notification-permission). Without it the Routing
    // notification isn't shown; routing itself runs the same. Asked once, in
    // context: when you turn routing on, or when you open the screen while
    // routing is on (it usually starts by itself, so the switch is rarely
    // used). Either answer goes on to start routing; it is never asked again,
    // since Android stops showing the dialog after denials anyway. Google TV
    // (Android 14, 2026-11-22) granted it at install with no dialog, both
    // fresh and as an update; the dialog only shows where it isn't granted.
    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) RouterVpnService.repostNotification()
        if (startAfterNotificationAsk) {
            startAfterNotificationAsk = false
            requestVpnThenStart()
        }
    }

    /** The Routing switch is waiting for the notification dialog. Kept across recreation. */
    private var startAfterNotificationAsk = false

    /** Shows Android's notification dialog if it was never asked; true when it did. Main thread. */
    private fun askNotificationsOnce(): Boolean {
        if (Build.VERSION.SDK_INT < 33 ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        val asked = java.io.File(filesDir, NOTIFICATIONS_ASKED)
        try {
            if (!asked.createNewFile()) return false // asked before
        } catch (_: java.io.IOException) {
            return false
        }
        notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        return true
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_START_AFTER_ASK, startAfterNotificationAsk)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startAfterNotificationAsk = savedInstanceState?.getBoolean(KEY_START_AFTER_ASK) ?: false
        // Debug builds only: see RouterViewModel.demoStats. Start it with `adb shell am start -n
        // io.github.legogit007.tvrouter.e2e/io.github.legogit007.tvrouter.MainActivity --ez demo_stats true`.
        if (BuildConfig.DEBUG && intent.getBooleanExtra(EXTRA_DEMO_STATS, false)) vm.showDemoStats()
        Updater.listeners.add(updateListener)
        setContent {
            val state by vm.state.collectAsStateWithLifecycle()
            val stats by vm.stats.collectAsStateWithLifecycle()
            val log by vm.log.collectAsStateWithLifecycle()
            // Read only inside the rows that show them (RouterScreen's LiveStats):
            // the lambdas keep a status tick from recomposing the whole screen.
            val readStats = remember { { stats } }
            val readLog = remember { { log } }
            TvRouterTheme { RouterScreen(state, readStats, readLog, actions) }
        }
        // Speeds and handshake ages stay current only while the screen is in front.
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) { vm.tickWhileShown() }
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) { vm.showNotices() }
        }
    }

    override fun onResume() {
        super.onResume()
        // A force-stop (Settings › Apps › Force stop, or `am force-stop`)
        // kills routing and cancels the watchdog job, and Android then
        // starts nothing of this app until it is opened again (tested on the
        // TV 2026-11-20: routing stayed off after reopening the app). If you
        // left routing on, opening the app turns it back on. A foreground
        // activity may start a foreground service.
        AutoStart.tryStart(this, "App opened")
        if (AutoStart.isWanted(this) || RoutingState.router != null) askNotificationsOnce()
        vm.refresh() // picks up configs imported over adb and the battery choice
        resumed = true
        showUpdateConfirm()
        // Back from Android's confirmation without an answer: end that session.
        Updater.abandonIfUnanswered(this, getString(R.string.notice_update_unanswered))
        // The daily update check, when it's on and due (off by default).
        Updater.checkIfDue(this)
    }

    override fun onPause() {
        resumed = false
        super.onPause()
    }

    /** Leaving the app (Home, another app, screen off) closes the phone port at once. */
    override fun onStop() {
        vm.stopPhoneImport()
        super.onStop()
    }

    override fun onDestroy() {
        Updater.listeners.remove(updateListener)
        super.onDestroy()
    }

    /**
     * Shows Android's install confirmation, if it asked for one. Only while
     * this screen is in front: Android 17 extends its background activity
     * launch limits to IntentSender (behaviour changes, "BAL hardening"), and
     * a screen in front may start another. Main thread.
     */
    private fun showUpdateConfirm() {
        val confirm = Updater.takeConfirm() ?: return
        try {
            startActivity(confirm)
        } catch (e: Exception) {
            vm.append("Install confirmation didn't open: ${e.javaClass.simpleName}")
            Updater.abandon(this, getString(R.string.notice_update_confirm_failed))
        }
    }

    private fun toggleRouting() {
        lifecycleScope.launch {
            if (vm.toggleRouting() != RouterViewModel.RoutingSwitch.START) return@launch
            if (askNotificationsOnce()) {
                startAfterNotificationAsk = true // routing starts after the answer
            } else {
                requestVpnThenStart()
            }
        }
    }

    private fun requestVpnThenStart() {
        val consent = VpnService.prepare(this)
        if (consent != null) vpnConsent.launch(consent) else vm.startRouting()
    }

    private fun startPhone(backup: Boolean) {
        vm.dismissNotice()
        if (vm.phoneOpen) return
        phoneBackup = backup
        // developer.android.com/privacy-and-security/local-network-permission:
        // request only when targeting and running on API 37+.
        if (Build.VERSION.SDK_INT >= 37 &&
            checkSelfPermission(Manifest.permission.ACCESS_LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED
        ) {
            localNetworkPermission.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
            return
        }
        vm.startPhoneSession(backup)
    }

    /**
     * Opens a system Settings screen. Only a system app may handle it
     * (MATCH_SYSTEM_ONLY), launched by explicit component so no other app can
     * intercept the intent. Returns false if the TV has no such screen.
     */
    private fun openSystemScreen(intent: Intent): Boolean {
        val target = packageManager.queryIntentActivities(intent, PackageManager.MATCH_SYSTEM_ONLY)
            .maxByOrNull { it.priority }?.activityInfo ?: return false
        return try {
            startActivity(intent.setComponent(ComponentName(target.packageName, target.name)))
            true
        } catch (e: Exception) {
            vm.append("Could not open settings (${e.javaClass.simpleName}).")
            false
        }
    }

    /** [openSystemScreen] from a button: says so on screen when the TV has no such screen. */
    private fun openSettings(intent: Intent) {
        vm.dismissNotice()
        if (!openSystemScreen(intent)) vm.notice(getString(R.string.notice_no_settings_screen))
    }

    /** What the screen's controls do: the ViewModel's actions, plus the ones that need this Activity. */
    private val actions = object : UiActions {
        override fun toggleRouting() = this@MainActivity.toggleRouting()
        override fun setCountry(pkg: String, country: String?) = vm.setCountry(pkg, country)
        override fun addApp(pkg: String) = vm.addApp(pkg)
        override fun removeApp(pkg: String) = vm.removeApp(pkg)
        override fun toggleShowAllApps() = vm.toggleShowAllApps()
        override fun toggleBlocking() = vm.toggleBlocking()
        override fun setBlockLevel(pkg: String, level: Int) = vm.setBlockLevel(pkg, level)
        override fun togglePause(pkg: String) = vm.togglePause(pkg)
        override fun setAllowed(name: String, allow: Boolean) = vm.setAllowed(name, allow)
        override fun addBlockedSite(open: Boolean) = vm.addBlockedSite(open)
        override fun blockSite(text: String) = vm.blockSite(text)
        override fun setBlocked(name: String, block: Boolean) = vm.setBlocked(name, block)
        override fun updateLists() = vm.updateLists()
        override fun makeMain(country: String, index: Int, seen: Long) = vm.makeMain(country, index, seen)
        override fun removeConfig(country: String, index: Int?, seen: Long) = vm.removeConfig(country, index, seen)
        override fun toggleAdJump() = vm.toggleAdJump()

        /**
         * Opens Settings › Apps (Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS); the
         * Routing pane lists the rest: Special app access › Notification access ›
         * TV Router. Not ACTION_NOTIFICATION_LISTENER_SETTINGS: on the Google TV
         * Streamer that page opens with focus stuck on the page itself (Google
         * TV's disabled row comes first), so no remote key reaches TV Router's
         * switch; reached from Apps, the same page works (both tested on the TV
         * 2026-11-29). Not ACTION_APPLICATION_SETTINGS either: two Settings screens
         * answer it there, so openSystemScreen could pick "All apps".
         */
        override fun openNotificationAccess() = openSettings(Intent(android.provider.Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS))
        override fun toggleFinder() = vm.toggleFinder()
        override fun toggleAutoLists() = vm.toggleAutoLists()
        override fun toggleLocalDevices() = vm.toggleLocalDevices()
        override fun routingStatus() = vm.routingStatus()
        override fun checkExitIps() = vm.checkExitIps()
        override fun toggleLocationCheck() = vm.toggleLocationCheck()
        override fun toggleExitLog() = vm.toggleExitLog()
        override fun checkLocations() = vm.checkLocations()
        override fun editProxycheckKey(open: Boolean) = vm.editProxycheckKey(open)
        override fun saveProxycheckKey(key: String) = vm.saveProxycheckKey(key)
        override fun clearLog() = vm.clearLog()
        override fun startPhoneImport() = startPhone(backup = false)
        override fun startPhoneBackup() = startPhone(backup = true)
        override fun stopPhoneImport() = vm.stopPhoneImport()
        override fun answerBackup(allow: Boolean) = vm.answerBackup(allow)
        override fun answerRestore(restore: Boolean) = vm.answerRestore(restore)
        override fun answerPhoneImport(import: Boolean, asSpare: Boolean) = vm.answerPhoneImport(import, asSpare)
        override fun dismissNotice() = vm.dismissNotice()
        override fun openLocationSettings() = openSettings(Intent(android.provider.Settings.ACTION_LOCATION_SOURCE_SETTINGS))
        override fun openDateSettings() = openSettings(Intent(android.provider.Settings.ACTION_DATE_SETTINGS))
        override fun openAppSettings(pkg: String) =
            openSettings(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:$pkg".toUri()))

        /** Settings.ACTION_APP_LOCALE_SETTINGS (API 33): that app's own Language screen. */
        override fun openAppLanguage(pkg: String) {
            vm.dismissNotice()
            if (Build.VERSION.SDK_INT < 33 ||
                !openSystemScreen(Intent(android.provider.Settings.ACTION_APP_LOCALE_SETTINGS, "package:$pkg".toUri()))
            ) {
                vm.notice(getString(R.string.notice_no_app_language))
            }
        }
        override fun setStrict(on: Boolean) = vm.setStrict(on)
        override fun testSpeed() = vm.testSpeed()
        override fun checkForUpdates() = vm.checkForUpdates()
        override fun installUpdate() {
            vm.dismissNotice()
            // canInstall can change in Settings while the pane is open.
            if (vm.refreshCanInstall()) vm.installUpdate() else allowInstalls()
        }
        override fun toggleDailyUpdates() = vm.toggleDailyUpdates()

        /**
         * Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES for this package (API 26):
         * on the Google TV Streamer it opens Settings' ExternalSourcesActivity
         * (resolved over adb, 2026-12-11). onResume re-reads the answer.
         */
        override fun allowInstalls() =
            openSettings(Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, "package:$packageName".toUri()))
    }

    private companion object {
        /** In filesDir: TV Router has shown the notification dialog once. */
        const val NOTIFICATIONS_ASKED = "notifications_asked"
        const val KEY_START_AFTER_ASK = "start_after_notification_ask"
        const val EXTRA_DEMO_STATS = "demo_stats"
    }
}
