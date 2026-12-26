package io.github.legogit007.tvrouter

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.annotation.VisibleForTesting
import java.net.InetAddress
import java.net.InetSocketAddress
import tvroute.Logger
import tvroute.OwnerLookup
import tvroute.Router
import tvroute.Tvroute

/**
 * One VpnService whose TUN carries only the apps that have a country
 * (VpnService.Builder.addAllowedApplication). The Go router asks
 * getConnectionOwnerUid which app owns each new flow and sends it through
 * that app's country tunnel.
 *
 * This app is never in the allowed list, so its own WireGuard UDP and its
 * connections to proxy servers use the normal network ("un-added applications will use networking as if the VPN
 * wasn't running" — VpnService.Builder reference). No protect() is needed.
 *
 * Leak rule: an app with a country is ALWAYS put in the allowed list, even
 * when its tunnel can't start. Its traffic then enters the TUN with no
 * tunnel to go to and is dropped, instead of silently using the home
 * connection and revealing the real location.
 *
 * Apps with no country that you set to a blocking level (Blocking.filteredHomeApps)
 * are put in the allowed list too and mapped to the router's direct exit
 * (golib/tvroute/direct.go): filtered, but still on the normal connection.
 * The leak rule doesn't apply to them (they use the normal connection
 * anyway), so if the direct exit or the blocklists can't start they are
 * left out of the VPN: unfiltered rather than without network.
 *
 * Route changes never leave a gap. The VPN guide says allowed
 * lists only change with a new connection, and the VpnService reference
 * says "The network is restored automatically when the file descriptor is
 * closed" but also "The existing interface is deactivated when a new one is
 * created". So a change builds and establishes the new interface first,
 * hands it to the running router (Router.replaceTUN, tunnels stay up), and
 * only then is the old descriptor closed. If the router can't take it, it is
 * held open, which blocks its apps, until a later one works.
 *
 * Android makes the interface for uids, not for apps, so an app installed
 * while routing runs needs a new interface too ([installs]).
 */
class RouterVpnService : VpnService() {

    companion object {
        const val ACTION_START = "io.github.legogit007.tvrouter.START"
        const val ACTION_STOP = "io.github.legogit007.tvrouter.STOP"
        const val ACTION_RESTART = "io.github.legogit007.tvrouter.RESTART"

        /** Why an automatic restart happened, logged by onStartCommand (GuardService). */
        const val EXTRA_REASON = "io.github.legogit007.tvrouter.REASON"
        private const val CHANNEL = "routing"
        private const val NOTIFICATION_ID = 1

        /** Checks and a stopping service close their tunnels in seconds. Past this, routing starts anyway: without it, apps use the normal connection. */
        private const val KEYS_WAIT_MS = 10_000L
        private const val LIST_CHECK_EVERY_MS = 60 * 60 * 1000L

        /** How often routing checks itself while it runs ([checkTick]). */
        private const val CHECK_EVERY_MS = 30_000L

        /** Makes the interface. Tests replace it, because Android can't be told to fail. */
        @VisibleForTesting @Volatile
        internal var establish: (Builder) -> ParcelFileDescriptor? = { it.establish() }

        /** Set while the service exists: posts the Routing notification again. */
        @Volatile private var repost: (() -> Unit)? = null

        /**
         * Call after the notification permission is granted. A notification
         * posted while it was denied isn't kept (on the TV, dumpsys
         * notification had no record of TV Router's), so it is posted again,
         * but only while the service is in the foreground.
         */
        fun repostNotification() {
            repost?.invoke()
        }

        /**
         * A country's configs changed while routing runs (on the TV, from a
         * phone or over adb): restart that tunnel with them now, instead of at
         * the next route change. The running service picks up the
         * changed ConfigStore.stamp and swaps only that tunnel; the VPN
         * interface stays up, so nothing leaks meanwhile.
         */
        fun applyReimport(ctx: android.content.Context, country: String) {
            if (RoutingState.router == null || country !in RouteStore(ctx).read().values) return
            try {
                // The VPN service is already in the foreground, so this is a
                // start of a running service, not a new foreground start.
                ctx.startService(Intent(ctx, RouterVpnService::class.java).setAction(ACTION_RESTART))
                RoutingState.log("[$country] configs changed: applying them now.")
            } catch (e: Exception) {
                RoutingState.log("[$country] configs changed; that applies at the next route change (${e.javaClass.simpleName}).")
            }
        }

        /**
         * Applies everything again while routing runs (a restored backup):
         * the running service rebuilds routing from the stores.
         */
        fun restartIfRunning(ctx: android.content.Context, reason: String) {
            if (RoutingState.router == null) return
            try {
                ctx.startService(Intent(ctx, RouterVpnService::class.java).setAction(ACTION_RESTART))
                RoutingState.log("$reason: applying it to routing now.")
            } catch (e: Exception) {
                RoutingState.log("$reason: it applies the next time routing starts (${e.javaClass.simpleName}).")
            }
        }
    }

    /** INTERRUPTED: the VPN is up, and holds its apps, but nothing reads it. */
    private enum class Outcome { ROUTING, NOTHING_TO_ROUTE, FAILED, INTERRUPTED }

    /**
     * The router this service started; RoutingState has it for everyone else.
     * Its own, because Android can make a new service while the last one is
     * still stopping, and that one must not stop the new one's router.
     * Written on the worker thread.
     */
    @Volatile private var router: Router? = null
    private fun log(line: String) = RoutingState.log(line)

    /** Worker thread only. */
    private fun notice(line: String) {
        retryNotices?.add(line) ?: RoutingState.routingNotice(line)
    }

    /** Collects what a [retry] has to say; null outside one. Worker thread only. */
    private var retryNotices: MutableList<String>? = null

    /** Whether the last change or [retry] failed, and said so. Worker thread only. */
    private var retryFailed = false

    /**
     * A try that [checkTick] or [followNetwork] makes. A failure is news only
     * when the change or try before it didn't fail too: what the ones after
     * it say is just logged, until one works.
     */
    private fun retry(r: Router) {
        val said = mutableListOf<String>()
        retryNotices = said
        try {
            guarded { updateRouting() }
        } finally {
            retryNotices = null
        }
        val failedAgain = router === r && needsInterface(r)
        said.forEach { if (failedAgain && retryFailed) log(it) else notice(it) }
        // The network can change again during a try that works: nothing was said
        // then. A held interface has a notice of its own.
        retryFailed = failedAgain && (said.isNotEmpty() || held != null)
    }
    private fun setPhase(p: RoutingState.Phase) = RoutingState.setPhase(p)

    /** Tasks can't crash the process (and with it the VPN): see SafeExecutor. */
    private val worker = SafeExecutor { e -> log("Unexpected error in the background: ${e.javaClass.simpleName}: ${e.message}") }

    /**
     * For callbacks that arrive on other threads (NetworkCallback). Once
     * onDestroy has shut the worker down, execute() throws
     * RejectedExecutionException; uncaught there, that would
     * crash the process. The service is stopping then, so the work is dropped.
     */
    private fun runOnWorker(block: () -> Unit) {
        try {
            worker.execute(block)
        } catch (_: java.util.concurrent.RejectedExecutionException) {}
    }
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    /**
     * Hourly look at whether an automatic list download is due (Blocking.updateIfDue;
     * it downloads at most once a day, on its own thread). Runs while routing does.
     */
    private val listTicks = android.os.Handler(android.os.Looper.getMainLooper())
    private val listTick = object : Runnable {
        override fun run() {
            Blocking.updateIfDue(this@RouterVpnService)
            listTicks.postDelayed(this, LIST_CHECK_EVERY_MS)
        }
    }

    /**
     * Whether the last change didn't work. The interface is still the one from
     * before it, while the router can already follow the change: an app that
     * lost its country has no network then, and one given blocking isn't
     * filtered. Worker thread only.
     */
    private var changePending = false

    /**
     * Whether an app could be outside the VPN, or stuck in one that it
     * shouldn't be in or that nothing reads, or the wrong local traffic could
     * bypass the VPN: an earlier change didn't work, or the news of an install
     * was missed. Worker thread only.
     */
    private fun needsInterface(r: Router): Boolean {
        if (changePending) return true
        if ((held != null || r.hostLost() || localRoutesOutdated()) && holdsAnApp()) return true
        return RouteStore(this).read().keys.any { pkg -> uidOf(pkg).let { it != null && it != covered[pkg] } }
    }

    /** Whether any of the VPN interface's apps is installed. While none is, applyRoutes makes no new one. Worker thread only. */
    private fun holdsAnApp(): Boolean = covered.keys.any { uidOf(it) != null }

    /**
     * Runs every [CHECK_EVERY_MS] while routing does: tries again when
     * [needsInterface].
     *
     * Also strict mode, kept up to date while the screen is closed: Android tells
     * no ordinary app when another app's permissions change (the listener,
     * PackageManager.addOnPermissionsChangeListener, needs a system-only
     * permission), so this re-reads routed apps' location access every
     * time and rebuilds the routes when the set that strict
     * mode should block differs from the set it blocks now. Cheap: one
     * getPackageInfo per routed app.
     */
    private val checkTick = object : Runnable {
        override fun run() {
            runOnWorker {
                val r = router ?: return@runOnWorker
                if (needsInterface(r)) {
                    log("The VPN interface isn't as it should be; making a new one.")
                    retry(r)
                    return@runOnWorker
                }
                val should = if (Privacy.strict(this@RouterVpnService)) {
                    RouteStore(this@RouterVpnService).read().keys
                        .filter { Privacy.access(this@RouterVpnService, it).isNotEmpty() }.toSet()
                } else {
                    emptySet()
                }
                if (should == RoutingState.blockedPrivacy.toSet()) {
                    strictTried = null
                } else if (should != strictTried) { // once per change: never a restart loop
                    strictTried = should
                    log("Strict mode: a routed app's location access changed; updating routes.")
                    guarded { updateRouting() }
                }
            }
            listTicks.postDelayed(this, CHECK_EVERY_MS)
        }
    }

    /** Worker thread only. */
    private var strictTried: Set<String>? = null

    /**
     * The configs each country's tunnel was last started from, or tried with
     * (ConfigStore.stamp). Worker thread only.
     */
    private val tunnelStamps = mutableMapOf<String, Long>()

    /** The uids the VPN interface was made for, by package. Worker thread only. */
    private var covered: Map<String, Int> = emptyMap()

    /** Whether the VPN interface names its first app twice (see [applyRoutes]). Worker thread only. */
    private var repeated = false

    /**
     * An interface the router couldn't take. Kept open until there is a new
     * one: without it Android gives its apps the home connection. Worker
     * thread only.
     */
    private var held: ParcelFileDescriptor? = null

    private fun hold(pfd: ParcelFileDescriptor?) {
        try {
            held?.close()
        } catch (e: java.io.IOException) {
            log("Closing an earlier VPN interface: ${e.message}")
        }
        if (held != null && pfd == null) RoutingState.solved(getString(R.string.notice_interrupted))
        held = pfd
    }

    /**
     * An app removed and installed again has a new uid, which the VPN
     * interface wasn't made for, and Android doesn't add it: the app would
     * use the home connection. An update keeps the uid and changes nothing.
     */
    private val installs = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val pkg = intent.data?.schemeSpecificPart ?: return
            runOnWorker {
                val service = this@RouterVpnService
                if (router == null || uidOf(pkg) == covered[pkg]) return@runOnWorker
                if (pkg !in RouteStore(service).read() && pkg !in Blocking.filteredHomeApps(service)) return@runOnWorker
                log("$pkg was installed; adding it to the VPN.")
                guarded { updateRouting() }
            }
        }
    }

    /** null when [pkg] isn't installed. */
    private fun uidOf(pkg: String): Int? = try {
        packageManager.getApplicationInfo(pkg, 0).uid
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    /** The start request the worker has got to. Worker thread only. */
    private var startIdNow = 0

    private fun onWorker(startId: Int, block: () -> Unit) = runOnWorker {
        startIdNow = startId
        block()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                AutoStart.setWanted(this, false)
                onWorker(startId) { shutdown() }
            }

            ACTION_RESTART -> {
                goForeground()
                setPhase(if (router != null) RoutingState.Phase.UPDATING else RoutingState.Phase.STARTING)
                onWorker(startId) { guarded { updateRouting() } }
            }

            // Always-on VPN start (AOSP android17-release Vpn.startAlwaysOnVpn:
            // startService with action VpnService.SERVICE_INTERFACE, not a
            // foreground start). The Routing switch decides: if the user
            // turned routing off, stay off instead of starting at boot.
            SERVICE_INTERFACE -> {
                if (AutoStart.isWanted(this)) {
                    log("Always-on VPN: starting routing.")
                    goForeground()
                    if (router == null) setPhase(RoutingState.Phase.STARTING)
                    onWorker(startId) { guarded { startRouting() } }
                } else {
                    if (router == null) log("Always-on VPN: routing is off in TV Router, so it stays off.")
                    // On the worker: a stop that is still running there leaves
                    // ending the service to this newer request.
                    onWorker(startId) { if (router == null) stopSelfClean() }
                    return START_NOT_STICKY
                }
            }

            // ACTION_START or a null intent (START_STICKY restart): route.
            else -> {
                intent?.getStringExtra(EXTRA_REASON)?.let { log("$it: restarting routing.") }
                goForeground()
                if (router == null) setPhase(RoutingState.Phase.STARTING)
                onWorker(startId) { guarded { startRouting() } }
            }
        }
        // Restart after the process is killed so routed apps aren't left
        // without the VPN (they would use the home connection meanwhile).
        return START_STICKY
    }

    /**
     * An unexpected exception must not leave the screen stuck on "Starting…"
     * or "Reconnecting…" (which also ignores the Routing switch): report it
     * and settle the phase to what is actually running.
     */
    private fun guarded(block: () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            log("Unexpected error: ${e.javaClass.simpleName}: ${e.message}")
            notice(getString(R.string.notice_start_failed))
            setPhase(if (router != null) RoutingState.Phase.ON else RoutingState.Phase.OFF)
            if (router == null) stopSelfClean()
        }
    }

    private fun openAppIntent(): PendingIntent = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java),
        PendingIntent.FLAG_IMMUTABLE
    )

    /**
     * Guards [foreground] together with starting, stopping and re-posting the
     * notification, so a re-post can never leave it behind after routing stops.
     */
    private val notificationLock = Any()

    /** Between startForeground and stopForeground. Under [notificationLock]. */
    private var foreground = false

    override fun onCreate() {
        super.onCreate()
        repost = ::repostNow
        registerReceiver(installs, IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply { addDataScheme("package") })
    }

    // VPN guide: a non-dismissible notification while active; tapping it
    // brings the app to the foreground.
    private fun routingNotification(): Notification = Notification.Builder(this, CHANNEL)
        .setContentTitle(getString(R.string.notification_title))
        // The app's own white shield (a framework drawable isn't guaranteed to
        // exist or look the same on every device).
        .setSmallIcon(R.drawable.ic_shield)
        .setContentIntent(openAppIntent())
        .setOngoing(true)
        .build()

    private fun repostNow() {
        try {
            synchronized(notificationLock) {
                if (foreground) getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, routingNotification())
            }
        } catch (e: Exception) {
            log("Could not show the Routing notification: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun goForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_LOW)
        )
        val n = routingNotification()
        try {
            synchronized(notificationLock) {
                if (Build.VERSION.SDK_INT >= 34) {
                    // fgs/service-types: systemExempted is allowed for "VPN apps".
                    startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
                } else {
                    startForeground(NOTIFICATION_ID, n)
                }
                foreground = true
            }
        } catch (e: Exception) {
            RoutingState.notice(getString(R.string.notice_fgs_failed))
            log("Could not start foreground service: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun startRouting() {
        if (router != null) {
            log("Routing is already on.")
            setPhase(RoutingState.Phase.ON)
            return
        }
        RoutingState.forget(RoutingState.unseenRoutingNotices()) // this start has its own to give
        try {
            // Before any tunnel: a check, or a service still stopping, may be using the same keys.
            if (KeyGate.keys.close(this, KEYS_WAIT_MS)) log("Stopped the check that was running: routing uses the same keys.")
            setPhase(RoutingState.Phase.STARTING) // a service that was stopping has set it to off
            startRouter()
        } finally {
            if (router == null) KeyGate.keys.open(this)
        }
    }

    private fun startRouter() {
        val cm = getSystemService(ConnectivityManager::class.java)
        val r = Tvroute.newRouter(
            object : Logger {
                override fun log(line: String) = RoutingState.log(line)
            },
            object : OwnerLookup {
                // Called from Go for every new flow; must never throw.
                override fun ownerUid(protocol: Long, localIP: String, localPort: Long, remoteIP: String, remotePort: Long): Long = try {
                    cm.getConnectionOwnerUid(
                        protocol.toInt(),
                        InetSocketAddress(InetAddress.getByName(localIP), localPort.toInt()),
                        InetSocketAddress(InetAddress.getByName(remoteIP), remotePort.toInt())
                    ).toLong()
                } catch (_: Throwable) {
                    -1L
                }
            }
        )
        tunnelStamps.clear()
        val outcome = try {
            applyRoutes(r, running = false)
        } catch (e: Exception) {
            // Nothing else knows r: its tunnels would run on, and the next
            // start would use the same keys a second time.
            r.stop()
            tunnelStamps.clear()
            throw e
        }
        if (outcome != Outcome.ROUTING) {
            r.stop()
            tunnelStamps.clear()
            setPhase(RoutingState.Phase.OFF)
            stopSelfClean()
            return
        }
        router = r
        RoutingState.setRouter(r)
        setPhase(RoutingState.Phase.ON)
        // Configs changed while routing was starting: applyReimport had no
        // router to tell yet.
        runOnWorker {
            val store = ConfigStore(this)
            if (router === r && tunnelStamps.any { (country, stamp) -> store.stamp(country) != stamp }) guarded { updateRouting() }
        }
        try {
            LocationCheck.applyExitLog(this, r)
        } catch (e: Exception) {
            log("Exit IP log not started: ${e.message}")
        }
        // Ad blocking loads after routing is already up (≈0.8 s on the TV),
        // and a failure only turns blocking off.
        runOnWorker {
            if (router === r && !Blocking.apply(this, r)) {
                RoutingState.notice(getString(R.string.notice_blocking_failed))
                // Fail open for apps on the normal connection: take them out
                // of the VPN instead of passing them through a broken filter.
                if (RoutingState.filteredHome.isNotEmpty()) guarded { updateRouting() }
            }
        }
        listTicks.removeCallbacks(listTick)
        listTicks.postDelayed(listTick, 60_000L) // after start-up has settled
        listTicks.removeCallbacks(checkTick)
        listTicks.postDelayed(checkTick, CHECK_EVERY_MS)
        AutoStart.setWanted(this, true) // survive reboot, update and process death
        bindGuard()
        if (isLockdownEnabled) {
            log("Warning: 'Block connections without VPN' is on. Apps without a country will have no internet (VPN guide caution).")
        }
        watchNetwork(cm)
    }

    /**
     * Route change while routing: keeps the router and its tunnels, swaps the
     * interface.
     */
    private fun updateRouting() {
        // Off by now: turned off after this change was asked for, so it stays off.
        val r = router ?: return if (AutoStart.isWanted(this)) startRouting() else shutdown()
        val earlier = RoutingState.unseenRoutingNotices()
        val failedBefore = changePending
        changePending = true // also when it ends in an exception
        if (retryNotices == null) retryFailed = true // a change says itself why it failed; retry() sees to its own tries
        when (applyRoutes(r, running = true)) {
            Outcome.ROUTING -> {
                changePending = false
                RoutingState.forget(earlier)
                if (failedBefore) {
                    RoutingState.solved(getString(R.string.notice_update_failed))
                    RoutingState.solved(getString(R.string.notice_start_failed)) // what guarded() said
                }
                if (retryNotices == null) retryFailed = false
                // Newly routed apps get their saved blocking level (a UID map change).
                Blocking.applyLevels(this, r)
                log("Routes updated without interrupting the VPN.")
                setPhase(RoutingState.Phase.ON)
            }

            Outcome.NOTHING_TO_ROUTE -> {
                stopRouting()
                stopSelfClean()
            }

            // The previous interface is still active (nothing was closed), so
            // apps keep their earlier protection; apps whose country changed
            // or was removed are dropped by the router rather than leaked.
            // checkTick tries again.
            Outcome.FAILED -> {
                notice(getString(R.string.notice_update_failed))
                setPhase(RoutingState.Phase.ON)
            }

            // checkTick tries again.
            Outcome.INTERRUPTED -> setPhase(RoutingState.Phase.ON)
        }
    }

    /**
     * Brings the tunnels in line with routes.conf, maps app UIDs, establishes
     * a VPN interface for the routed apps and hands it to [r]. With
     * running = true the old interface stays active until the new one exists.
     */
    private fun applyRoutes(r: Router, running: Boolean): Outcome {
        val store = ConfigStore(this)
        store.wipeLegacyPlaintext().let { if (it > 0) log("Deleted $it plaintext config file(s) left by an old version.") }
        val routes = RouteStore(this).read()
        val home = Blocking.filteredHomeApps(this)
        if (routes.isEmpty() && home.isEmpty()) {
            notice(getString(if (running) R.string.notice_stopped_no_routes else R.string.notice_no_app_country))
            return Outcome.NOTHING_TO_ROUTE
        }
        val wanted = routes.values.toSet()

        // Tunnels no longer used, or whose config was re-imported, are closed
        // first (the same key never runs twice). Apps that used them are
        // still inside the current VPN interface, so they are dropped, not
        // leaked, until the new mapping below applies.
        for (country in countriesOf(r)) {
            if (country !in wanted || tunnelStamps[country] != store.stamp(country)) {
                try {
                    r.removeTunnel(country)
                } catch (e: Exception) {
                    log("[$country] remove failed: ${e.message}")
                }
                tunnelStamps.remove(country)
            }
        }
        val failed = mutableListOf<String>()
        val missing = mutableListOf<String>()
        for (country in wanted - countriesOf(r)) {
            try {
                val stored = store.load(country)
                tunnelStamps[country] = stored.stamp
                if (stored.configs.isEmpty()) {
                    log("[$country] no config imported for this country")
                    missing += country
                    continue
                }
                // "" stands for one that can't be read: the others are used.
                val texts = stored.configs.mapIndexed { i, conf ->
                    conf.getOrElse {
                        log("[$country] config ${i + 1} can't be read: ${it.message}")
                        ""
                    }
                }
                // Spares first: the router tries them if the main config
                // can't start, and moves to them when it stops answering.
                for (spare in texts.drop(1)) {
                    try {
                        r.addSpare(country, spare)
                    } catch (e: Exception) {
                        log("[$country] spare config skipped: ${e.message}")
                        r.addSpare(country, "")
                    }
                }
                r.addTunnel(country, texts.first())
            } catch (e: Exception) {
                log("[$country] tunnel failed: ${e.message}")
                failed += country
            }
        }
        val problems = listOf(R.string.notice_countries_failed to failed, R.string.notice_countries_missing to missing)
            .filter { it.second.isNotEmpty() }
            .joinToString(" ") { (text, countries) ->
                getString(text, countries.sorted().joinToString(", ") { io.github.legogit007.tvrouter.ui.countryName(it) })
            }
        if (problems.isNotEmpty()) notice(problems)
        val up = countriesOf(r)
        val direct = applyDirect(r, home)

        val builder = Builder()
            .setSession("Per-app country routing")
            .setConfigureIntent(openAppIntent())
            .addAddress(Tvroute.HostIPv4, 32)
            .addAddress(Tvroute.HostIPv6, 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer(Tvroute.DNSIPv4)
            .setMtu(r.mtu().toInt())
            // API 29: "VPN apps targeting Build.VERSION_CODES.Q or above will
            // be considered metered by default"; false makes the VPN "inherit
            // its meteredness from its underlying networks" (VpnService.Builder).
            // Seen on the TV 2026-11-20: Wi-Fi NOT_METERED, tun0 metered, so
            // routed apps were told to avoid large transfers. The system
            // already fills in the underlying network (dumpsys showed
            // UnderlyingNetworks: [wlan0]), so setUnderlyingNetworks isn't set.
            .setMetered(false)
        val localFor = applyLocalDevices(builder)
        val uids = mutableMapOf<String, Int>()
        val blockedNow = mutableListOf<String>()
        val privacyNow = mutableListOf<String>()
        val strict = Privacy.strict(this)
        val uidMap = StringBuilder()
        for ((pkg, country) in routes) {
            try {
                val uid = packageManager.getApplicationInfo(pkg, 0).uid
                builder.addAllowedApplication(pkg) // always: see the leak rule above
                uids[pkg] = uid
                if (strict && Privacy.access(this, pkg).isNotEmpty()) {
                    // Strict mode: inside the VPN but unmapped, so the
                    // router drops its traffic (blocked, never leaked).
                    blockedNow += pkg
                    privacyNow += pkg
                    log("$pkg BLOCKED: it can see location (strict mode)")
                } else if (country in up) {
                    uidMap.append(uid).append('=').append(country).append('\n')
                    log("$pkg → $country")
                } else {
                    blockedNow += pkg
                    log("$pkg BLOCKED: $country tunnel is not up, so it gets no network rather than your real location")
                }
            } catch (_: PackageManager.NameNotFoundException) {
                log("$pkg is not installed; skipped")
            }
        }
        val homeNow = mutableListOf<String>()
        if (direct) {
            for (pkg in home) {
                try {
                    val uid = packageManager.getApplicationInfo(pkg, 0).uid
                    builder.addAllowedApplication(pkg)
                    uids[pkg] = uid
                    uidMap.append(uid).append('=').append(Tvroute.DirectExit).append('\n')
                    homeNow += pkg
                    log("$pkg → normal connection, filtered")
                } catch (_: PackageManager.NameNotFoundException) {
                    log("$pkg is not installed; skipped")
                }
            }
        }
        if (running && uids.isEmpty() && covered.isNotEmpty() && covered.keys.all { uidOf(it) == null }) {
            // The interface holds nobody now. Stopping would leave an app
            // that comes back on the home connection.
            log("No app with a country or blocking is installed now; routing stays on for when one is.")
            RoutingState.setApps(emptyList(), emptyList(), emptyList())
            return Outcome.ROUTING
        }
        if (uids.isEmpty()) {
            // With only filtered apps on the normal connection and a direct
            // exit that didn't start, applyDirect has already said why.
            if (routes.isNotEmpty() || direct) notice(getString(R.string.notice_apps_not_installed))
            r.removeDirect()
            return Outcome.NOTHING_TO_ROUTE
        }
        try {
            r.setUidMap(uidMap.toString())
        } catch (e: Exception) {
            log("Could not apply app mapping: ${e.message}")
            if (!running) notice(getString(R.string.notice_start_failed))
            return Outcome.FAILED
        }

        // Android takes over the previous interface's uids, without looking
        // them up again, when the new one names the same apps in the same
        // order. Naming one twice makes the names differ, and changes nothing
        // else: Android makes a set of uids from them.
        val sameNames = running && uids.keys.toList() == covered.keys.toList()
        val repeat = sameNames && repeated != (uids != covered)
        if (repeat) builder.addAllowedApplication(uids.keys.first())

        val pfd = try {
            establish(builder)
        } catch (e: Exception) {
            log("establish() failed: ${e.message}")
            if (!running) notice(getString(R.string.notice_start_failed))
            return Outcome.FAILED
        }
        if (pfd == null) { // the VPN isn't allowed; anything else throws
            log("VPN not established: open the app and allow the VPN request.")
            if (!running) notice(getString(R.string.notice_vpn_not_allowed))
            return Outcome.FAILED
        }
        covered = uids
        repeated = repeat
        localKey = localFor
        try {
            // Go works on its own duplicate, so each side closes one descriptor.
            if (running) r.replaceTUN(pfd.fd.toLong()) else r.start(pfd.fd.toLong())
        } catch (e: Exception) {
            log("Router failed to take the VPN interface: ${e.message}")
            if (!running) {
                pfd.close()
                notice(getString(R.string.notice_start_failed))
                return Outcome.FAILED
            }
            if (held == null) RoutingState.routingNotice(getString(R.string.notice_interrupted)) // not on every try
            hold(pfd) // Android ended the previous interface when it made this one
            return Outcome.INTERRUPTED
        }
        pfd.close()
        hold(null)
        RoutingState.setApps(blockedNow, privacyNow, homeNow)
        return Outcome.ROUTING
    }

    /**
     * Starts, updates or stops the router's direct exit for [home] (apps on
     * the normal connection to filter). It uses the normal network's DNS
     * servers. Without a network yet, as at boot, the exit starts without DNS
     * servers and updateDirect brings them: nothing works before that anyway,
     * and no app is unfiltered meanwhile. Returns false when [home] is empty
     * or the exit can't start; those apps then stay out of the VPN (fail
     * open). Worker thread.
     */
    private fun applyDirect(r: Router, home: List<String>): Boolean {
        directUp = false
        if (home.isEmpty()) {
            r.removeDirect()
            directKey = null
            return false
        }
        val lp = homeNetwork()
        try {
            r.setDirect(lp?.let(::dnsServers).orEmpty(), lp != null && hasIpv6(lp))
            directUp = true
        } catch (e: Exception) {
            log("Blocking for apps on the normal connection didn't start (${e.message ?: e.javaClass.simpleName}); they use it unfiltered.")
            notice(getString(R.string.notice_direct_failed))
            r.removeDirect()
        }
        // Also after a failure: retry only when these details change, not
        // on every callback (which would rebuild the VPN in a loop).
        directKey = lp?.let(::directKeyOf) ?: ""
        return directUp
    }

    /**
     * Brings what depends on the home network's details up to date with the
     * latest ones, if they changed. Local network access: the excluded subnet
     * and the kept-in DNS servers and gateways belong to one network. The
     * direct exit: the network's DNS servers and IPv6. Worker thread.
     */
    private fun followNetwork() {
        val lp = networkLp ?: return
        val r = router ?: return
        if (localRoutesOutdated() && holdsAnApp()) {
            log("Local-device routes are out of date; updating them.")
            retry(r) // also brings the direct exit up to date
        } else if (directKey?.let { it != directKeyOf(lp) } == true) {
            log("Normal network's DNS or IPv6 changed ($directKey → ${directKeyOf(lp)}); updating the direct exit.")
            updateDirect(lp)
        }
    }

    /**
     * The home network's details: the callback's latest, or activeNetwork's
     * before its first (this app is outside its own VPN, so that is the home
     * network). Worker thread.
     */
    private fun homeNetwork(): android.net.LinkProperties? =
        networkLp ?: getSystemService(ConnectivityManager::class.java).let { cm -> cm.activeNetwork?.let { cm.getLinkProperties(it) } }

    /**
     * The normal network's DNS servers or IPv6 changed. The VPN interface
     * doesn't depend on them, so the direct exit is updated in place
     * (Router.setDirect), never by rebuilding the interface: a rebuild would
     * cut every app's connections. Only when the exit has to start or stop
     * (it failed before, or fails now) are the routes rebuilt, so those apps
     * join or leave the VPN. Worker thread.
     */
    private fun updateDirect(lp: android.net.LinkProperties) {
        val r = router ?: return
        if (!directUp) {
            // Not running: it couldn't start before. Try again with the new details.
            if (Blocking.filteredHomeApps(this).isNotEmpty()) updateRouting()
            return
        }
        try {
            r.setDirect(dnsServers(lp), hasIpv6(lp))
            directKey = directKeyOf(lp)
        } catch (e: Exception) {
            log("Direct exit couldn't follow the network change (${e.message}).")
            updateRouting() // applyDirect fails too: those apps leave the VPN (fail open)
        }
    }

    /** The normal network's DNS servers in Android's order, as the router reads them. */
    private fun dnsServers(lp: android.net.LinkProperties): String = lp.dnsServers.mapNotNull { it.hostAddress }.joinToString(",")

    /**
     * Whether the normal network has IPv6 internet: an IPv6 default route and
     * an IPv6 address that isn't link-local or unique-local (RFC 4193).
     */
    private fun hasIpv6(lp: android.net.LinkProperties): Boolean =
        lp.routes.any { it.isDefaultRoute && it.destination.address is java.net.Inet6Address } &&
            lp.linkAddresses.any {
                val a = it.address
                a is java.net.Inet6Address && !a.isLinkLocalAddress && (a.address[0].toInt() and 0xfe) != 0xfc
            }

    /** What the direct exit depends on; a change means update it. */
    private fun directKeyOf(lp: android.net.LinkProperties): String = dnsServers(lp) + "|" + hasIpv6(lp)

    /** Whether the direct exit runs. Worker thread. */
    private var directUp = false

    /**
     * directKeyOf the network the direct exit was set up for; "" when there
     * was none yet; null when unused. Worker thread.
     */
    private var directKey: String? = null

    /** The home network's latest LinkProperties from the network callback; null before the first. */
    @Volatile private var networkLp: android.net.LinkProperties? = null

    /**
     * "Local network access" (LocalNetwork.kt): when on, the home subnet, link-local
     * and multicast bypass the VPN so routed apps can cast and discover LAN
     * devices; the home DNS servers and gateways stay inside it. Returns the
     * [localKeyOf] it used, for [localKey] once the interface is made. Worker
     * thread.
     */
    private fun applyLocalDevices(builder: Builder): String? {
        val lp = homeNetwork()
        val key = localKeyOf(lp) ?: return null
        val res = if (Build.VERSION.SDK_INT >= 33) {
            LocalNetwork.apply(builder, lp, listOf(Tvroute.HostIPv4, Tvroute.DNSIPv4, Tvroute.HostIPv6))
        } else {
            null
        }
        if (res == null) {
            log("Local network access: home network details unavailable; local traffic stays in the VPN this time.")
        } else {
            log("Local network access: direct ${res.excluded.joinToString()}; kept in VPN ${res.pinned.joinToString()}")
        }
        return key
    }

    /** What the local-device routes for [lp] depend on: null when they are off, "" when there is no network yet. */
    private fun localKeyOf(lp: android.net.LinkProperties?): String? = when {
        Build.VERSION.SDK_INT < 33 || !LocalNetwork.enabled(this) -> null
        lp == null -> ""
        else -> LocalNetwork.key(lp)
    }

    /**
     * Whether the VPN interface's local-device routes are for another network,
     * or the switch has changed since. Worker thread.
     */
    private fun localRoutesOutdated(): Boolean = localKey != localKeyOf(homeNetwork())

    /** [localKeyOf] the network the VPN interface was made for. Worker thread. */
    private var localKey: String? = null

    private fun countriesOf(r: Router): Set<String> = r.countries().split(',').filter { it.isNotEmpty() }.toSet()

    /**
     * When the TV moves to another network (Wi-Fi reconnects, Ethernet plugged
     * in), move WireGuard's sockets to it, and have apps connect again through
     * proxies. No ConnectivityManager calls are made inside callbacks: their
     * answers can be older or newer than what the callback reports.
     *
     * Not registerDefaultNetworkCallback: to the app that owns a VPN, Android
     * reports that VPN as the default network for as long as it is up, even
     * though the app's own traffic stays outside it. Nothing about the home
     * network would arrive while routing is on.
     */
    private fun watchNetwork(cm: ConnectivityManager) {
        var current: Network? = null
        val cb = object : ConnectivityManager.NetworkCallback() {
            // The first report is the network the TV is on; only later
            // different networks are moves.
            override fun onAvailable(network: Network) {
                val previous = current
                current = network
                if (previous != null && previous != network) {
                    log("The TV moved to another network; moving tunnels to it.")
                    runOnWorker {
                        router?.rebind()
                        router?.reconnectProxies()
                    }
                }
            }

            override fun onLinkPropertiesChanged(network: Network, lp: android.net.LinkProperties) {
                if (network != current) return
                networkLp = lp
                runOnWorker { guarded { followNetwork() } }
            }

            override fun onLost(network: Network) {
                if (network == current) log("Network lost; routed apps wait (nothing leaks) until it returns.")
            }
        }
        val home = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val main = android.os.Handler(android.os.Looper.getMainLooper())
        if (Build.VERSION.SDK_INT >= 31) {
            cm.registerBestMatchingNetworkCallback(home, cb, main)
        } else {
            // Reports the best network too, where registerNetworkCallback
            // reports every one. Android always asks for this same network
            // itself, so it brings up nothing new.
            cm.requestNetwork(home, cb, main)
        }
        netCallback = cb
    }

    /** Worker thread only. */
    private var guardConn: ServiceConnection? = null

    /** GuardService restarts routing if this process dies while routing runs. */
    private fun bindGuard() {
        AutoStart.setLive(this, true)
        if (guardConn != null) return
        val c = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {}
            override fun onServiceDisconnected(name: ComponentName?) {}
        }
        try {
            if (bindService(Intent(this, GuardService::class.java), c, BIND_AUTO_CREATE)) {
                guardConn = c
            } else {
                unbindService(c)
                log("Could not start the crash guard; the 15-minute watchdog still restarts routing.")
            }
        } catch (e: Exception) {
            log("Could not start the crash guard (${e.javaClass.simpleName}).")
        }
    }

    /** Clean stop: the marker goes first, so GuardService.onUnbind doesn't restart routing. */
    private fun unbindGuard() {
        AutoStart.setLive(this, false)
        guardConn?.let {
            try {
                unbindService(it)
            } catch (_: Exception) {}
        }
        guardConn = null
    }

    private fun stopRouting() {
        val r = router ?: return
        listTicks.removeCallbacks(listTick)
        listTicks.removeCallbacks(checkTick)
        unbindGuard()
        netCallback?.let {
            try {
                getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it)
            } catch (_: Exception) {}
        }
        netCallback = null
        localKey = null
        directKey = null
        directUp = false
        networkLp = null
        r.stop()
        hold(null)
        retryFailed = false
        changePending = false
        covered = emptyMap()
        router = null
        tunnelStamps.clear()
        RoutingState.stopped(r)
        KeyGate.keys.open(this)
    }

    /**
     * Ends the service unless it was started again meanwhile: that request is
     * next on the worker, or on its way, and needs the service to live and to
     * stay in the foreground. Worker thread.
     */
    private fun stopSelfClean() {
        synchronized(notificationLock) {
            if (!stopSelfResult(startIdNow)) return
            foreground = false
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private fun shutdown() {
        stopRouting()
        // Again: a start that was still running when this was asked for has
        // set it since, and routing would come back by itself.
        AutoStart.setWanted(this, false)
        if (RoutingState.router == null) setPhase(RoutingState.Phase.OFF)
        log("Routing is off. Routed apps now use your normal connection.")
        stopSelfClean()
    }

    /** VpnService reference: close the descriptor and shut down gracefully. */
    override fun onRevoke() {
        RoutingState.routingNotice(getString(R.string.notice_revoked))
        AutoStart.setWanted(this, false) // another VPN took over; don't fight it
        runOnWorker { shutdown() }
    }

    override fun onDestroy() {
        if (repost == ::repostNow) repost = null
        unregisterReceiver(installs)
        synchronized(notificationLock) { foreground = false }
        worker.execute { stopRouting() }
        worker.shutdown()
        super.onDestroy()
    }
}
