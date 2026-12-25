package io.github.legogit007.tvrouter

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.legogit007.tvrouter.ui.AppPrivacy
import io.github.legogit007.tvrouter.ui.BackupAskUi
import io.github.legogit007.tvrouter.ui.BlockedSite
import io.github.legogit007.tvrouter.ui.CountryConfigs
import io.github.legogit007.tvrouter.ui.LiveStats
import io.github.legogit007.tvrouter.ui.PendingUi
import io.github.legogit007.tvrouter.ui.PhoneUi
import io.github.legogit007.tvrouter.ui.PrivacyUi
import io.github.legogit007.tvrouter.ui.RestoreUi
import io.github.legogit007.tvrouter.ui.RoutingPhase
import io.github.legogit007.tvrouter.ui.Speed
import io.github.legogit007.tvrouter.ui.UiApp
import io.github.legogit007.tvrouter.ui.UiConfig
import io.github.legogit007.tvrouter.ui.UiPermission
import io.github.legogit007.tvrouter.ui.UiState
import io.github.legogit007.tvrouter.ui.UpdatePhase
import io.github.legogit007.tvrouter.ui.UpdateUi
import io.github.legogit007.tvrouter.ui.countConfigs
import io.github.legogit007.tvrouter.ui.isProxy
import io.github.legogit007.tvrouter.ui.lastHeard
import kotlin.coroutines.resume
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import org.json.JSONArray
import org.json.JSONObject
import phonesend.Phonesend
import tvroute.Tvroute
import wgprobe.Logger
import wgprobe.Prober
import wgprobe.Wgprobe

/**
 * The main screen's state holder (developer.android.com/topic/architecture/ui-layer/stateholders):
 * it owns [state], [stats] and [log] and every screen action that needs no
 * Activity. It outlives the Activity across configuration changes, so a speed
 * test or a location check in progress, and the log, survive one.
 *
 * [context] is the Application, never an Activity, so nothing here can leak
 * a screen. Actions that must start another screen (system Settings, Android's
 * VPN and permission dialogs, the update confirmation) stay in MainActivity.
 *
 * Threads are as before this class existed: state is written on the main
 * thread, and work that reads the disk, the package manager or the Go
 * library runs on one [SafeExecutor] thread.
 */
class RouterViewModel(private val context: Application) : ViewModel() {

    private val main = Handler(Looper.getMainLooper())

    /**
     * Tasks can't crash the process, which also runs the VPN: see SafeExecutor.
     * Normal priority on purpose: this thread calls into the Go library, and
     * Go runtime threads it starts would inherit a lowered (background) nice
     * value, then carry routed packets at that priority too.
     */
    private val worker = SafeExecutor { e -> append("Unexpected error: ${e.javaClass.simpleName}: ${e.message}") }
    private val store = ConfigStore(context)
    private val routes = RouteStore(context)
    private val catalog = AppCatalog(context)

    private val _state = MutableStateFlow(UiState())

    /** Everything the screen shows, except the fast-changing parts below. */
    val state: StateFlow<UiState> = _state.asStateFlow()

    /**
     * The status tick's counters and the log, apart from UiState: both change
     * every few seconds while routing runs, and only the rows that show them
     * read them (RouterScreen's LiveStats).
     */
    private val _stats = MutableStateFlow(LiveStats())
    val stats: StateFlow<LiveStats> = _stats.asStateFlow()
    private val _log = MutableStateFlow(emptyList<String>())
    val log: StateFlow<List<String>> = _log.asStateFlow()

    /** Main thread only. */
    private val logLines = ArrayDeque<String>()

    /**
     * For checks that run the countries' tunnels themselves, with routing off.
     * Apart from [worker]: they take up to half a minute per country, and the
     * Routing switch and everything else must not wait for them.
     */
    private val probeWorker = SafeExecutor { e -> append("Unexpected error: ${e.javaClass.simpleName}: ${e.message}") }

    /** One check's tunnels. Stopping it is final, so none of them can start once routing may. */
    private class Probe(val prober: Prober) : KeyGate.Check {
        @Volatile var stopped = false
            private set

        override fun stop() {
            stopped = true
            prober.stopAll()
        }
    }

    /** Checks that run or wait their turn. */
    private val probes = java.util.concurrent.CopyOnWriteArraySet<Probe>()

    /**
     * Runs [block] on [probeWorker] and closes its tunnels after it. While
     * routing has the keys, [block] runs with the probe already stopped.
     */
    private fun probe(block: (Probe) -> Unit) {
        val p = Probe(
            Wgprobe.newProber(object : Logger {
                // Called from Go; gobind: an exception crossing the boundary exits the program.
                override fun log(line: String) {
                    try {
                        append(line)
                    } catch (_: Throwable) {}
                }
            })
        )
        probes.add(p)
        probeWorker.execute {
            try {
                if (!KeyGate.keys.enter(p)) p.stop()
                block(p)
            } finally {
                p.stop()
                KeyGate.keys.leave(p)
                probes.remove(p)
            }
        }
    }

    /** Routing runs or is about to: its tunnels use the keys a check would. */
    private val routingBusy: Boolean get() = RoutingState.router != null || RoutingState.phase != RoutingState.Phase.OFF

    /** Updater progress. The install confirmation itself is MainActivity's. */
    private val updateListener: () -> Unit = {
        main.post { _state.update { it.copy(update = updateUi(it.update)) } }
    }

    /** "Check daily" was toggled on this screen, so state holds the newest value. Main thread. */
    private var dailyTouched = false

    /**
     * Debug builds only: the screen shows routing as on and gets made-up
     * counters every 2 s, so recomposition can be measured on the `-Pe2e`
     * copy, which can't take over the VPN while Always-on is set to TV Router.
     * See MainActivity.EXTRA_DEMO_STATS.
     */
    private var demoStats = false
    private var demoTick = 0L

    /** Previous counter sample, to turn byte totals into speeds. Worker thread only. */
    private class Sample(
        val router: Any,
        val atMs: Long,
        val apps: Map<Int, Pair<Long, Long>>,
        val countries: Map<String, Pair<Long, Long>>
    )
    private var lastSample: Sample? = null

    /** uid → package of routed apps, for the speed display. Worker thread only. */
    @Volatile private var uidToPkg: Map<Int, String> = emptyMap()

    /** Strict-mode inputs last applied, to restart routing only when they change. */
    private var lastStrictKey: String? = null

    // ---- Send from phone (docs/send-from-phone.md). Main thread only. ----
    private var phoneImport: PhoneImport? = null

    /** Holds the plaintext config until the user answers; never put in UiState. */
    private var pendingConfig: PendingConfig? = null

    /** Holds the decrypted backup until the user answers; never put in UiState. */
    private var pendingRestore: PendingRestore? = null

    init {
        // Routing's log lines only go to the log; they don't rebuild the whole
        // screen. Real state changes arrive through RoutingState.changes.
        // Collected on the main thread until the ViewModel is cleared.
        viewModelScope.launch { RoutingState.log.collect { append(it) } }
        viewModelScope.launch { RoutingState.changes.collect { refresh() } }
        viewModelScope.launch { RoutingState.solved.collect(::takeAway) }
        Updater.listeners.add(updateListener)
        worker.execute {
            val wiped = store.wipeLegacyPlaintext()
            if (wiped > 0) append("Deleted $wiped plaintext config file(s) left by an old version.")
        }
    }

    override fun onCleared() {
        stopPhoneImport()
        Updater.listeners.remove(updateListener)
        worker.execute { probes.forEach { it.stop() } }
        worker.shutdown()
        probeWorker.shutdown()
    }

    /** Debug builds only: see [demoStats]. Main thread. */
    fun showDemoStats() {
        if (BuildConfig.DEBUG) demoStats = true
    }

    /**
     * Shows routing's problems. Runs until cancelled: MainActivity calls it
     * only while the screen is in front, so one that is solved before anybody
     * looks is never shown. Main thread.
     */
    suspend fun showNotices() = RoutingState.notices.collect { line -> _state.update { it.copy(notice = line) } }

    /** Takes [line], which may stand among others, off the screen. */
    private fun takeAway(line: String) = _state.update { it.copy(notice = it.notice?.replace(line, "")?.trim()?.ifEmpty { null }) }

    /**
     * While the screen is in front and routing runs, speeds and handshake
     * ages stay current. Only the router's counters are read here; the app
     * list is rebuilt by [refresh] on real changes. Runs until cancelled:
     * MainActivity calls it from repeatOnLifecycle(RESUMED), so it stops
     * whenever the screen leaves the front. Main thread.
     */
    suspend fun tickWhileShown() {
        while (true) {
            delay(STATUS_EVERY_MS)
            if (demoStats) {
                demoStatus()
            } else if (RoutingState.router != null) {
                refreshStatus()
            }
        }
    }

    /** Rebuilds the state off the main thread (package queries, cached icons, router status). */
    fun refresh() {
        if (worker.isShutdown) return
        worker.execute {
            val ctx = context
            val all = catalog.launchable()
            val byPkg = all.associateBy { it.pkg }
            val routeMap = routes.read()
            val blocked = RoutingState.blocked.toSet()
            val added = routes.added().mapNotNull { byPkg[it] } // hides uninstalled apps
            val blockedPrivacy = RoutingState.blockedPrivacy.toSet()
            val filteredHome = RoutingState.filteredHome.toSet()
            val apps = added.map {
                val routed = routeMap.containsKey(it.pkg)
                UiApp(
                    it.pkg,
                    it.label,
                    it.icon,
                    routeMap[it.pkg],
                    it.pkg in blocked,
                    it.pkg in blockedPrivacy,
                    blockLevel = (if (routed) Blocking.level(ctx, it.pkg) else Blocking.homeLevel(ctx, it.pkg)).code,
                    pausedUntil = Blocking.pausedUntil(ctx, it.pkg),
                    filteredHome = !routed && it.pkg in filteredHome
                )
            }
            // Every app in the VPN has router counters: routed ones and
            // filtered ones on the normal connection.
            uidToPkg = added.filter { routeMap.containsKey(it.pkg) || it.pkg in filteredHome }.associate { it.uid to it.pkg }
            val privacy = buildPrivacy(added.filter { routeMap.containsKey(it.pkg) }, routeMap)
            // Strict mode: if it is on and a routed app's access changed (for
            // example you removed its location permission in Settings), apply
            // it now rather than at the next route change.
            val strictKey = if (privacy.strict) privacy.apps.joinToString { "${it.pkg}:${it.location || it.nearby}" } else ""
            if (lastStrictKey != null && strictKey != lastStrictKey && RoutingState.router != null) {
                main.post { sendToService(RouterVpnService.ACTION_RESTART) }
            }
            lastStrictKey = strictKey
            val showAll = catalog.showAll()
            val candidates = catalog.eligible(all, showAll).filter { c -> added.none { it.pkg == c.pkg } }
                .map { UiApp(it.pkg, it.label, it.icon, null, false) }
            val r = RoutingState.router
            val tunnels = mutableMapOf<String, Long>()
            if (r != null) {
                try {
                    val rows = JSONObject(r.statusJSON()).optJSONArray("tunnels") ?: JSONArray()
                    for (i in 0 until rows.length()) {
                        val t = rows.getJSONObject(i)
                        tunnels[t.getString("country")] = t.getLong("handshakeAgeSec")
                    }
                } catch (_: Exception) {}
            }
            val countries = store.countries()
            val spares = countries.associateWith { store.spareCount(it) }.filterValues { it > 0 }
            val stored = countries.associateWith { store.configs(it) }
            val configs = stored.mapValues { (_, c) -> countConfigs(c.list.map { it.kind to it.psk }) }
            val psk = configs.mapValues { (_, c) -> c.withPsk to c.keyed }
            val proxies = configs.filterValues { it.proxies > 0 }
            // The demo's first country has a spare, so it has two configs.
            val demoPsk = DEMO_COUNTRIES.mapIndexed { i, cc -> cc to (if (i == 0) 2 else 1).let { it to it } }.toMap()
            val phase = when (RoutingState.phase) {
                RoutingState.Phase.OFF -> RoutingPhase.OFF
                RoutingState.Phase.STARTING -> RoutingPhase.STARTING
                RoutingState.Phase.ON -> RoutingPhase.ON
                RoutingState.Phase.UPDATING -> RoutingPhase.UPDATING
            }
            val lists = Blocking.listsInfo(ctx)
            val permissions = Permissions.declared(ctx).map {
                UiPermission(it.name, it.granted, it.asksUser, it.onThisAndroid)
            }
            val vpnAllowed = Permissions.vpnAllowed(ctx)
            val sites = Blocking.sites(ctx)
            val updateBase = UpdateUi(
                supported = Updater.supported(ctx),
                current = BuildConfig.VERSION_NAME,
                fromFDroid = Updater.fromFDroid(ctx),
                daily = Updater.dailyEnabled(ctx),
                canInstall = Updater.canInstall(ctx),
                checkedAt = Updater.lastChecked(ctx)
            )
            // Read here, not on the main thread: the first read of a settings file loads it.
            val blockingOn = Blocking.enabled(ctx)
            val adJumpOn = AdJump.enabled(ctx)
            val finderOn = Blocking.finderEnabled(ctx)
            val locationOn = LocationCheck.enabled(ctx)
            val exitLogOn = LocationCheck.exitLogEnabled(ctx)
            val keySet = LocationCheck.proxycheckKey(ctx).isNotEmpty()
            val autoListsOn = Blocking.autoUpdateEnabled(ctx)
            val listsChecked = Blocking.autoUpdateChecked(ctx)
            main.post {
                _state.update { s ->
                    s.copy(
                        routingOn = r != null || demoStats, phase = if (demoStats) RoutingPhase.ON else phase,
                        countries = if (demoStats && countries.isEmpty()) DEMO_COUNTRIES else countries,
                        apps = apps, candidates = candidates, showAllApps = showAll,
                        blockingOn = blockingOn,
                        lists = lists,
                        adJumpOn = adJumpOn, adJumpAccess = AdJump.hasAccess(ctx),
                        finderOn = finderOn,
                        locationOn = locationOn, exitLogOn = exitLogOn,
                        proxycheckKeySet = keySet,
                        autoListsOn = autoListsOn, listsChecked = listsChecked,
                        listsChecking = Blocking.checking, listsResult = Blocking.checkResult,
                        loaded = true,
                        localDevices = LocalNetwork.enabled(ctx), localDevicesSupported = LocalNetwork.supported,
                        permissions = permissions, vpnAllowed = vpnAllowed,
                        privacy = privacy,
                        allowed = sites.allowed, blockedSites = sites.blocked,
                        configs = if (demoStats && countries.isEmpty()) DEMO_CONFIGS else stored,
                        // The demo puts its first country on spare 1, so it needs one to show.
                        spares = if (demoStats && countries.isEmpty()) DEMO_COUNTRIES.take(1).associateWith { 1 } else spares,
                        psk = if (demoStats && countries.isEmpty()) demoPsk else psk,
                        proxies = proxies,
                        // "Check daily" as the screen has it: a toggle made while this
                        // refresh ran is newer than what it read.
                        update = updateUi(updateBase.copy(daily = s.update.daily.takeIf { dailyTouched } ?: updateBase.daily))
                    )
                }
                _stats.update { it.copy(tunnels = tunnels, adJumped = AdJump.jumped.get(), finderCount = r?.candidateCount() ?: 0L) }
            }
            if (r != null) {
                refreshStatus()
            } else if (!demoStats) {
                main.post {
                    _stats.update {
                        it.copy(
                            appSpeeds = emptyMap(),
                            countrySpeeds = emptyMap(),
                            blockedByPkg = emptyMap(),
                            recentBlocked = emptyMap(),
                            notResponding = emptyList(),
                            dnsNotResponding = emptyList(),
                            onSpare = emptyMap()
                        )
                    }
                }
            }
        }
    }

    /** Privacy check: what this TV and each routed app expose. Worker thread. */
    private fun buildPrivacy(routed: List<TvApp>, routeMap: Map<String, String>): PrivacyUi {
        val (tz, tzRegion) = Privacy.timeZone()
        return PrivacyUi(
            locationOn = Privacy.locationOn(context),
            timeZone = tz,
            tzRegion = tzRegion,
            deviceLanguage = java.util.Locale.getDefault().displayName,
            apps = routed.map { app ->
                val cc = routeMap.getValue(app.pkg)
                val access = Privacy.access(context, app.pkg)
                AppPrivacy(
                    pkg = app.pkg,
                    label = app.label,
                    country = cc,
                    location = Privacy.Access.LOCATION in access,
                    nearby = Privacy.Access.NEARBY in access,
                    suggestedLanguage = Privacy.suggestedLanguage(cc).displayName
                )
            },
            strict = Privacy.strict(context)
        )
    }

    /**
     * Reads the router's counters and turns them into speeds (per app and per
     * country) and the privacy check's network counters. Counters come from TV
     * Router's own engine: Android returns UNSUPPORTED for other apps'
     * TrafficStats since Android 7.
     */
    private fun refreshStatus() {
        if (worker.isShutdown) return
        worker.execute {
            val r = RoutingState.router ?: return@execute
            val now = android.os.SystemClock.elapsedRealtime()
            val s = try {
                JSONObject(r.statusJSON())
            } catch (_: Exception) {
                return@execute
            }
            val tunnels = mutableMapOf<String, Long>()
            val notResponding = mutableListOf<String>()
            val dnsNotResponding = mutableListOf<String>()
            val onSpare = mutableMapOf<String, Int>()
            val cBytes = mutableMapOf<String, Pair<Long, Long>>()
            var dns = 0L
            val noIpv6 = mutableListOf<String>()
            val rows = s.optJSONArray("tunnels") ?: JSONArray()
            for (i in 0 until rows.length()) {
                val t = rows.getJSONObject(i)
                val cc = t.getString("country")
                if (!t.optBoolean("ipv6", true)) noIpv6 += cc
                tunnels[cc] = t.getLong("handshakeAgeSec")
                if (t.optBoolean("notResponding")) {
                    notResponding += cc
                    if (t.optBoolean("dnsNotResponding")) dnsNotResponding += cc
                }
                t.optInt("config", 1).let { if (it > 1) onSpare[cc] = it }
                cBytes[cc] = t.optLong("rxBytes") to t.optLong("txBytes")
                dns += t.optLong("dnsFlows")
            }
            val aBytes = mutableMapOf<Int, Pair<Long, Long>>()
            val apps = s.optJSONArray("apps") ?: JSONArray()
            for (i in 0 until apps.length()) {
                val a = apps.getJSONObject(i)
                aBytes[a.getInt("uid")] = a.optLong("rxBytes") to a.optLong("txBytes")
            }
            // A new router (restart) starts its counters at zero: no speed until two samples exist.
            val prev = lastSample?.takeIf { it.router === r }
            val secs = prev?.let { (now - it.atMs) / 1000.0 } ?: 0.0
            fun speed(cur: Pair<Long, Long>, old: Pair<Long, Long>?): Speed {
                if (old == null || secs <= 0) return Speed(0, 0, cur.first, cur.second)
                val down = ((cur.first - old.first).coerceAtLeast(0) * 8 / secs).toLong()
                val up = ((cur.second - old.second).coerceAtLeast(0) * 8 / secs).toLong()
                return Speed(down, up, cur.first, cur.second)
            }
            val byPkg = uidToPkg
            val appSpeeds = aBytes.mapNotNull { (uid, cur) ->
                byPkg[uid]?.let { it to speed(cur, prev?.apps?.get(uid)) }
            }.toMap()
            val countrySpeeds = cBytes.mapValues { (cc, cur) -> speed(cur, prev?.countries?.get(cc)) }
            lastSample = Sample(r, now, aBytes, cBytes)
            val blocked = mutableMapOf<String, Long>()
            try {
                val b = JSONObject(r.blockStatusJSON()).optJSONArray("apps") ?: JSONArray()
                for (i in 0 until b.length()) {
                    val a = b.getJSONObject(i)
                    val pkg = byPkg[a.getInt("uid")] ?: continue
                    // HTTPS/SVCB answers are a privacy measure, not a blocked ad or tracker.
                    blocked[pkg] = a.optLong("dns") + a.optLong("cname") + a.optLong("sni") +
                        a.optLong("quic") + a.optLong("bypass") + a.optLong("stitch")
                }
            } catch (_: Exception) {}
            // Names blocked recently per app, so one can be allowed (blockedrecent.go).
            val recent = mutableMapOf<String, List<BlockedSite>>()
            for ((uid, pkg) in byPkg) {
                try {
                    val a = JSONArray(r.recentBlockedJSON(uid.toLong()))
                    if (a.length() == 0) continue
                    recent[pkg] = (0 until a.length()).map { i ->
                        a.getJSONObject(i).let { BlockedSite(it.getString("name"), it.optLong("count")) }
                    }
                } catch (_: Exception) {}
            }
            val dot = s.optLong("dotRefused")
            val dropped = s.optLong("unroutedPackets")
            // A binder call to the system: made here, not on the main thread.
            val access = AdJump.hasAccess(context)
            main.post {
                _stats.update {
                    it.copy(
                        tunnels = tunnels,
                        notResponding = notResponding.sorted(),
                        dnsNotResponding = dnsNotResponding.sorted(),
                        onSpare = onSpare,
                        appSpeeds = appSpeeds,
                        countrySpeeds = countrySpeeds,
                        blockedByPkg = blocked,
                        recentBlocked = recent,
                        adJumped = AdJump.jumped.get(),
                        finderCount = r.candidateCount(),
                        dnsLookups = dns, dotRefused = dot, dropped = dropped, noIpv6 = noIpv6.sorted()
                    )
                }
                // Notification access is checked every tick (a grant shows within
                // seconds) but seldom changes, so it stays in UiState, written
                // only when it does.
                if (access != _state.value.adJumpAccess) _state.update { it.copy(adJumpAccess = access) }
            }
        }
    }

    /** Debug only (demoStats): counters that change every tick like real ones, and a log line. Main thread. */
    private fun demoStatus() {
        val n = ++demoTick
        val state = _state.value
        val pkgs = state.apps.filter { it.country != null || it.filteredHome }.map { it.pkg }
        fun speed(k: Int) = Speed(1_000_000L * k + (n % 5) * 300_000, 40_000L * k, n * 700_000L * k, n * 20_000L * k)
        _stats.value = LiveStats(
            tunnels = state.countries.associateWith { (n * 2) % 120 },
            notResponding = if (n % 6 < 3) state.countries.take(1) else emptyList(),
            // Only a country that has a spare can run on one (config 2 = spare 1).
            onSpare = if (n % 6 >= 3) state.countries.take(1).filter { (state.spares[it] ?: 0) > 0 }.associateWith { 2 } else emptyMap(),
            appSpeeds = pkgs.withIndex().associate { (i, p) -> p to speed(i + 1) },
            countrySpeeds = state.countries.withIndex().associate { (i, c) -> c to speed(i + 1) },
            blockedByPkg = pkgs.associateWith { n },
            recentBlocked = pkgs.associateWith { p ->
                (0..(n % 4).toInt()).map { i -> BlockedSite("t$i.tracker-${p.length}.example", n - i) }
            },
            adJumped = n / 5,
            finderCount = n / 3,
            dnsLookups = n * 4, dotRefused = n / 4, dropped = n / 2, noIpv6 = listOf("GB")
        )
        append("Demo tick $n")
    }

    /**
     * [base] (what refresh() read from Android and the preferences) with the
     * updater's live status on top. Main thread.
     */
    private fun updateUi(base: UpdateUi): UpdateUi {
        val s = Updater.status
        val r = s.available
        return base.copy(
            phase = when (s.phase) {
                Updater.Phase.IDLE -> UpdatePhase.IDLE
                Updater.Phase.CHECKING -> UpdatePhase.CHECKING
                Updater.Phase.DOWNLOADING -> UpdatePhase.DOWNLOADING
                Updater.Phase.VERIFYING -> UpdatePhase.VERIFYING
                Updater.Phase.INSTALLING -> UpdatePhase.INSTALLING
            },
            available = r?.version,
            sizeBytes = r?.apkSize ?: 0L,
            notes = r?.notes.orEmpty(),
            upToDate = s.upToDate,
            progress = s.progress,
            error = s.error,
            installFailed = s.installFailed,
            checkedAt = if (s.phase == Updater.Phase.IDLE) Updater.lastChecked(context) else base.checkedAt
        )
    }

    // ---- Screen actions (ui/UiState.kt UiActions); main thread. ----

    fun dismissNotice() {
        _state.update { it.copy(notice = null) }
    }

    /** What the Routing switch should do now. */
    enum class RoutingSwitch { IGNORE, STOPPED, START }

    /**
     * The Routing switch was pressed. Stops routing if it runs. Otherwise
     * checks there is something to route and returns [RoutingSwitch.START]
     * when MainActivity should ask Android for the VPN (and, once, for
     * notifications) and start; a problem is shown as a notice instead.
     */
    suspend fun toggleRouting(): RoutingSwitch {
        dismissNotice()
        // Starting or reconnecting is shown on the Routing row; a second
        // press meanwhile would only queue a contradictory command.
        val phase = _state.value.phase
        if (phase == RoutingPhase.STARTING || phase == RoutingPhase.UPDATING) return RoutingSwitch.IGNORE
        if (RoutingState.router != null) {
            // Always stops, also with Always-on VPN set: Google TV has no VPN
            // settings screen (ACTION_VPN_SETTINGS resolves to nothing on the
            // Streamer), so the VPN guide's "send the user to Settings" would
            // leave no way to stop. Android doesn't restart an always-on VPN
            // that stopped itself, and RouterVpnService ignores the next
            // always-on start while routing is off.
            sendToService(RouterVpnService.ACTION_STOP)
            return RoutingSwitch.STOPPED
        }
        // Only ask for the VPN permission when there is something
        // to route; otherwise say what's missing (NN/g 5, error prevention).
        val problem = onWorker {
            val installed = catalog.launchable().map { it.pkg }.toSet()
            val routed = routes.read().filterKeys { it in installed }
            val countries = store.countries().toSet()
            // Filtered apps on the normal connection need routing on but no country.
            val filtering = Blocking.filteredHomeApps(context).any { it in installed }
            when {
                filtering -> null
                countries.isEmpty() -> context.getString(R.string.notice_need_country)
                routed.isEmpty() -> context.getString(R.string.notice_no_app_country)
                routed.values.none { it in countries } -> context.getString(R.string.notice_routes_without_config)
                else -> null
            }
        }
        if (problem != null) {
            notice(problem)
            return RoutingSwitch.IGNORE
        }
        return RoutingSwitch.START
    }

    /**
     * Runs [block] on the worker thread and returns its result on the
     * caller's thread. A task the worker drops (shut down, or an exception,
     * which SafeExecutor reports to the log) returns null.
     */
    private suspend fun <T> onWorker(block: () -> T?): T? = suspendCancellableCoroutine { cont ->
        try {
            worker.execute {
                var result: T? = null
                try {
                    result = block()
                } finally {
                    // Resumed on the main thread, where the caller was. An
                    // exception still resumes (with null) before SafeExecutor
                    // logs it.
                    main.post { if (cont.isActive) cont.resume(result) }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            cont.resume(null)
        }
    }

    /** Android allowed the VPN (or already had): start routing. */
    fun startRouting() {
        sendToService(RouterVpnService.ACTION_START)
    }

    fun setCountry(pkg: String, country: String?) {
        dismissNotice()
        worker.execute {
            routes.set(pkg, country)
            main.post {
                // VPN guide: allowed lists only change with a new connection.
                // The Routing row shows "Reconnecting…" until the service
                // reports it is done.
                if (RoutingState.router != null) sendToService(RouterVpnService.ACTION_RESTART)
                refresh()
            }
        }
    }

    fun addApp(pkg: String) {
        dismissNotice()
        worker.execute {
            routes.add(pkg)
            main.post { refresh() }
        }
    }

    fun toggleShowAllApps() {
        dismissNotice()
        val on = !_state.value.showAllApps
        _state.update { it.copy(showAllApps = on) }
        worker.execute {
            catalog.setShowAll(on)
            main.post { refresh() }
        }
    }

    fun removeApp(pkg: String) {
        dismissNotice()
        worker.execute {
            val wasInVpn = routes.read().containsKey(pkg) || pkg in Blocking.filteredHomeApps(context)
            routes.remove(pkg)
            main.post {
                if (wasInVpn && RoutingState.router != null) sendToService(RouterVpnService.ACTION_RESTART)
                refresh()
            }
        }
    }

    fun toggleBlocking() {
        dismissNotice()
        val on = !_state.value.blockingOn
        _state.update { it.copy(blockingOn = on) }
        worker.execute {
            Blocking.setEnabled(context, on)
            keep { it.copy(blockingOn = on) }
            val r = RoutingState.router ?: return@execute
            if (!Blocking.apply(context, r)) main.post { notice(context.getString(R.string.notice_blocking_failed)) }
            append(if (on) "Ad blocking turned on." else "Ad blocking turned off.")
            // Filtered apps on the normal connection join or leave the VPN
            // with the switch (VPN guide: allowed lists change only with a
            // new interface).
            val wanted = Blocking.filteredHomeApps(context).filter(::isInstalled).toSet()
            if (wanted != RoutingState.filteredHome.toSet()) main.post { sendToService(RouterVpnService.ACTION_RESTART) }
        }
    }

    fun toggleLocalDevices() {
        dismissNotice()
        if (!LocalNetwork.supported) {
            notice(context.getString(R.string.local_devices_unsupported))
            return
        }
        val on = !_state.value.localDevices
        LocalNetwork.setEnabled(context, on)
        _state.update { it.copy(localDevices = on) }
        append(if (on) "Local network access turned on." else "Local network access turned off.")
        // Routes are part of the VPN interface: rebuild it (no gap, see RouterVpnService).
        if (RoutingState.router != null) sendToService(RouterVpnService.ACTION_RESTART)
    }

    fun setBlockLevel(pkg: String, level: Int) {
        dismissNotice()
        val lvl = Blocking.Level.entries.firstOrNull { it.code == level } ?: return
        worker.execute {
            val routed = routes.read().containsKey(pkg)
            if (routed) {
                Blocking.setLevel(context, pkg, lvl)
            } else {
                Blocking.setHomeLevel(context, pkg, lvl)
            }
            RoutingState.router?.let { Blocking.applyLevels(context, it) }
            append("Blocking for $pkg set to ${lvl.name.lowercase()}${if (routed) "" else " (normal connection)"}.")
            // On the normal connection, Off means outside the VPN: moving
            // between Off and a level rebuilds the VPN interface (no gap).
            val joinsOrLeaves = !routed && (pkg in RoutingState.filteredHome) != (pkg in Blocking.filteredHomeApps(context))
            main.post {
                if (joinsOrLeaves && RoutingState.router != null) sendToService(RouterVpnService.ACTION_RESTART)
                refresh()
            }
        }
    }

    /**
     * Allows [name] for every app, or leaves it to the lists again (Blocking.setSite).
     * Takes effect in the router at once, with no reconnect.
     */
    fun setAllowed(name: String, allow: Boolean) {
        dismissNotice()
        setSite(name, if (allow) true else null, if (allow) "Allowed $name for every app." else "$name is no longer allowed.")
    }

    /** Blocks [name] for every app with blocking on, or leaves it to the lists again. */
    fun setBlocked(name: String, block: Boolean) {
        dismissNotice()
        setSite(name, if (block) false else null, if (block) "Blocked $name for every app." else "$name is no longer blocked by you.")
    }

    private fun setSite(name: String, allow: Boolean?, done: String) {
        worker.execute {
            try {
                val sites = Blocking.setSite(context, name, allow)
                append(done)
                main.post { _state.update { it.copy(allowed = sites.allowed, blockedSites = sites.blocked) } }
            } catch (e: Exception) {
                main.post { notice(context.getString(R.string.sites_failed, e.message ?: e.javaClass.simpleName)) }
            }
        }
    }

    fun addBlockedSite(open: Boolean) {
        dismissNotice()
        _state.update { it.copy(addingSite = open, siteError = null) }
    }

    fun blockSite(text: String) {
        val name = Tvroute.siteName(text)
        if (name.isEmpty()) {
            _state.update { it.copy(siteError = context.getString(R.string.block_site_invalid)) }
            return
        }
        addBlockedSite(false)
        setBlocked(name, true)
    }

    fun updateLists() {
        dismissNotice()
        Blocking.update(context)
    }

    /** Makes config [index] of [country] the main one; a running tunnel restarts with it. */
    fun makeMain(country: String, index: Int, seen: Long) =
        changeConfigs(country, seen, "config ${index + 1} is the main one now") { store.makeMain(country, index, seen) }

    /** Removes config [index] of [country], or all of them ([index] null). */
    fun removeConfig(country: String, index: Int?, seen: Long) = if (index == null) {
        changeConfigs(country, seen, "removed with all its configs") { store.removeAll(country, seen) }
    } else {
        changeConfigs(country, seen, "config ${index + 1} removed") { store.remove(country, index, seen) }
    }

    /** The last change of configs asked for, by the configs it was made from; null once it failed. Main thread. */
    private var changedFrom: Pair<String, Long>? = null

    private fun changeConfigs(country: String, seen: Long, done: String, change: () -> Unit) {
        // Pressed again before the screen showed the result.
        if (changedFrom == country to seen) return
        changedFrom = country to seen
        dismissNotice()
        worker.execute {
            try {
                change()
                append("[$country] $done.")
                RouterVpnService.applyReimport(context, country)
            } catch (e: Exception) {
                val name = io.github.legogit007.tvrouter.ui.countryName(country)
                main.post {
                    changedFrom = null
                    notice(context.getString(R.string.configs_failed, name, e.message ?: e.javaClass.simpleName))
                }
            }
            // The last test was of the configs as they were.
            main.post { _state.update { it.copy(speedResults = it.speedResults - country) } }
            refresh()
        }
    }

    fun togglePause(pkg: String) {
        dismissNotice()
        worker.execute {
            val paused = Blocking.pausedUntil(context, pkg) > 0
            if (paused) Blocking.resume(context, pkg) else Blocking.pause(context, pkg)
            RoutingState.router?.let { Blocking.applyLevels(context, it) }
            append(if (paused) "Blocking resumed for $pkg." else "Blocking paused for 15 minutes for $pkg.")
            main.post { refresh() }
        }
    }

    /**
     * Turns ad jump on or off. Notification access isn't requested here: the
     * Routing pane offers "Allow notification access" (MainActivity) and the
     * adb step under the switch while access is missing. [refresh] and the
     * status tick pick up a grant.
     */
    fun toggleAdJump() {
        dismissNotice()
        val on = !_state.value.adJumpOn
        worker.execute {
            AdJump.setEnabled(context, on)
            keep { it.copy(adJumpOn = on) }
        }
        _state.update { it.copy(adJumpOn = on, adJumpAccess = AdJump.hasAccess(context)) }
        append(if (on) "Ad jump turned on." else "Ad jump turned off.")
    }

    /** "Find new trackers": keeps unknown host names in memory for review over adb. */
    fun toggleFinder() {
        dismissNotice()
        val on = !_state.value.finderOn
        worker.execute {
            Blocking.setFinderEnabled(context, on)
            keep { it.copy(finderOn = on) }
        }
        _state.update { it.copy(finderOn = on) }
        if (!on) _stats.update { it.copy(finderCount = 0) }
        append(if (on) "Find new trackers turned on." else "Find new trackers turned off; its list was emptied.")
    }

    fun toggleAutoLists() {
        dismissNotice()
        val on = !_state.value.autoListsOn
        worker.execute {
            Blocking.setAutoUpdate(context, on)
            keep { it.copy(autoListsOn = on) }
            // Turning it on checks now; after that, once a day while routing runs.
            if (on && Blocking.enabled(context)) Blocking.update(context)
        }
        _state.update { it.copy(autoListsOn = on) }
        append(if (on) "Automatic list updates turned on: checking now." else "Automatic list updates turned off.")
    }

    fun routingStatus() {
        val r = RoutingState.router
        if (r == null) {
            append("Routing is off.")
            return
        }
        worker.execute {
            val s = JSONObject(r.statusJSON())
            val rows = s.optJSONArray("tunnels") ?: JSONArray()
            for (i in 0 until rows.length()) {
                val t = rows.getJSONObject(i)
                val heard = lastHeard(t.optString("kind"), t.getLong("handshakeAgeSec"))
                val down = when {
                    !t.optBoolean("notResponding") -> ""
                    t.optBoolean("dnsNotResponding") -> " | NOT RESPONDING (DNS server in its link)"
                    else -> " | NOT RESPONDING"
                }
                val cfg = t.optInt("configs", 1).let { n -> if (n > 1) " | config ${t.optInt("config", 1)} of $n" else "" }
                append(
                    "[${t.getString("country")}] $heard$down$cfg | rx ${t.getLong("rxBytes")} B tx ${t.getLong("txBytes")} B" +
                        " | flows ${t.getLong("flows")} (DNS ${t.optLong("dnsFlows")}) | dropped ${t.getLong("dropped")}" +
                        " | sent to tunnel ${t.optLong("pushed")} pkts | back: delivered ${t.optLong("inDelivered")}," +
                        " no flow ${t.optLong("inNoFlow")}, filtered ${t.optLong("inFiltered")}"
                )
            }
            s.optJSONObject("direct")?.let { t ->
                val n = { key: String -> t.optLong(key) }
                val v6 = if (t.optBoolean("ipv6")) "yes" else "no"
                append(
                    "[normal connection, filtered] flows ${n("flows")} (DNS ${n("dnsFlows")}) | dropped ${n("dropped")}" +
                        " | sent ${n("pushed")} pkts | back: delivered ${n("inDelivered")}, no flow ${n("inNoFlow")}," +
                        " filtered ${n("inFiltered")} | refused (home network or limit) ${s.optLong("directRefused")} | IPv6 $v6"
                )
            }
            append(
                "filter: flows refused ${s.optLong("refusedFlows")} | lookups answered locally ${s.optLong("dnsLocal")}" +
                    " | packets held ${s.optLong("filterHeld")}"
            )
            val recent = s.optJSONArray("recentLocal") ?: JSONArray()
            for (i in 0 until recent.length()) append("answered locally: ${recent.getString(i)}")
            try {
                val b = JSONObject(r.blockStatusJSON()).optJSONArray("apps") ?: JSONArray()
                for (i in 0 until b.length()) {
                    val a = b.getJSONObject(i)
                    append(
                        "blocked uid ${a.getInt("uid")}: DNS ${a.optLong("dns")} CNAME ${a.optLong("cname")} SNI ${a.optLong("sni")}" +
                            " QUIC ${a.optLong("quic")} bypass ${a.optLong("bypass")} SVCB ${a.optLong("svcb")}"
                    )
                }
            } catch (_: Exception) {}
            appendExitLog(r)
            append(
                "active flows ${s.optInt("activeFlows")} | unrouted ${s.optLong("unroutedPackets")}" +
                    " | unsupported ${s.optLong("unsupportedPackets")} | encrypted-DNS refused ${s.optLong("dotRefused")}" +
                    " | IPv6 refused ${s.optLong("ipv6Refused")} (no-IPv6 lookups ${s.optLong("aaaaNoData")})"
            )
        }
    }

    /**
     * Exit-IP log (golib/tvroute/exitlog.go), per country: how many distinct
     * IPs the recorded checks saw, then the last few checks. Worker thread.
     */
    private fun appendExitLog(r: tvroute.Router) {
        val rows = try {
            JSONArray(r.exitLogJSON())
        } catch (_: Exception) {
            JSONArray()
        }
        if (rows.length() == 0) {
            append(
                if (LocationCheck.exitLogEnabled(context)) {
                    "exit IP log: no checks yet (the first takes about 15 s, then every 5 min)"
                } else {
                    "exit IP log: off (Countries › Location check)"
                }
            )
            return
        }
        val fmt = java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault())
        val byCountry = linkedMapOf<String, MutableList<JSONObject>>()
        for (i in 0 until rows.length()) {
            val e = rows.getJSONObject(i)
            byCountry.getOrPut(e.optString("country")) { mutableListOf() }.add(e)
        }
        for ((cc, list) in byCountry) {
            val ips = list.mapNotNull { e -> e.optString("ip").ifEmpty { null } }.distinct()
            val fails = list.count { it.optString("err").isNotEmpty() }
            append("[$cc] exit IPs: ${list.size} checks, ${ips.size} distinct (${ips.joinToString()}), $fails failed")
            for (e in list.takeLast(6)) {
                val at = fmt.format(java.util.Date(e.optLong("t") * 1000))
                val what = e.optString("err").ifEmpty {
                    "${e.optString("ip")} · Cloudflare ${e.optString("loc")}/${e.optString("colo")} · ${e.optLong("ms")} ms"
                }
                append("[$cc]   $at $what")
            }
        }
    }

    /** Exit-IP check: brings every stored config up on its own and fetches its exit IP. */
    fun checkExitIps() {
        dismissNotice()
        if (routingBusy) {
            notice(context.getString(R.string.notice_exit_ips_routing_on))
            return
        }
        probe { p ->
            if (store.countries().isEmpty()) append("No countries imported yet.")
            val kinds = mutableMapOf<String, String>()
            for (cc in store.countries()) {
                if (p.stopped) break
                try {
                    val text = store.get(cc)
                    p.prober.addTunnel(cc, text)
                    kinds[cc] = Tvroute.configKind(text)
                } catch (e: Exception) {
                    append("[$cc] ${e.message}")
                }
            }
            val rows = JSONArray(p.prober.probeAll("", 15))
            if (p.stopped) return@probe
            for (i in 0 until rows.length()) {
                val r = rows.getJSONObject(i)
                append(
                    "[${r.getString("name")}] " + if (r.has("error")) {
                        "ERROR ${r.getString("error")}"
                    } else {
                        "exit IP ${r.getString("exitIp")} (${r.getLong("latencyMs")} ms)"
                    }
                )
                // Same check with no DNS (straight to 1.1.1.1): separates a
                // dead tunnel from a config whose DNS server doesn't answer.
                val kind = kinds[r.getString("name")].orEmpty()
                append(
                    "[${r.getString("name")}] without DNS: " +
                        (r.optString("directIp").ifEmpty { "ERROR ${r.optString("directError")}" }) +
                        " | ${lastHeard(kind, r.optLong("handshakeAgeSec", -1))}" +
                        " | rx ${r.optLong("rxBytes")} B tx ${r.optLong("txBytes")} B" +
                        if (isProxy(kind)) "" else " | DNS ${r.optString("dns")} | AllowedIPs ${r.optString("allowedIps")}"
                )
            }
        }
    }

    fun toggleLocationCheck() {
        dismissNotice()
        val on = !_state.value.locationOn
        worker.execute {
            LocationCheck.setEnabled(context, on)
            applyExitLog()
            keep { it.copy(locationOn = on, exitLogOn = it.exitLogOn && on) }
        }
        // Off forgets the results too: nothing of the check is kept.
        _state.update { it.copy(locationOn = on, exitLogOn = it.exitLogOn && on, locations = if (on) it.locations else emptyMap()) }
        append(if (on) "Location check turned on." else "Location check turned off.")
    }

    fun toggleExitLog() {
        dismissNotice()
        val on = !_state.value.exitLogOn
        worker.execute {
            LocationCheck.setExitLog(context, on)
            applyExitLog()
            keep { it.copy(exitLogOn = on && it.locationOn) }
        }
        _state.update { it.copy(exitLogOn = on && it.locationOn) }
        append(if (on) "Exit IP log turned on." else "Exit IP log turned off.")
    }

    /** Worker thread. */
    private fun applyExitLog() {
        try {
            RoutingState.router?.let { LocationCheck.applyExitLog(context, it) }
        } catch (e: Exception) {
            append("Exit IP log not started: ${e.message}")
        }
    }

    /**
     * Location check: through each country's tunnel, asks Cloudflare,
     * country.is, ipapi.is and proxycheck.io where they place its exit IP
     * (golib/internal/geocheck). While routing runs it uses the running
     * tunnels; otherwise it starts each country's tunnel for the check, as
     * Check exit IPs does.
     */
    fun checkLocations() {
        dismissNotice()
        val state = _state.value
        if (!state.locationOn || state.locationChecking) return
        val router = RoutingState.router
        if (router == null && routingBusy) return // starting: its tunnels are ready in a moment
        _state.update { it.copy(locationChecking = true) }
        // The check can take a while, so it never runs on the worker, which
        // must stay free (Stop routing, for one).
        fun check(stopped: () -> Boolean, ask: (String) -> String) {
            val key = LocationCheck.proxycheckKey(context)
            var rows = emptyList<LocationCheck.Row>()
            try {
                rows = LocationCheck.parse(ask(key))
                for (r in rows) {
                    val seen = r.error ?: r.seen.joinToString(", ") { s ->
                        "${s.source} ${s.country ?: s.name ?: "error: ${s.error}"}" +
                            listOfNotNull("VPN".takeIf { s.vpn }, "hosting".takeIf { s.hosting }, s.operator)
                                .let { if (it.isEmpty()) "" else " (${it.joinToString(", ")})" }
                    }
                    append("[${r.country}] location of ${r.ip ?: "?"}: $seen")
                }
            } catch (e: Exception) {
                append("Location check failed: ${e.message}")
            }
            main.post {
                _state.update {
                    it.copy(
                        locationChecking = false,
                        locations = when {
                            !it.locationOn -> emptyMap()

                            stopped() -> it.locations

                            // This run's results only: a country it didn't reach shows none.
                            else -> rows.associateBy { r -> r.country }
                        }
                    )
                }
            }
        }
        if (router != null) {
            Thread({ check({ RoutingState.router !== router }) { key -> router.checkLocations(key) } }, "location-check").start()
            return
        }
        probe { p ->
            var cut = false
            check({ cut }) { key ->
                for (cc in store.countries()) {
                    if (p.stopped) break
                    try {
                        p.prober.addTunnel(cc, store.get(cc))
                    } catch (e: Exception) {
                        append("[$cc] location check: tunnel failed: ${e.message}")
                    }
                }
                try {
                    p.prober.checkLocations(key, 45)
                } finally {
                    cut = p.stopped // read now: every check ends with stop()
                }
            }
        }
    }

    fun editProxycheckKey(open: Boolean) {
        dismissNotice()
        _state.update { it.copy(editingKey = open) }
    }

    fun saveProxycheckKey(key: String) {
        worker.execute {
            try {
                LocationCheck.setProxycheckKey(context, key)
            } catch (e: IllegalArgumentException) {
                main.post { notice(e.message ?: "") }
                return@execute
            }
            main.post { _state.update { it.copy(editingKey = false, proxycheckKeySet = key.isNotBlank()) } }
            append(if (key.isBlank()) "proxycheck.io key removed." else "proxycheck.io key saved.")
        }
    }

    /** A phone session is open or opening. */
    val phoneOpen: Boolean get() = phoneImport != null

    /**
     * Opens "Send from phone" or, with [backup], "Back up with phone".
     * MainActivity has already asked for the local network permission
     * where Android needs it.
     */
    fun startPhoneSession(backup: Boolean) {
        if (phoneImport != null) return
        val ip = PhoneImport.lanIPv4(context)
        if (ip == null) {
            notice(context.getString(R.string.phone_no_lan))
            return
        }
        lateinit var session: PhoneImport
        session = PhoneImport(
            context,
            onPending = { p -> main.post { if (phoneImport === session) showPending(p) } },
            onOpened = { ip -> main.post { if (phoneImport === session) showPhoneConnected(ip) } },
            onStopped = { reason -> main.post { if (phoneImport === session) closePhone(reason) } },
            log = ::append,
            backup = backup,
            onBackupAsk = { a -> main.post { if (phoneImport === session) showBackupAsk(a) } },
            onRestore = { p -> main.post { if (phoneImport === session) showRestore(p) } }
        )
        phoneImport = session
        worker.execute {
            try {
                val s = session.start(ip)
                val qr = PhoneImport.qrBitmap(s.url, 520)
                val expires = System.currentTimeMillis() + PhoneImport.SESSION_SECONDS * 1000L
                main.post {
                    if (phoneImport === session) {
                        _state.update { it.copy(phone = PhoneUi(s.address, qr, expires, backup = session.backup)) }
                    } else {
                        session.stop() // closed while starting
                    }
                }
                append("Phone sending open on your home network for ${PhoneImport.SESSION_SECONDS / 60} minutes.")
            } catch (e: Exception) {
                append("Could not open phone sending: ${e.message}")
                main.post {
                    if (phoneImport === session) phoneImport = null
                    notice(context.getString(R.string.notice_phone_failed, e.message ?: ""))
                }
            }
        }
    }

    private fun updatePhone(change: (PhoneUi) -> PhoneUi) {
        _state.update { s -> s.copy(phone = s.phone?.let(change)) }
    }

    private fun showPhoneConnected(ip: String) {
        updatePhone { it.copy(connectedFrom = ip) }
    }

    private fun showPending(p: PendingConfig) {
        pendingConfig = p
        updatePhone {
            it.copy(pending = PendingUi(p.country, p.endpoints, p.addresses, p.fromIp, p.replaces, p.spares, p.psk, p.kind), message = null)
        }
    }

    private fun showBackupAsk(a: BackupAsk) {
        updatePhone { it.copy(ask = BackupAskUi(a.code, a.fromIp), message = null) }
    }

    private fun showRestore(p: PendingRestore) {
        pendingRestore = p
        updatePhone { it.copy(restore = RestoreUi(p.summary, p.fromIp), message = null) }
    }

    fun answerBackup(allow: Boolean) {
        val session = phoneImport ?: return
        if (_state.value.phone?.ask == null) return
        if (!allow) {
            session.resolve(Phonesend.StateDeclined)
            append("Didn't allow the backup the phone asked for.")
            updatePhone { it.copy(ask = null, message = context.getString(R.string.backup_not_allowed)) }
            return
        }
        updatePhone { it.copy(ask = null, working = true, message = null) }
        worker.execute {
            val msg = try {
                session.sealBackup { Backup.build(context) }
                append("Made an encrypted backup for the phone to save.")
                context.getString(R.string.backup_made)
            } catch (e: Exception) {
                append("Backup failed: ${e.message}")
                context.getString(R.string.backup_failed, e.message ?: "")
            }
            main.post { updatePhone { it.copy(working = false, message = msg) } }
        }
    }

    fun answerRestore(restore: Boolean) {
        val p = pendingRestore ?: return
        val session = phoneImport
        pendingRestore = null
        if (!restore) {
            session?.resolve(Phonesend.StateDeclined)
            append("Didn't restore the backup from the phone.")
            updatePhone { it.copy(restore = null, message = context.getString(R.string.restore_not_done)) }
            return
        }
        updatePhone { it.copy(restore = null, working = true, message = null) }
        worker.execute {
            val msg = try {
                Backup.restore(context, p.json)
                append("Restored a backup from the phone: ${p.summary.countries.keys.joinToString(", ")}.")
                session?.resolve(Phonesend.StateImported, context.getString(R.string.restore_done_phone))
                context.getString(R.string.restore_done)
            } catch (e: Backup.RestoreFailed) {
                append("Restore failed: ${e.message}")
                val m = context.getString(
                    if (e.rolledBack) R.string.restore_failed else R.string.restore_failed_partly,
                    e.message ?: ""
                )
                session?.resolve(Phonesend.StateFailed, m)
                m
            }
            main.post {
                updatePhone { it.copy(working = false, message = msg) }
                dailyTouched = false // show the restored "Check daily"
                refresh()
            }
        }
    }

    private fun closePhone(reason: String) {
        phoneImport = null
        pendingConfig = null
        pendingRestore = null
        if (_state.value.phone != null) append("Phone sending closed. $reason")
        _state.update { it.copy(phone = null) }
    }

    fun stopPhoneImport() {
        val session = phoneImport ?: return
        closePhone("")
        if (worker.isShutdown) session.stop() else worker.execute { session.stop() }
    }

    fun answerPhoneImport(import: Boolean, asSpare: Boolean) {
        val p = pendingConfig ?: return
        val session = phoneImport
        pendingConfig = null
        updatePhone { it.copy(pending = null) }
        if (!import) {
            session?.resolve(Phonesend.StateDeclined)
            append("Didn't import the ${p.country} config from the phone.")
            updatePhone { it.copy(message = context.getString(R.string.phone_not_imported)) }
            return
        }
        worker.execute {
            val msg = try {
                Tvroute.validateConfig(p.text)
                if (asSpare) {
                    store.addSpare(p.country, p.text)
                    append("Added a spare ${p.country} config from the phone and encrypted it (${store.spareCount(p.country)} spare(s)).")
                } else {
                    store.put(p.country, p.text)
                    append("Imported ${p.country} from the phone and encrypted it.")
                }
                // A new key or spare for a country in use: the service restarts
                // that tunnel (ConfigStore.stamp changed) without dropping the VPN.
                RouterVpnService.applyReimport(context, p.country)
                session?.resolve(Phonesend.StateImported)
                context.getString(
                    if (asSpare) R.string.phone_spare_added else R.string.phone_imported,
                    io.github.legogit007.tvrouter.ui.countryName(p.country)
                )
            } catch (e: Exception) {
                append("Import of ${p.country} failed: ${e.message}")
                session?.resolve(Phonesend.StateFailed, e.message ?: "")
                context.getString(R.string.phone_import_failed, e.message ?: "")
            }
            main.post {
                updatePhone { it.copy(message = msg) }
                refresh()
            }
        }
    }

    private fun isInstalled(pkg: String): Boolean = try {
        context.packageManager.getApplicationInfo(pkg, 0)
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    fun clearLog() {
        main.post {
            RoutingState.clearLog()
            logLines.clear()
            _log.value = emptyList()
            // Not notice(): that would write a line to the log just cleared.
            _state.update { it.copy(notice = context.getString(R.string.notice_log_cleared)) }
        }
    }

    fun setStrict(on: Boolean) {
        dismissNotice()
        worker.execute {
            Privacy.setStrict(context, on)
            append(if (on) "Strict mode on: routed apps that can see location are blocked." else "Strict mode off.")
            // refresh() sees the changed strict-mode inputs and restarts
            // routing once if it's running (see lastStrictKey).
            main.post { refresh() }
        }
    }

    /**
     * Speed test: downloads from Cloudflare's speed-test endpoint through each
     * config, spares too, one at a time. Uses the same keys as routing, so
     * routing must be off (a key can't run twice).
     */
    fun testSpeed() {
        dismissNotice()
        val state = _state.value
        if (state.speedTesting) return
        if (routingBusy) {
            notice(context.getString(R.string.notice_speed_routing_on))
            return
        }
        if (state.countries.isEmpty()) {
            notice(context.getString(R.string.notice_need_country))
            return
        }
        _state.update { it.copy(speedTesting = true) }
        probe { p ->
            try {
                for (cc in store.countries()) {
                    // Each result shows as soon as it is there: a country can take half a minute.
                    val shown = StringBuilder()
                    for ((i, conf) in store.load(cc).configs.withIndex()) {
                        val name = if (i == 0) cc else "$cc spare $i"
                        val result = conf.fold({ speedOf(p, name, it) }) {
                            append("[$name] speed test: the config can't be read: ${it.message}")
                            context.getString(R.string.speed_failed)
                        }
                        if (p.stopped) break // cut short: it says nothing about the config
                        if (i == 0) shown.append(result) else shown.append(context.getString(R.string.speed_spare, i, result))
                        val line = shown.toString()
                        main.post { _state.update { it.copy(speedResults = it.speedResults + (cc to line)) } }
                    }
                    if (p.stopped) break
                }
            } catch (e: Exception) {
                append("Speed test failed: ${e.message}")
            }
            main.post { _state.update { it.copy(speedTesting = false) } }
        }
    }

    /** Tests one config, with no other running, and returns what the screen shows. */
    private fun speedOf(p: Probe, name: String, conf: String): String {
        try {
            p.prober.addTunnel(name, conf)
            val row = JSONArray(p.prober.speedTestAll("", 0, SPEED_TIMEOUT_SEC)).getJSONObject(0)
            if (!row.has("error")) {
                // Go leaves a 0 out of the JSON.
                val mbps = row.optDouble("mbps", 0.0)
                val idle = row.optLong("latencyMs")
                val loaded = row.optLong("loadedMs")
                append(
                    "[$name] speed test: %.1f Mbit/s, delay %d ms, %s while downloading".format(
                        mbps,
                        idle,
                        if (loaded >
                            0
                        ) {
                            "$loaded ms"
                        } else {
                            "unknown"
                        }
                    )
                )
                return context.getString(R.string.speed_result, mbps, idle)
            }
            if (!p.stopped) append("[$name] speed test failed: ${row.getString("error")}")
        } catch (e: Exception) {
            if (!p.stopped) append("[$name] speed test: tunnel failed: ${e.message}")
        } finally {
            p.prober.removeTunnel(name)
        }
        return context.getString(R.string.speed_failed)
    }

    fun checkForUpdates() {
        dismissNotice()
        Updater.checkNow(context)
    }

    /** "Install unknown apps" as Android reports it now; it can change in Settings while the pane is open. */
    fun refreshCanInstall(): Boolean {
        val can = Updater.canInstall(context)
        _state.update { it.copy(update = it.update.copy(canInstall = can)) }
        return can
    }

    fun installUpdate() {
        Updater.install(context)
    }

    fun toggleDailyUpdates() {
        dismissNotice()
        val on = !_state.value.update.daily
        dailyTouched = true
        _state.update { it.copy(update = it.update.copy(daily = on)) }
        append(if (on) "Daily update check turned on." else "Daily update check turned off.")
        worker.execute {
            Updater.setDaily(context, on)
            // Turning it on checks now if one is due; after that, once a day.
            if (on) Updater.checkIfDue(context)
        }
    }

    // ---- helpers ----

    /** Shows a message on screen and keeps it in the log. Main thread. */
    fun notice(line: String) {
        append(line)
        _state.update { it.copy(notice = line) }
    }

    /** Adds a line to the in-app log. Any thread. */
    fun append(line: String) {
        main.post {
            logLines.addLast(line)
            while (logLines.size > LOG_LINES) logLines.removeFirst()
            _log.value = logLines.toList()
        }
    }

    /**
     * Shows a switch's new value again once it is saved. A refresh that was
     * already running on the worker read the old value, and its update can
     * reach the screen after the switch moved; this one comes after it.
     */
    private fun keep(change: (UiState) -> UiState) {
        main.post { _state.update(change) }
    }

    private fun sendToService(action: String) {
        val i = Intent(context, RouterVpnService::class.java).setAction(action)
        if (action == RouterVpnService.ACTION_STOP) context.startService(i) else context.startForegroundService(i)
    }

    private companion object {
        const val STATUS_EVERY_MS = 2_000L
        const val SPEED_TIMEOUT_SEC = 15L
        const val LOG_LINES = 200
        val DEMO_COUNTRIES = listOf("NZ", "GB")
        val DEMO_CONFIGS = mapOf(
            "NZ" to CountryConfigs(1, listOf("192.0.2.10:51820", "192.0.2.11:51820").map { UiConfig("wireguard", true, it) }),
            "GB" to CountryConfigs(1, listOf(UiConfig("wireguard", true, "198.51.100.20:51820")))
        )
    }
}
