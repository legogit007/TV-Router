package io.github.legogit007.tvrouter

import android.content.Context
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import tvroute.Router
import tvroute.Tvroute

/**
 * Ad and tracker blocking for routed apps, and for
 * apps on the normal connection that you set to a level other than Off:
 * those join the VPN and leave through the router's direct exit
 * (golib/tvroute/direct.go), so they are filtered but keep your normal
 * connection.
 *
 * The lists ship inside the APK (assets/blocklists, HaGeZi Multi PRO,
 * HaGeZi encrypted-DNS names and IPv4 addresses, GPL-3.0, see
 * assets/blocklists/NOTICE.txt; plus tv-extras.txt, a few hosts seen on the
 * TV that HaGeZi misses, and tv-doh-ips.txt, encrypted-DNS IPv6 addresses), so
 * blocking makes no network call of its own. They are copied to app storage
 * once per app version because the Go router reads files by path.
 * Your allow list is files/blocklists/allow.txt (one domain per line; it
 * also allows its subdomains, for every app). You set it on the
 * TV: an app's pane lists what was blocked for it recently, each with an
 * Allowed switch, and the Routing pane lists what you allowed ([setAllowed]).
 *
 * Signed list updates (golib/internal/listbundle):
 * a bundle signed on a computer (golib/cmd/listsign) arrives over adb
 * (ImportProvider, path "lists"), is checked against the public key in
 * assets/blocklists/update-key.pub and lands in files/blocklists/updated.
 * It can carry HaGeZi's lists and TV Router's own lists; each list has its
 * own "# Version:" and an updated copy is used only while it is newer than
 * the APK's (so a newer APK's lists win over an older update). If updated
 * lists ever fail to load, the built-in lists are used instead.
 *
 * Automatic list downloads (off until you turn them on): HaGeZi's three lists,
 * fetched by the TV itself over HTTPS from jsDelivr (golib listbundle.Sources)
 * at most once a day while routing runs, on the normal connection (the VPN
 * never includes this app). HaGeZi's GitHub repository, which jsDelivr serves,
 * publishes once a day (HaGeZi README, "Update Interval/Official Mirrors").
 * They get the checks a signed update gets, except the signature: HTTPS to
 * jsDelivr stands in for it. Because they're unsigned, a list whose version
 * (its UTC date and time) is more than 36 hours ahead of the TV's clock is
 * refused: a made-up future version would otherwise outrank every later list. TV Router's own lists still come only signed, over
 * adb. Nothing is sent but the requests themselves; jsDelivr sees the TV's
 * address.
 */
object Blocking {
    internal const val FILE = "blocking"
    internal val KEY_ON = booleanPreferencesKey("on")
    internal val KEY_FINDER = booleanPreferencesKey("finder")
    internal val KEY_VERSION = intPreferencesKey("listsVersion")
    internal val KEY_AUTO = booleanPreferencesKey("autoUpdate")
    internal val KEY_AUTO_OK = longPreferencesKey("autoUpdateOk")
    internal val KEY_AUTO_TRY = longPreferencesKey("autoUpdateTry")

    /** Per-app keys: the level while routed, the level on the normal connection, and a pause's end. */
    private const val LEVEL = "level:"
    private const val HOME_LEVEL = "homeLevel:"
    private const val PAUSE = "pause:"
    internal fun levelKey(pkg: String) = intPreferencesKey(LEVEL + pkg)
    internal fun homeLevelKey(pkg: String) = intPreferencesKey(HOME_LEVEL + pkg)
    internal fun pauseKey(pkg: String) = longPreferencesKey(PAUSE + pkg)

    /** A download is due this long after the last good check, retried at most this often. */
    private const val AUTO_EVERY_MS = 24 * 60 * 60 * 1000L
    private const val AUTO_RETRY_MS = 60 * 60 * 1000L

    /** Largest list accepted from a download (golib listbundle.MaxBundle; Pro is ~5 MB). */
    private const val MAX_DOWNLOAD_BYTES = 32L shl 20
    private val HAGEZI = listOf("hagezi-pro.txt", "hagezi-doh.txt", "hagezi-doh-ips.txt")
    private val BLOCK = listOf("hagezi-pro.txt", "tv-extras.txt")
    private val DOH = listOf("hagezi-doh.txt", "hagezi-doh-ips.txt", "tv-doh-ips.txt")

    /** "Trackers and ads" list, only for apps set to [Level.ADS]. */
    private const val ADS = "tv-ad-decision.txt"
    private val ASSETS = BLOCK + DOH + ADS

    private const val PRO = "hagezi-pro.txt"

    /** TV Router's own lists (each versioned with a "# Version:" line). */
    private val OWN = listOf("tv-extras.txt", "tv-doh-ips.txt", ADS)

    /** Optional asset: base64 Ed25519 public key from `listsign keygen`. */
    private const val UPDATE_KEY_ASSET = "blocklists/update-key.pub"

    /** Per-app level; numbers match tvroute.LevelOff/LevelTrackers/LevelAds. */
    enum class Level(val code: Int) { OFF(0), TRACKERS(1), ADS(2) }

    /**
     * Stitched-ad rules (golib/tvroute/stitch.go), used only
     * for apps set to [Level.ADS]. Package → "mode;hosts" for the router.
     * The app below asks AWS MediaTailor for its ad session with a client that
     * offers only HTTP/1.1, while its video player offers HTTP/2; refusing the
     * first makes the app play its plain stream, with no ads (pre-roll and
     * mid-rolls gone, whole episode intact).
     */
    private val STITCHED = mapOf(
        "nz.co.tvnz.ondemand.tv" to "mode=noh2;hosts=vod-origin-cdn.cms-api.tvnz.co.nz"
    )

    /** "Something broke": how long one press pauses blocking for an app. */
    const val PAUSE_MS = 15 * 60 * 1000L

    private fun settings(ctx: Context) = Settings.file(ctx, FILE)

    fun level(ctx: Context, pkg: String): Level {
        val code = settings(ctx)[levelKey(pkg)] ?: Level.TRACKERS.code
        return Level.entries.firstOrNull { it.code == code } ?: Level.TRACKERS
    }

    fun setLevel(ctx: Context, pkg: String, level: Level) = settings(ctx).edit { it[levelKey(pkg)] = level.code }

    /** Every per-app level you chose ([level], [homeLevel]), for a backup. */
    fun levelsForBackup(ctx: Context): Pair<Map<String, Int>, Map<String, Int>> = levelsIn(settings(ctx).current())

    /** The per-app levels in [p]: routed, then on the normal connection. Pure. */
    internal fun levelsIn(p: Preferences): Pair<Map<String, Int>, Map<String, Int>> {
        val all = p.asMap().mapKeys { it.key.name }
        fun pick(prefix: String) = all.filterKeys { it.startsWith(prefix) }
            .mapNotNull { (k, v) -> (v as? Int)?.let { k.removePrefix(prefix) to it } }
            .toMap()
        return pick(LEVEL) to pick(HOME_LEVEL)
    }

    /** Replaces every per-app level (and ends any pause) with a backup's. */
    fun restoreLevels(ctx: Context, levels: Map<String, Int>, home: Map<String, Int>) =
        settings(ctx).edit { replaceLevels(it, levels, home) }

    /** [restoreLevels] on [p]; unknown level codes are dropped. Pure. */
    internal fun replaceLevels(p: MutablePreferences, levels: Map<String, Int>, home: Map<String, Int>) {
        val codes = Level.entries.map { it.code }.toSet()
        for (k in p.asMap().keys.toList()) {
            if (k.name.startsWith(LEVEL) || k.name.startsWith(HOME_LEVEL) || k.name.startsWith(PAUSE)) p.remove(k)
        }
        levels.filterValues { it in codes }.forEach { (pkg, l) -> p[levelKey(pkg)] = l }
        home.filterValues { it in codes }.forEach { (pkg, l) -> p[homeLevelKey(pkg)] = l }
    }

    /**
     * Level for [pkg] while it has no country. Off unless you chose one, so
     * apps on the normal connection stay outside the VPN as before. Kept
     * apart from [level], so moving an app between a country and the normal
     * connection keeps each choice.
     */
    fun homeLevel(ctx: Context, pkg: String): Level {
        val code = settings(ctx)[homeLevelKey(pkg)] ?: Level.OFF.code
        return Level.entries.firstOrNull { it.code == code } ?: Level.OFF
    }

    fun setHomeLevel(ctx: Context, pkg: String, level: Level) = settings(ctx).edit { it[homeLevelKey(pkg)] = level.code }

    /**
     * Set when blocking was wanted but its lists didn't load ([apply]). Apps
     * on the normal connection then stay outside the VPN, unfiltered, rather
     * than going through a filter that isn't working.
     */
    @Volatile var loadFailed = false
        private set

    /**
     * Apps on the normal connection that should be filtered: added to the
     * screen, no country, a level other than Off, and blocking on and
     * working. They are put in the VPN on the direct exit.
     */
    fun filteredHomeApps(ctx: Context): List<String> {
        if (!enabled(ctx) || loadFailed) return emptyList()
        val store = RouteStore(ctx)
        val routed = store.read().keys
        return store.added().filter { it !in routed && homeLevel(ctx, it) != Level.OFF }
    }

    /** Wall-clock ms until which [pkg] is unfiltered, or 0 when not paused. */
    fun pausedUntil(ctx: Context, pkg: String): Long = (settings(ctx)[pauseKey(pkg)] ?: 0L).takeIf { it > System.currentTimeMillis() } ?: 0L

    fun pause(ctx: Context, pkg: String) = settings(ctx).edit { it[pauseKey(pkg)] = System.currentTimeMillis() + PAUSE_MS }

    fun resume(ctx: Context, pkg: String) = settings(ctx).edit { it.remove(pauseKey(pkg)) }

    /**
     * Sends the level and pause of every app in the VPN (routed, and
     * filtered on the normal connection) to [r]. The pause end is enforced
     * inside the router, so blocking comes back on time even when this
     * screen is closed. Never throws. One at a time, so that levels read before
     * a change can't be sent after it.
     */
    @Synchronized
    fun applyLevels(ctx: Context, r: Router) {
        try {
            val pm = ctx.packageManager
            val spec = StringBuilder()
            val stitch = StringBuilder()
            val levels = RouteStore(ctx).read().keys.associateWith { level(ctx, it) } +
                filteredHomeApps(ctx).associateWith { homeLevel(ctx, it) }
            for ((pkg, lvl) in levels) {
                val uid = try {
                    pm.getApplicationInfo(pkg, 0).uid
                } catch (_: Exception) {
                    continue
                }
                STITCHED[pkg]?.let { stitch.append("uid=").append(uid).append(';').append(it).append('\n') }
                val until = pausedUntil(ctx, pkg)
                if (lvl == Level.TRACKERS && until == 0L) continue // the router's default
                spec.append(uid).append('=').append(lvl.code)
                if (until > 0) spec.append(',').append(until)
                spec.append('\n')
            }
            r.setAppLevels(spec.toString())
            r.setStitchRules(stitch.toString())
        } catch (e: Exception) {
            RoutingState.log("Per-app blocking levels not applied: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    fun enabled(ctx: Context): Boolean = settings(ctx)[KEY_ON] ?: true

    /**
     * "Find new trackers" (golib/tvroute/candidates.go).
     * Off by default: while on, the router keeps the names of
     * hosts routed apps reach that no list knows, and how filtered apps'
     * connections went (connlog.go), in memory, for review over adb
     * (ImportProvider, path "candidates"). It never blocks anything.
     */
    fun finderEnabled(ctx: Context): Boolean = settings(ctx)[KEY_FINDER] ?: false

    fun setFinderEnabled(ctx: Context, on: Boolean) {
        settings(ctx).edit { it[KEY_FINDER] = on }
        RoutingState.router?.setCandidates(on && enabled(ctx))
    }

    fun setEnabled(ctx: Context, on: Boolean) = settings(ctx).edit { it[KEY_ON] = on }

    private fun dir(ctx: Context) = File(ctx.filesDir, "blocklists")

    private const val ALLOW = "allow.txt"

    /** Your allowed sites, in the order you allowed them. Worker thread. */
    @Synchronized
    fun allowed(ctx: Context): List<String> {
        val f = File(dir(ctx), ALLOW)
        if (!f.isFile) return emptyList()
        return f.readLines(Charsets.UTF_8).map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }.distinct()
    }

    /**
     * [current] with [name] added ([allow]) or taken out. Names come from the
     * router, already in its normal form (lower case, no trailing dot). Pure.
     */
    fun withAllowed(current: List<String>, name: String, allow: Boolean): List<String> {
        val n = name.trim().lowercase().removeSuffix(".")
        if (n.isEmpty()) return current
        return if (allow) (current - n) + n else current - n
    }

    /**
     * Allows [name] (and its subdomains) for every app, or blocks it again,
     * and hands the new list to a running router at once; the block lists
     * aren't reloaded (tvroute.Router.SetAllowList). The router never lets
     * an allowed name open an encrypted-DNS server. Worker thread.
     */
    @Synchronized
    fun setAllowed(ctx: Context, name: String, allow: Boolean): List<String> {
        val next = withAllowed(allowed(ctx), name, allow)
        val d = dir(ctx).apply { mkdirs() }
        val text = if (next.isEmpty()) "" else next.joinToString("\n", postfix = "\n")
        val tmp = File(d, "$ALLOW.tmp")
        tmp.writeText(text, Charsets.UTF_8)
        check(tmp.renameTo(File(d, ALLOW))) { "could not save $ALLOW" }
        RoutingState.router?.setAllowList(text)
        return next
    }

    /** Replaces your allowed sites with [names] (restoring a backup). Worker thread. */
    @Synchronized
    fun replaceAllowed(ctx: Context, names: List<String>) {
        val next = names.fold(emptyList<String>()) { acc, n -> withAllowed(acc, n, true) }
        val d = dir(ctx).apply { mkdirs() }
        val text = if (next.isEmpty()) "" else next.joinToString("\n", postfix = "\n")
        val tmp = File(d, "$ALLOW.tmp")
        tmp.writeText(text, Charsets.UTF_8)
        check(tmp.renameTo(File(d, ALLOW))) { "could not save $ALLOW" }
        RoutingState.router?.setAllowList(text)
    }

    /** Copies the bundled lists when this app version hasn't yet. Worker thread. */
    @Synchronized
    private fun install(ctx: Context) {
        val settings = settings(ctx)
        val version = BuildConfig.VERSION_CODE
        val d = dir(ctx).apply { mkdirs() }
        if (settings[KEY_VERSION] == version && ASSETS.all { File(d, it).isFile }) return
        for (name in ASSETS) {
            val tmp = File(d, "$name.tmp")
            ctx.assets.open("blocklists/$name").use { input -> tmp.outputStream().use { input.copyTo(it) } }
            check(tmp.renameTo(File(d, name))) { "could not save $name" }
        }
        settings.edit { it[KEY_VERSION] = version }
    }

    /** Path of list [name]: a signed update when it's newer than the APK's copy, else the APK's. */
    private fun path(ctx: Context, name: String, useUpdates: Boolean): String = if (useUpdates) {
        Tvroute.listPath(dir(ctx).path, name)
    } else {
        File(dir(ctx), name).path
    }

    private fun isUpdate(ctx: Context, name: String) = path(ctx, name, true) != File(dir(ctx), name).path

    /**
     * What the Routing pane shows: the HaGeZi and TV Router list versions in
     * use and whether each came from a signed update. Worker thread.
     */
    data class ListsInfo(val hagezi: String, val hageziUpdated: Boolean, val own: String, val ownUpdated: Boolean)

    fun listsInfo(ctx: Context): ListsInfo = try {
        install(ctx)
        val d = dir(ctx).path
        // TV Router's own lists are versioned together in practice; show the
        // newest one in use and whether any came from an update.
        val own = OWN.maxWithOrNull { a, b ->
            Tvroute.compareListVersions(Tvroute.listInUseVersion(d, a), Tvroute.listInUseVersion(d, b)).toInt()
        } ?: OWN.first()
        ListsInfo(
            hagezi = Tvroute.listInUseVersion(d, PRO),
            hageziUpdated = isUpdate(ctx, PRO),
            own = Tvroute.listInUseVersion(d, own),
            ownUpdated = OWN.any { isUpdate(ctx, it) }
        )
    } catch (_: Exception) {
        ListsInfo("", false, "", false)
    }

    /**
     * Checks and installs a signed bundle (ImportProvider, adb). Throws with
     * a readable message when it isn't accepted; nothing changes then.
     * Returns the lists that became newer, one "name version" per line.
     */
    @Synchronized
    fun installUpdate(ctx: Context, bundle: File): String {
        val key = try {
            ctx.assets.open(UPDATE_KEY_ASSET).bufferedReader().use { it.readText() }
        } catch (_: java.io.IOException) {
            error("list updates aren't set up in this build (no update key)")
        }
        install(ctx)
        return Tvroute.installListBundle(bundle.path, key, dir(ctx).path)
    }

    /**
     * Loads the lists into [r] (on) or turns blocking off. Never throws:
     * routing must carry on whatever happens here. Returns false if blocking
     * was wanted but couldn't start. One at a time, from reading the switch to
     * the router having it: a list download finishing just as you turn blocking
     * off must not turn it on again.
     */
    @Synchronized
    fun apply(ctx: Context, r: Router): Boolean {
        // The finder only sees names while blocking is on (it skips listed ones).
        r.setCandidates(enabled(ctx) && finderEnabled(ctx))
        if (!enabled(ctx)) {
            r.setBlocking(false)
            loadFailed = false
            return true
        }
        return try {
            install(ctx)
            val d = dir(ctx)
            val allow = File(d, ALLOW).takeIf { it.isFile }?.path ?: ""
            fun load(useUpdates: Boolean) = r.loadBlocklists(
                BLOCK.joinToString(",") { path(ctx, it, useUpdates) },
                allow,
                DOH.joinToString(",") { path(ctx, it, useUpdates) }
            )
            val updated = (BLOCK + DOH).filter { isUpdate(ctx, it) }
            if (updated.isEmpty()) {
                load(false)
            } else {
                try {
                    load(true)
                    RoutingState.log("Using signed updates of: ${updated.joinToString(", ")}.")
                } catch (e: Exception) {
                    // A bad update must never cost blocking: use the built-in lists.
                    RoutingState.log("Updated lists didn't load (${e.message}); using the built-in lists.")
                    load(false)
                }
            }
            try {
                r.loadAdList(path(ctx, ADS, true))
            } catch (e: Exception) {
                try {
                    r.loadAdList(File(d, ADS).path) // the built-in copy
                } catch (e2: Exception) {
                    // Only "Trackers and ads" apps lose their extra list; the rest is on.
                    RoutingState.log("\"Trackers and ads\" list couldn't load: ${e2.javaClass.simpleName}: ${e2.message}")
                }
                if (isUpdate(ctx, ADS)) {
                    RoutingState.log("Updated \"Trackers and ads\" list didn't load (${e.message}); using the built-in one.")
                }
            }
            loadFailed = false
            applyLevels(ctx, r)
            true
        } catch (e: Exception) {
            RoutingState.log("Ad blocking couldn't start: ${e.javaClass.simpleName}: ${e.message}")
            r.setBlocking(false)
            loadFailed = true
            false
        }
    }

    fun autoUpdateEnabled(ctx: Context): Boolean = settings(ctx)[KEY_AUTO] ?: false

    fun setAutoUpdate(ctx: Context, on: Boolean) = settings(ctx).edit { it[KEY_AUTO] = on }

    /** When the last download check worked (lists updated or already newest); 0 if never. */
    fun autoUpdateChecked(ctx: Context): Long = settings(ctx)[KEY_AUTO_OK] ?: 0L

    private val downloading = AtomicBoolean(false)

    /**
     * Starts a download check on its own thread when automatic updates are
     * on and one is due ([force]: due now), unless one is running. [r] is
     * the running router, reloaded when lists changed. Never throws.
     */
    fun updateIfDue(ctx: Context, r: Router?, force: Boolean = false) {
        val s = settings(ctx)
        val now = System.currentTimeMillis()
        val due = force ||
            (elapsed(now, s[KEY_AUTO_OK] ?: 0L, AUTO_EVERY_MS) && elapsed(now, s[KEY_AUTO_TRY] ?: 0L, AUTO_RETRY_MS))
        if (!enabled(ctx) || !autoUpdateEnabled(ctx) || !due || !downloading.compareAndSet(false, true)) return
        val app = ctx.applicationContext
        Thread({
            try {
                s.edit { it[KEY_AUTO_TRY] = System.currentTimeMillis() }
                val newer = download(app)
                s.edit { it[KEY_AUTO_OK] = System.currentTimeMillis() }
                if (newer.isEmpty()) {
                    RoutingState.log("Ad and tracker lists checked: HaGeZi's are already the newest.")
                } else {
                    if (r != null && r === RoutingState.router && !apply(app, r)) {
                        RoutingState.notice(app.getString(R.string.notice_blocking_failed))
                    }
                    RoutingState.notice(app.getString(R.string.notice_lists_downloaded, newer.lines().joinToString(", ")))
                }
            } catch (e: Exception) {
                RoutingState.log(
                    "Ad and tracker lists not downloaded: ${e.javaClass.simpleName}: ${e.message}. The lists in use are unchanged."
                )
            } finally {
                downloading.set(false)
                RoutingState.stateChanged()
            }
        }, "list-download").apply { isDaemon = true }.start()
    }

    /**
     * Downloads HaGeZi's lists and installs those that are newer. Returns them ("" if none).
     * Only the installing holds the lock: everything else about blocking, and
     * turning routing off, would wait for a slow server otherwise. [downloading]
     * lets one run at a time.
     */
    private fun download(ctx: Context): String {
        val tmp = File(ctx.cacheDir, "lists-download").apply {
            deleteRecursively()
            mkdirs()
        }
        try {
            for (name in HAGEZI) fetch(Tvroute.listSourceURL(name), File(tmp, name))
            return synchronized(this) {
                install(ctx)
                Tvroute.installDownloadedLists(tmp.path, dir(ctx).path)
            }
        } finally {
            tmp.deleteRecursively()
        }
    }

    /** GET [url] over HTTPS into [dst], with time and size limits. */
    private fun fetch(url: String, dst: File) {
        require(url.startsWith("https://")) { "no source for ${dst.name}" }
        val c = URL(url).openConnection() as HttpsURLConnection
        try {
            c.connectTimeout = 30_000
            c.readTimeout = 60_000
            c.instanceFollowRedirects = false // jsDelivr serves the file itself
            c.useCaches = false
            check(c.responseCode == HttpURLConnection.HTTP_OK) { "${dst.name}: HTTP ${c.responseCode}" }
            c.inputStream.use { input ->
                dst.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        check(total <= MAX_DOWNLOAD_BYTES) { "${dst.name} is too large" }
                        out.write(buf, 0, n)
                    }
                }
            }
        } finally {
            c.disconnect()
        }
    }
}
