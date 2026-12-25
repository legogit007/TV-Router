package io.github.legogit007.tvrouter

import android.content.Context
import java.time.DateTimeException
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import org.json.JSONArray
import org.json.JSONObject

/**
 * The backup made and restored through the phone (docs/send-from-phone.md,
 * "Backup and restore"): every country's configs, the apps and their
 * countries, and the settings. The Go receiver (golib/phonesend/backup.go)
 * encrypts it with the passphrase typed on the phone and checks it again
 * before a restore is offered; it's plain text only in this process's memory.
 */
object Backup {
    /** Settings in a backup; the Go side accepts these names only (backupSettings). */
    private const val BLOCKING = "blocking"
    private const val FINDER = "findTrackers"
    private const val LIST_UPDATES = "listAutoUpdate"
    private const val AD_JUMP = "adJump"
    private const val STRICT = "strictLocation"
    private const val LOCAL = "localDevices"
    private const val SHOW_ALL = "showAllApps"
    private const val UPDATE_DAILY = "updateDaily"

    // The switch only: your proxycheck.io key stays on the TV.
    private const val LOCATION = "locationCheck"
    private const val EXIT_LOG = "exitLog"

    /** What a restore would bring, for the TV's question. No key material. */
    data class Summary(
        val created: String,
        val appVersion: String,
        /** Country → configs (main and spares). */
        val countries: Map<String, Int>,
        /** Countries with a SOCKS5 link, which isn't encrypted. */
        val socks5: List<String>,
        val apps: Int,
        val routes: Int,
        val allowed: Int
    )

    /** When a backup was made, with the TV's offset: the Go side names the file after its day. */
    fun stamp(at: OffsetDateTime): String = DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(at.truncatedTo(ChronoUnit.SECONDS))

    /** The day [created] was in [zone]; older backups are stamped in UTC. */
    fun madeOn(created: String, zone: ZoneId = ZoneId.systemDefault()): String = try {
        OffsetDateTime.parse(created).atZoneSameInstant(zone).toLocalDate().toString()
    } catch (_: DateTimeException) {
        created.take(10)
    }

    fun parseSummary(json: String): Summary {
        val o = JSONObject(json)
        val c = o.getJSONObject("countries")
        return Summary(
            o.optString("created"),
            o.optString("appVersion"),
            c.keys().asSequence().associateWith { c.getInt(it) }.toSortedMap(),
            o.optJSONArray("socks5")?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty(),
            o.optInt("apps"),
            o.optInt("routes"),
            o.optInt("allowed")
        )
    }

    /** App and site names: letters, digits, dots, underscores and hyphens (phonesend checks each exactly). */
    private val NAME = Regex("[A-Za-z0-9._-]{1,255}")

    /** The limits the Go side checks (phonesend.checkBackup). */
    private const val MAX_LEVELS = 1000
    private const val MAX_ALLOWED = 5000

    /** A restore failed; [rolledBack] says whether the TV's previous setup was put back. */
    class RestoreFailed(message: String, val rolledBack: Boolean, cause: Throwable?) : Exception(message, cause)

    /** Builds the backup's JSON. Worker thread: reads every config. */
    fun build(ctx: Context): String {
        val store = ConfigStore(ctx)
        val countries = JSONObject()
        for (cc in store.countries()) {
            countries.put(cc, JSONArray(listOf(store.get(cc)) + store.spares(cc)))
        }
        require(countries.length() > 0) { "There's nothing to back up yet: add a country first." }
        val routes = RouteStore(ctx)
        val sites = Blocking.sites(ctx)
        val (levels, home) = Blocking.levelsForBackup(ctx).let { (l, h) ->
            l.entries.take(MAX_LEVELS).associate { it.toPair() } to h.entries.take(MAX_LEVELS).associate { it.toPair() }
        }
        return JSONObject()
            .put("format", phonesend.Phonesend.BackupFormat)
            .put("version", phonesend.Phonesend.BackupVersion)
            .put("created", stamp(OffsetDateTime.now()))
            .put("appVersion", BuildConfig.VERSION_NAME)
            .put("countries", countries)
            .put("apps", JSONArray(routes.added()))
            // Only routes to a country in the backup (the Go check refuses others).
            .put("routes", JSONObject(routes.read().filterValues { countries.has(it) } as Map<*, *>))
            .put(
                "settings",
                JSONObject()
                    .put(BLOCKING, Blocking.enabled(ctx))
                    .put(FINDER, Blocking.finderEnabled(ctx))
                    .put(LIST_UPDATES, Blocking.autoUpdateEnabled(ctx))
                    .put(AD_JUMP, AdJump.enabled(ctx))
                    .put(STRICT, Privacy.strict(ctx))
                    .put(LOCAL, LocalNetwork.enabled(ctx))
                    .put(SHOW_ALL, AppCatalog(ctx).showAll())
                    .put(UPDATE_DAILY, Updater.dailyEnabled(ctx))
                    .put(LOCATION, LocationCheck.enabled(ctx))
                    // Left out when off: a TV Router that doesn't know it can still restore the backup.
                    .apply { if (LocationCheck.exitLogEnabled(ctx)) put(EXIT_LOG, true) }
            )
            .put("blockLevels", JSONObject(levels as Map<*, *>))
            .put("homeLevels", JSONObject(home as Map<*, *>))
            .put("allowed", JSONArray(sites.allowed.takeLast(MAX_ALLOWED)))
            // Left out when empty: a TV Router that doesn't know it can still restore the backup.
            .apply { if (sites.blocked.isNotEmpty()) put("blocked", JSONArray(sites.blocked.takeLast(MAX_ALLOWED))) }
            .toString()
    }

    /**
     * Replaces this TV's countries, apps and settings with the backup's
     * ([json], already checked by phonesend.CheckBackup). Every config is
     * checked again before anything changes; countries not in the backup are
     * removed. If writing fails part way, the previous setup is written back.
     * Worker thread. Throws [RestoreFailed].
     */
    fun restore(ctx: Context, json: String) {
        try {
            check(json)
        } catch (e: Exception) {
            throw RestoreFailed(e.message ?: e.javaClass.simpleName, rolledBack = true, cause = e)
        }
        // The setup as it is, to put back if writing fails (none on a TV
        // without countries: nothing to lose).
        val before = runCatching { build(ctx) }.getOrNull()
        try {
            apply(ctx, json)
        } catch (e: Exception) {
            val rolledBack = before != null && runCatching { apply(ctx, before) }.isSuccess
            throw RestoreFailed(e.message ?: e.javaClass.simpleName, rolledBack, e)
        } finally {
            // While routing runs, apply what's stored now: the blocking switch
            // and lists, the exit IP log, then the VPN, which the service rebuilds without a
            // gap with the stored apps, countries, keys and levels.
            RoutingState.router?.let {
                Blocking.apply(ctx, it)
                // The router stays the same one, so nothing else tells it. A failure must not keep the VPN from its restart.
                runCatching { LocationCheck.applyExitLog(ctx, it) }
            }
            RouterVpnService.restartIfRunning(ctx, "Restored a backup")
        }
    }

    private fun configs(o: JSONObject): Map<String, List<String>> {
        val c = o.getJSONObject("countries")
        return c.keys().asSequence().associateWith { cc ->
            val a = c.getJSONArray(cc)
            List(a.length()) { a.getString(it) }
        }
    }

    /** Checks every config, app and site name before anything changes. */
    private fun check(json: String) {
        val o = JSONObject(json)
        val names = listOf("apps", "allowed", "blocked").flatMap { k ->
            o.optJSONArray(k)?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
        }
        require(names.all { NAME.matches(it) }) { "the backup has a name TV Router doesn't accept" }
        val configs = configs(o)
        require(configs.isNotEmpty()) { "the backup has no countries" }
        for ((cc, list) in configs) {
            ConfigStore.checkCountry(cc)
            require(list.isNotEmpty() && list.size <= 1 + ConfigStore.MAX_SPARES) { "$cc: wrong number of configs" }
            list.forEach { tvroute.Tvroute.validateStoredConfig(it) }
        }
    }

    private fun apply(ctx: Context, json: String) {
        val o = JSONObject(json)
        val configs = configs(o)
        // New configs first, then the countries the backup doesn't have.
        val store = ConfigStore(ctx)
        for ((cc, list) in configs) {
            store.replaceAll(cc, list)
        }
        for (cc in store.countries() - configs.keys) store.delete(cc)

        fun strings(key: String) = o.optJSONArray(key)?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
        fun ints(key: String) = o.optJSONObject(key)?.let { m -> m.keys().asSequence().associateWith { m.getInt(it) } }.orEmpty()
        val r = o.optJSONObject("routes")
        RouteStore(ctx).replaceAll(
            strings("apps"),
            r?.keys()?.asSequence()?.associateWith { r.getString(it) }.orEmpty()
        )
        Blocking.restoreLevels(ctx, ints("blockLevels"), ints("homeLevels"))
        Blocking.replaceSites(ctx, strings("allowed"), strings("blocked"))

        val s = o.optJSONObject("settings") ?: JSONObject()
        fun has(k: String) = s.has(k)
        if (has(BLOCKING)) Blocking.setEnabled(ctx, s.getBoolean(BLOCKING))
        if (has(FINDER)) Blocking.setFinderEnabled(ctx, s.getBoolean(FINDER))
        if (has(LIST_UPDATES)) Blocking.setAutoUpdate(ctx, s.getBoolean(LIST_UPDATES))
        if (has(AD_JUMP)) AdJump.setEnabled(ctx, s.getBoolean(AD_JUMP))
        if (has(STRICT)) Privacy.setStrict(ctx, s.getBoolean(STRICT))
        if (has(LOCAL)) LocalNetwork.setEnabled(ctx, s.getBoolean(LOCAL))
        if (has(SHOW_ALL)) AppCatalog(ctx).setShowAll(s.getBoolean(SHOW_ALL))
        if (has(UPDATE_DAILY)) Updater.setDaily(ctx, s.getBoolean(UPDATE_DAILY))
        if (has(LOCATION)) LocationCheck.setEnabled(ctx, s.getBoolean(LOCATION))
        LocationCheck.setExitLog(ctx, s.optBoolean(EXIT_LOG)) // not in the backup: off
    }
}
