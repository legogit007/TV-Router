package io.github.legogit007.tvrouter

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.ParcelFileDescriptor
import android.os.Process
import io.github.legogit007.tvrouter.ui.SOCKS5
import java.io.ByteArrayOutputStream
import tvroute.Tvroute

/**
 * Config import for release builds (no run-as, no file picker on this TV):
 *
 *   adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/IN' < IN.conf
 *
 * The file is a WireGuard or AmneziaWG config, or a text file with one ss://,
 * socks5:// or hysteria2:// link.
 *
 * adb streams the file straight into this process; it is validated,
 * encrypted with the Keystore key and never written anywhere in plain text.
 *
 * Spare configs for a country that has one (ConfigStore.addSpare):
 * its apps move to the next one when its server stops answering. Add one,
 * or remove all of that country's spares:
 *
 *   adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/spare/IN' < IN-2.conf
 *   adb shell content delete --uri content://io.github.legogit007.tvrouter.import/spare/IN
 *
 * Only the adb shell (Process.SHELL_UID) or root may write. The provider has
 * to be exported for the shell to reach it, so every call checks the
 * caller's UID (Binder.getCallingUid) and every other app gets a
 * SecurityException. Nothing stored can be read back: configs and keys
 * never leave the TV. The readable paths are "candidates", "split" and
 * "status" below.
 *
 * Signed blocklist update (Blocking.installUpdate; bundle made with
 * golib/cmd/listsign; see docs/building.md):
 *
 *   adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/lists' < lists.tvrl
 *
 * "Find new trackers" (Blocking.finderEnabled, golib/tvroute/candidates.go):
 * read the candidate table as JSON (host names or addresses, and connection
 * results with the time each last happened and the size of the latest reply),
 * or empty it:
 *
 *   adb shell content read --uri content://io.github.legogit007.tvrouter.import/candidates
 *   adb shell content delete --uri content://io.github.legogit007.tvrouter.import/candidates
 *
 * Routing status (diagnostics; what Diagnostics › Routing status shows, as
 * JSON): the router's counters, blocked counts per app, which apps are in
 * the VPN, each country's exit-IP checks ("exits") and the last log lines.
 * No keys or configs:
 *
 *   adb shell content read --uri content://io.github.legogit007.tvrouter.import/status
 *
 * Session split (experiment, golib/tvroute/split.go): for
 * one routed app, refuse TLS connections to the listed hosts by what the
 * client offers (mode h2 / noh2), or only trace them; it turns itself off
 * after the given minutes and when routing restarts. Read the trace, or
 * turn it off:
 *
 *   echo 'pkg=com.example.tvapp;mode=h2;minutes=30;hosts=video.example.com' | \
 *     adb shell 'content write --uri content://io.github.legogit007.tvrouter.import/split'
 *   adb shell content read --uri content://io.github.legogit007.tvrouter.import/split
 *   adb shell content delete --uri content://io.github.legogit007.tvrouter.import/split
 */
class ImportProvider : ContentProvider() {

    override fun onCreate() = true

    private fun requireAdb() {
        val uid = Binder.getCallingUid()
        if (uid != Process.SHELL_UID && uid != Process.ROOT_UID) {
            throw SecurityException("Config import is only allowed from adb")
        }
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        requireAdb()
        if (uri.lastPathSegment == CANDIDATES && mode == "r") return sendCandidates(checkNotNull(context) { "no context" })
        if (uri.lastPathSegment == STATUS && mode == "r") return sendText(statusJSON(checkNotNull(context) { "no context" }))
        if (uri.lastPathSegment == SPLIT && mode == "r") {
            return sendText(RoutingState.router?.splitJSON() ?: SPLIT_NO_ROUTING)
        }
        require(mode.contains('w') && !mode.contains('r')) { "write-only" }
        if (uri.lastPathSegment == LISTS) return receiveLists(checkNotNull(context) { "no context" })
        if (uri.lastPathSegment == SPLIT) return receiveSplit(checkNotNull(context) { "no context" })
        val spare = isSpare(uri)
        val country = ConfigStore.checkCountry(uri.lastPathSegment ?: "")
        val ctx = checkNotNull(context) { "no context" }

        // createReliablePipe: we read from one end while the shell writes
        // the other; the reader learns if the writer failed.
        val (readEnd, writeEnd) = ParcelFileDescriptor.createReliablePipe()
        Thread {
            try {
                val buf = ByteArrayOutputStream()
                ParcelFileDescriptor.AutoCloseInputStream(readEnd).use { input ->
                    val chunk = ByteArray(8192)
                    while (true) {
                        val n = input.read(chunk)
                        if (n < 0) break
                        buf.write(chunk, 0, n)
                        check(buf.size() <= ConfigStore.MAX_CONFIG_BYTES) { "file too large" }
                    }
                }
                val text = buf.toString(Charsets.UTF_8.name())
                Tvroute.validateConfig(text)
                // The TV asks nothing over adb, so what its question would warn about goes to the log.
                if (Tvroute.configKind(text) == SOCKS5) RoutingState.log("[$country] ${ctx.getString(R.string.socks5_warning)}")
                if (spare) {
                    val store = ConfigStore(ctx)
                    store.addSpare(country, text)
                    RoutingState.log("Added a spare $country config over adb and encrypted it (${store.spareCount(country)} spare(s)).")
                } else {
                    ConfigStore(ctx).put(country, text)
                    RoutingState.log("Imported $country over adb and encrypted it.")
                }
                RoutingState.stateChanged() // an open screen shows the new country now
                // A replaced key takes effect now if routing uses it.
                RouterVpnService.applyReimport(ctx, country)
            } catch (e: Exception) {
                RoutingState.log("Import of ${if (spare) "a spare " else ""}$country failed: ${e.message}")
            }
        }.start()
        return writeEnd
    }

    /**
     * Streams a list bundle to a private temp file (bounded), then checks
     * and installs it. Any failure leaves the lists in use unchanged; the
     * result is shown on the TV screen either way.
     */
    private fun receiveLists(ctx: android.content.Context): ParcelFileDescriptor {
        val (readEnd, writeEnd) = ParcelFileDescriptor.createReliablePipe()
        Thread {
            val tmp = java.io.File(ctx.cacheDir, "lists-incoming.tvrl")
            try {
                ParcelFileDescriptor.AutoCloseInputStream(readEnd).use { input ->
                    tmp.outputStream().use { out ->
                        val chunk = ByteArray(64 * 1024)
                        var total = 0L
                        while (true) {
                            val n = input.read(chunk)
                            if (n < 0) break
                            total += n
                            check(total <= MAX_LISTS_BYTES) { "bundle too large" }
                            out.write(chunk, 0, n)
                        }
                    }
                }
                val newer = Blocking.installUpdate(ctx, tmp)
                RoutingState.router?.let { r ->
                    if (!Blocking.apply(ctx, r)) {
                        RoutingState.notice(ctx.getString(R.string.notice_blocking_failed))
                    }
                }
                RoutingState.notice(ctx.getString(R.string.notice_lists_updated, newer.lines().joinToString(", ")))
                RoutingState.stateChanged()
            } catch (e: Exception) {
                RoutingState.notice(ctx.getString(R.string.notice_lists_rejected, e.message ?: e.javaClass.simpleName))
            } finally {
                tmp.delete()
            }
        }.start()
        return writeEnd
    }

    /**
     * Streams the candidate table to adb, with each app's package name added
     * (routed and filtered Home apps; the router knows only UIDs). Empty when
     * routing is off or the finder never ran.
     */
    private fun sendCandidates(ctx: android.content.Context): ParcelFileDescriptor {
        val (readEnd, writeEnd) = ParcelFileDescriptor.createReliablePipe()
        Thread {
            try {
                val json = org.json.JSONObject(
                    RoutingState.router?.candidatesJSON() ?: """{"on":false,"dropped":0,"hosts":[],"connections":[]}"""
                )
                val pm = ctx.packageManager
                val pkgByUid = (RouteStore(ctx).read().keys + Blocking.filteredHomeApps(ctx)).mapNotNull { pkg ->
                    try {
                        pm.getApplicationInfo(pkg, 0).uid to pkg
                    } catch (_: Exception) {
                        null
                    }
                }.toMap()
                for (name in listOf("hosts", "connections")) {
                    val rows = json.optJSONArray(name) ?: continue
                    for (i in 0 until rows.length()) {
                        val row = rows.getJSONObject(i)
                        row.put("app", pkgByUid[row.optInt("uid")] ?: "")
                    }
                }
                ParcelFileDescriptor.AutoCloseOutputStream(writeEnd).use { it.write(json.toString(1).toByteArray()) }
            } catch (e: Exception) {
                writeEnd.closeWithError(e.message ?: e.javaClass.simpleName)
            }
        }.start()
        return readEnd
    }

    /**
     * Reads a session-split spec (one short line) and passes it to the
     * router with the package name replaced by its UID.
     */
    private fun receiveSplit(ctx: android.content.Context): ParcelFileDescriptor {
        val (readEnd, writeEnd) = ParcelFileDescriptor.createReliablePipe()
        Thread {
            try {
                val text = ParcelFileDescriptor.AutoCloseInputStream(readEnd).use { input ->
                    val buf = ByteArrayOutputStream()
                    val chunk = ByteArray(256)
                    while (true) {
                        val n = input.read(chunk)
                        if (n < 0) break
                        buf.write(chunk, 0, n)
                        check(buf.size() <= MAX_SPLIT_BYTES) { "spec too long" }
                    }
                    buf.toString(Charsets.UTF_8.name()).trim()
                }
                val spec = text.split(';').joinToString(";") { kv ->
                    val (k, v) = kv.trim().split('=', limit = 2).let { it[0] to it.getOrElse(1) { "" } }
                    if (k == "pkg") {
                        check(RouteStore(ctx).read().containsKey(v)) { "$v is not a routed app" }
                        "uid=" + ctx.packageManager.getApplicationInfo(v, 0).uid
                    } else {
                        kv.trim()
                    }
                }
                val r = checkNotNull(RoutingState.router) { "routing is off" }
                r.setSplit(spec)
            } catch (e: Exception) {
                RoutingState.log("Session split not set: ${e.message}")
            }
        }.start()
        return writeEnd
    }

    private fun statusJSON(ctx: android.content.Context): String {
        val out = org.json.JSONObject()
        val r = RoutingState.router
        out.put("routing", r != null)
        if (r != null) {
            out.put("router", org.json.JSONObject(r.statusJSON()))
            out.put("blocking", org.json.JSONObject(r.blockStatusJSON()))
            // Exit-IP log, oldest first: t (unix s), country, ip, loc, colo, ms, err.
            out.put("exits", org.json.JSONArray(r.exitLogJSON()))
        }
        val pm = ctx.packageManager
        fun uidOf(pkg: String): Int = try {
            pm.getApplicationInfo(pkg, 0).uid
        } catch (_: Exception) {
            -1
        }
        out.put("routes", org.json.JSONObject().apply { RouteStore(ctx).read().forEach { (pkg, cc) -> put(pkg, "$cc uid ${uidOf(pkg)}") } })
        out.put("filteredHome", org.json.JSONObject().apply { RoutingState.filteredHome.forEach { put(it, uidOf(it)) } })
        out.put("log", org.json.JSONArray(RoutingState.recentLog()))
        return out.toString(1)
    }

    private fun sendText(text: String): ParcelFileDescriptor {
        val (readEnd, writeEnd) = ParcelFileDescriptor.createReliablePipe()
        Thread {
            // The reader (adb) may close early, e.g. Ctrl-C: the write then
            // throws (EPIPE). Uncaught on this thread, that would kill the app
            // process and with it routing, so report it to the reader instead.
            try {
                ParcelFileDescriptor.AutoCloseOutputStream(writeEnd).use { it.write(text.toByteArray()) }
            } catch (e: Exception) {
                try {
                    writeEnd.closeWithError(e.message ?: e.javaClass.simpleName)
                } catch (_: Exception) {}
            }
        }.start()
        return readEnd
    }

    override fun query(uri: Uri, p: Array<out String>?, s: String?, a: Array<out String>?, o: String?): Cursor? {
        requireAdb()
        return null
    }
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? {
        requireAdb()
        return null
    }

    /**
     * Removes one country's stored config (its encrypted key file):
     *
     *   adb shell content delete --uri content://io.github.legogit007.tvrouter.import/XN
     *
     * Refused while any app is routed to that country, so nothing loses its
     * tunnel by surprise (give those apps another country first). Returns 1
     * if a config was removed, 0 if there was none.
     */
    override fun delete(uri: Uri, s: String?, a: Array<out String>?): Int {
        requireAdb()
        val ctx = checkNotNull(context) { "no context" }
        if (uri.lastPathSegment == SPLIT) {
            RoutingState.router?.setSplit("off")
            return 1
        }
        if (uri.lastPathSegment == CANDIDATES) {
            RoutingState.router?.clearCandidates()
            RoutingState.log("Tracker candidates cleared over adb.")
            return 1
        }
        val country = ConfigStore.checkCountry(uri.lastPathSegment ?: "")
        if (isSpare(uri)) {
            // Spares only stand in for the main config, so removing them
            // never takes a country away from an app.
            val n = ConfigStore(ctx).deleteSpares(country)
            RoutingState.log(if (n > 0) "Removed $n spare $country config(s) over adb." else "No spare $country configs to remove.")
            if (n > 0) {
                RoutingState.stateChanged()
                RouterVpnService.applyReimport(ctx, country)
            }
            return n
        }
        val users = RouteStore(ctx).read().filterValues { it == country }.keys
        if (users.isNotEmpty()) {
            RoutingState.log("Not removing $country: ${users.size} routed app(s) use it.")
            error("$country is used by ${users.size} routed app(s); give them another country first")
        }
        val removed = ConfigStore(ctx).delete(country)
        RoutingState.log(if (removed) "Removed the $country config over adb." else "No $country config to remove.")
        if (removed) RoutingState.stateChanged()
        return if (removed) 1 else 0
    }
    override fun update(uri: Uri, v: ContentValues?, s: String?, a: Array<out String>?): Int {
        requireAdb()
        return 0
    }

    /** ".../spare/CC" rather than ".../CC"; anything else with more segments is refused. */
    private fun isSpare(uri: Uri): Boolean {
        val seg = uri.pathSegments
        require(seg.size == 1 || (seg.size == 2 && seg[0] == SPARE)) { "unknown path" }
        return seg.size == 2
    }

    private companion object {
        const val SPARE = "spare"
        const val LISTS = "lists"
        const val CANDIDATES = "candidates"
        const val SPLIT = "split"
        const val STATUS = "status"
        const val MAX_SPLIT_BYTES = 1024
        const val SPLIT_NO_ROUTING = """{"on":false,"routing":false}"""

        /** Matches golib/internal/listbundle.MaxBundle. */
        const val MAX_LISTS_BYTES = 32L shl 20
    }
}
