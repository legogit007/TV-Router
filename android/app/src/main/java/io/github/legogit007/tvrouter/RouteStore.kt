package io.github.legogit007.tvrouter

import android.content.Context
import java.io.File

/**
 * Which app goes to which country: files/routes.conf, one
 * `package.name=CC` per line. Not secret (no keys), but app-private and
 * excluded from backup like everything else in filesDir.
 */
class RouteStore(private val dir: File) {
    constructor(context: Context) : this(context.filesDir)

    private companion object {
        /**
         * One lock for every RouteStore in the process: the screen, the VPN
         * service and the adb provider each make their own, and a
         * read-modify-write must not interleave with another.
         */
        val lock = Any()
    }

    private val file = File(dir, "routes.conf")

    fun read(): Map<String, String> = synchronized(lock) {
        if (!file.isFile) return@synchronized emptyMap()
        file.readLines()
            .map { it.substringBefore('#').trim() }
            .filter { it.contains('=') }
            .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim().uppercase() }
            .filter { (pkg, cc) -> pkg.isNotEmpty() && ConfigStore.isCountry(cc) }
    }

    private val appsFile = File(dir, "apps.conf")

    /**
     * Apps the user added to the main screen, in the order added. Apps with a
     * route are always included (covers routes saved before apps.conf existed).
     */
    fun added(): List<String> = synchronized(lock) {
        val listed = if (appsFile.isFile) appsFile.readLines().map { it.trim() }.filter { it.isNotEmpty() } else emptyList()
        (listed + read().keys.sorted()).distinct()
    }

    fun add(pkg: String) = synchronized(lock) { writeApps(added() + pkg) }

    /** Removes the app from the screen and its route. */
    fun remove(pkg: String) = synchronized(lock) {
        set(pkg, null)
        writeApps(added() - pkg)
    }

    private fun writeApps(list: List<String>) {
        appsFile.replaceText(list.distinct().joinToString("") { "$it\n" })
    }

    /** Replaces the app list and every route at once (restoring a backup). */
    fun replaceAll(apps: List<String>, routes: Map<String, String>) = synchronized(lock) {
        val clean = routes.mapValues { ConfigStore.checkCountry(it.value) }
        writeApps(apps)
        writeRoutes(clean)
    }

    /** country == null removes the app's route. */
    fun set(pkg: String, country: String?) = synchronized(lock) {
        val m = read().toMutableMap()
        if (country == null) m.remove(pkg) else m[pkg] = ConfigStore.checkCountry(country)
        writeRoutes(m)
    }

    private fun writeRoutes(routes: Map<String, String>) =
        file.replaceText(routes.entries.sortedBy { it.key }.joinToString("") { "${it.key}=${it.value}\n" })
}
