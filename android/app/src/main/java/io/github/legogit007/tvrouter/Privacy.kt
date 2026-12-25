package io.github.legogit007.tvrouter

import android.Manifest
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import java.io.File
import java.util.Locale
import java.util.TimeZone

/**
 * Ways a routed app could learn the TV's real location outside the VPN.
 * Android doesn't let one app take permissions from another or
 * change another app's clock, so this only *reads* what any app may read
 * and the screen then opens the right system page.
 *
 * Sources (checked 2026-11-16):
 * - Wi-Fi scan results need ACCESS_FINE_LOCATION; Android 13+ Wi-Fi device
 *   access needs NEARBY_WIFI_DEVICES (developer.android.com/develop/connectivity/wifi/wifi-permissions).
 * - Bluetooth scanning needs BLUETOOTH_SCAN on Android 12+, unless declared
 *   neverForLocation, which filters out location beacons
 *   (developer.android.com/develop/connectivity/bluetooth/bt-permissions).
 * - Per-app language (Android 13+): Settings > Apps > app > Language
 *   (developer.android.com/guide/topics/resources/app-languages).
 * - The time zone is one setting for the whole device; SET_TIME_ZONE is
 *   "not for use by third-party applications" (Manifest.permission).
 */
object Privacy {

    enum class Access { LOCATION, NEARBY }

    private val LOCATION = listOf(
        Manifest.permission.ACCESS_FINE_LOCATION,
        Manifest.permission.ACCESS_COARSE_LOCATION,
        Manifest.permission.ACCESS_BACKGROUND_LOCATION
    )

    // Constant strings so this also compiles against older SDK levels' docs.
    private val NEARBY = listOf("android.permission.NEARBY_WIFI_DEVICES", "android.permission.BLUETOOTH_SCAN")

    /**
     * Location-related access the app has been *granted* (not just asked
     * for). A scan permission declared neverForLocation is ignored, since
     * Android then filters location beacons out of its results.
     */
    fun access(ctx: Context, pkg: String): Set<Access> {
        val info: PackageInfo = try {
            ctx.packageManager.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
        } catch (_: Exception) {
            return emptySet()
        }
        val names = info.requestedPermissions ?: return emptySet()
        val flags = info.requestedPermissionsFlags ?: return emptySet()
        val out = mutableSetOf<Access>()
        for (i in names.indices) {
            val f = flags.getOrElse(i) { 0 }
            if (f and PackageInfo.REQUESTED_PERMISSION_GRANTED == 0) continue
            when (names[i]) {
                in LOCATION -> out += Access.LOCATION

                in NEARBY ->
                    if (Build.VERSION.SDK_INT < 31 ||
                        f and PackageInfo.REQUESTED_PERMISSION_NEVER_FOR_LOCATION == 0
                    ) {
                        out += Access.NEARBY
                    }
            }
        }
        return out
    }

    /** Device-wide location switch (LocationManager.isLocationEnabled, API 28). */
    fun locationOn(ctx: Context): Boolean = try {
        ctx.getSystemService(LocationManager::class.java).isLocationEnabled
    } catch (_: Exception) {
        false
    }

    /** Time zone ID and the country it belongs to ("Europe/London", "GB"); region null if unknown. */
    fun timeZone(): Pair<String, String?> {
        val id = TimeZone.getDefault().id
        val region = try {
            android.icu.util.TimeZone.getRegion(id)
        } catch (_: Exception) {
            null
        }
        return id to region?.takeIf { it.length == 2 }
    }

    /** "UK" in a config file name is ISO 3166 "GB". */
    fun isoRegion(cc: String) = if (cc == "UK") "GB" else cc

    /**
     * Language to suggest for an app routed to [cc]: the TV's own language
     * with that country's region (English (United Kingdom) for UK), so the
     * app reads the routed country without switching to a language you
     * don't read.
     */
    fun suggestedLanguage(cc: String): Locale = Locale.Builder()
        .setLanguage(Locale.getDefault().language).setRegion(isoRegion(cc)).build()

    // ---- Strict mode: off unless you turn it on ----

    private fun strictFlag(ctx: Context) = File(ctx.filesDir, "strict_location")

    fun strict(ctx: Context) = strictFlag(ctx).isFile

    fun setStrict(ctx: Context, on: Boolean) {
        if (on) strictFlag(ctx).replaceText("1") else strictFlag(ctx).delete()
    }
}
