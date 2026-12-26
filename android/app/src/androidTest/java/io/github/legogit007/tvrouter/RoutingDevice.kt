package io.github.legogit007.tvrouter

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Base64
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertTrue

// What the tests that turn routing on share.

internal const val TEST_APP = "io.github.legogit007.tvrouter.testapp"
private const val TEST_APK = "/data/local/tmp/tvrouter-testapp.apk"
private const val WAIT_MS = 20_000L
private val VPN = Regex("Transports: \\S*VPN")
private val UIDS = Regex(" Uids?: (\\d+|<[^>]*>)")
private val RANGE = Regex("(\\d+)(?:-(\\d+))?")

/** Longer than the service waits between its checks (30 s). */
internal const val RETRY_MS = 40_000L

/** A tunnel with a made-up key to an address nobody has: it comes up and never connects. */
internal val DEAD_CONFIG = Base64.encodeToString(ByteArray(32) { 1 }, Base64.NO_WRAP).let { key ->
    "[Interface]\nPrivateKey = $key\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n" +
        "[Peer]\nPublicKey = $key\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
}

/** Copies the test app to where the shell can install it, by way of a folder that both can use. */
internal fun copyTestApp() {
    val instrumentation = InstrumentationRegistry.getInstrumentation()
    val shared = File(instrumentation.targetContext.getExternalFilesDir(null), "testapp.apk")
    instrumentation.context.assets.open("testapp.apk").use { apk -> shared.outputStream().use { apk.copyTo(it) } }
    shell("cp ${shared.path} $TEST_APK")
    shared.delete()
}

internal fun installTestApp() {
    val said = shell("pm install $TEST_APK")
    assertTrue("installing: $said", "Success" in said)
}

internal fun removeTestApp() {
    shell("pm uninstall $TEST_APP")
    shell("rm $TEST_APK")
}

internal fun send(action: String) {
    val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    context.startService(Intent(context, RouterVpnService::class.java).setAction(action))
}

internal fun shell(command: String): String =
    ParcelFileDescriptor.AutoCloseInputStream(InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command))
        .use { it.readBytes().decodeToString() }

internal fun uidOf(pkg: String): Int =
    InstrumentationRegistry.getInstrumentation().targetContext.packageManager.getApplicationInfo(pkg, 0).uid

/** Whether Android's VPN is for [uid]: it names one uid alone, and several as ranges. */
internal fun inVpn(uid: Int): Boolean = shell("dumpsys connectivity").lineSequence()
    .filter { VPN in it }
    .flatMap { line -> UIDS.findAll(line).flatMap { RANGE.findAll(it.groupValues[1]) } }
    .any { uid in it.groupValues[1].toInt()..(it.groupValues[2].toIntOrNull() ?: it.groupValues[1].toInt()) }

internal fun network(on: Boolean) {
    val word = if (on) "enable" else "disable"
    shell("svc wifi $word")
    shell("svc data $word")
    // The Android TV image is on Ethernet, which has no shell command: this is
    // IEthernetManager.setEthernetEnabled, number 13 on Android 16. If the
    // number changes, the wait below fails.
    shell("service call ethernet 13 i32 ${if (on) 1 else 0}")
    val cm = InstrumentationRegistry.getInstrumentation().targetContext.getSystemService(ConnectivityManager::class.java)
    waitFor("network $word") { (cm.activeNetwork != null) == on }
}

internal fun waitFor(what: String, atMostMs: Long = WAIT_MS, met: () -> Boolean) {
    val end = SystemClock.elapsedRealtime() + atMostMs
    while (!met()) {
        assertTrue("$what; log: ${RoutingState.recentLog().takeLast(8)}", SystemClock.elapsedRealtime() < end)
        SystemClock.sleep(100)
    }
}
