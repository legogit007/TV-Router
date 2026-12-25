package io.github.legogit007.tvrouter

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Base64
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.After
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * An app with a country stays in the VPN when it is removed and installed
 * again while routing is on. Android gives it a new uid then, and a VPN is
 * made for uids, so without a new interface it would use the home connection.
 *
 * Emulator only: on a TV this would take the VPN from the app you use.
 */
@RunWith(AndroidJUnit4::class)
class ReinstallTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private lateinit var screen: ActivityScenario<MainActivity>

    @Before fun routeTheTestApp() {
        assumeTrue("emulator only", Build.HARDWARE == "ranchu")
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN allowed", VpnService.prepare(context))
        // By way of a folder that both this app and the shell can use.
        val shared = File(context.getExternalFilesDir(null), "testapp.apk")
        instrumentation.context.assets.open("testapp.apk").use { apk -> shared.outputStream().use { apk.copyTo(it) } }
        shell("cp ${shared.path} $APK")
        shared.delete()
        install()
        ConfigStore(context).put("IN", CONFIG)
        RouteStore(context).set(APP, "IN")
        screen = ActivityScenario.launch(MainActivity::class.java) // Android starts a VPN service only for an app in front
        send(RouterVpnService.ACTION_START)
        waitFor("routing is on") { RoutingState.phase == RoutingState.Phase.ON }
        waitFor("the app is in the VPN") { inVpn(uid()) }
    }

    @After fun cleanUp() {
        if (Build.HARDWARE != "ranchu") return
        if (::screen.isInitialized) {
            send(RouterVpnService.ACTION_STOP)
            waitFor("routing is off") { RoutingState.phase == RoutingState.Phase.OFF }
            screen.close()
        }
        shell("pm uninstall $APP")
        shell("rm $APK")
        RouteStore(context).remove(APP)
        ConfigStore(context).delete("IN")
    }

    @Test fun reinstalledAppIsInTheVpn() {
        repeat(3) {
            val before = uid()
            shell("pm uninstall $APP")
            install()
            assertNotEquals("Android gave it a new uid", before, uid())
            waitFor("the new uid is in the VPN") { inVpn(uid()) }
        }
    }

    /** The routes are applied again while no app with a country is installed. */
    @Test fun appThatComesBackLaterIsInTheVpn() {
        shell("pm uninstall $APP")
        waitFor("the app is gone") { !installed() }
        send(RouterVpnService.ACTION_RESTART)
        SystemClock.sleep(SETTLE_MS)
        install()
        waitFor("the new uid is in the VPN") { inVpn(uid()) }
    }

    private fun send(action: String) {
        context.startService(Intent(context, RouterVpnService::class.java).setAction(action))
    }

    private fun install() {
        val said = shell("pm install $APK")
        assertTrue("installing: $said", "Success" in said)
    }

    private fun uid(): Int = context.packageManager.getApplicationInfo(APP, 0).uid

    private fun installed(): Boolean = try {
        uid()
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    /** Whether Android's VPN is for [uid]: it names one uid alone, and several as ranges. */
    private fun inVpn(uid: Int): Boolean = shell("dumpsys connectivity").lineSequence()
        .filter { VPN in it }
        .flatMap { line -> UIDS.findAll(line).flatMap { RANGE.findAll(it.groupValues[1]) } }
        .any { uid in it.groupValues[1].toInt()..(it.groupValues[2].toIntOrNull() ?: it.groupValues[1].toInt()) }

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .use { it.readBytes().decodeToString() }

    private fun waitFor(what: String, met: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + WAIT_MS
        while (!met()) {
            assertTrue("$what; log: ${RoutingState.recentLog().takeLast(8)}", SystemClock.elapsedRealtime() < end)
            SystemClock.sleep(100)
        }
    }

    private companion object {
        const val APP = "io.github.legogit007.tvrouter.testapp"
        const val APK = "/data/local/tmp/tvrouter-testapp.apk"
        const val WAIT_MS = 20_000L
        const val SETTLE_MS = 2_000L
        val VPN = Regex("Transports: \\S*VPN")
        val UIDS = Regex(" Uids?: (\\d+|<[^>]*>)")
        val RANGE = Regex("(\\d+)(?:-(\\d+))?")

        /** A tunnel with a made-up key to an address nobody has: it comes up and never connects. */
        val CONFIG = Base64.encodeToString(ByteArray(32) { 1 }, Base64.NO_WRAP).let { key ->
            "[Interface]\nPrivateKey = $key\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n" +
                "[Peer]\nPublicKey = $key\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
        }
    }
}
