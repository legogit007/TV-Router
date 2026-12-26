package io.github.legogit007.tvrouter

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Local network access follows the home network and its switch even when
 * Android fails to make the VPN interface that should bring the change. The
 * earlier interface stays then, and what bypasses it is out of date.
 *
 * Emulator only: it takes the network away.
 */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 33)
class LocalRoutesTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val realEstablish = RouterVpnService.establish
    private val tries = AtomicInteger()

    @Volatile private var failing = false
    private lateinit var screen: ActivityScenario<MainActivity>

    @Before fun setUp() {
        assumeTrue("emulator only", Build.HARDWARE == "ranchu")
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN allowed", VpnService.prepare(context))
        RoutingState.clearLog()
        copyTestApp()
        installTestApp()
        ConfigStore(context).put("IN", DEAD_CONFIG)
        RouteStore(context).set(TEST_APP, "IN")
        RouterVpnService.establish = {
            tries.incrementAndGet()
            if (failing) null else realEstablish(it)
        }
    }

    @After fun cleanUp() {
        if (Build.HARDWARE != "ranchu") return
        try {
            if (::screen.isInitialized) {
                send(RouterVpnService.ACTION_STOP)
                waitFor("routing is off") { RoutingState.phase == RoutingState.Phase.OFF }
                screen.close()
            }
        } finally {
            RouterVpnService.establish = realEstablish
            network(true)
            LocalNetwork.setEnabled(context, false)
            removeTestApp()
            RouteStore(context).remove(TEST_APP)
            ConfigStore(context).delete("IN")
        }
    }

    @Test fun aFailedNetworkChangeIsTriedAgain() {
        LocalNetwork.setEnabled(context, true)
        network(false)
        startRouting()
        failing = true
        network(true)
        waitForFailure()
        assertFalse("the earlier interface knows no home network", homeBypassesVpn())
        failing = false
        waitFor("local routes are for this network", RETRY_MS) { homeBypassesVpn() }
        assertNoMoreTries()
    }

    @Test fun aFailedSwitchOffIsTriedAgain() {
        LocalNetwork.setEnabled(context, true)
        startRouting()
        waitFor("home traffic bypasses the VPN") { homeBypassesVpn() }
        failing = true
        LocalNetwork.setEnabled(context, false)
        send(RouterVpnService.ACTION_RESTART)
        waitForFailure()
        assertTrue("the earlier interface stays", homeBypassesVpn())
        failing = false
        waitFor("home traffic is in the VPN", RETRY_MS) { vpn() != null && homeSubnets().isNotEmpty() && !homeBypassesVpn() }
    }

    /** A failure is shown once, however often it is tried again, but one after a change that worked is news. */
    @Test fun aLaterFailureIsShown() {
        startRouting()
        screen.moveToState(Lifecycle.State.CREATED) // a screen in front would take the notices
        failing = true
        LocalNetwork.setEnabled(context, true) // without telling the service, so its own check finds it
        waitFor("the first failure is shown", RETRY_MS) { failureShown() }
        failing = false
        send(RouterVpnService.ACTION_RESTART)
        waitFor("the change worked") { homeBypassesVpn() && !failureShown() }
        failing = true
        LocalNetwork.setEnabled(context, false)
        waitFor("the later failure is shown", RETRY_MS) { failureShown() }
    }

    /** With none of its apps installed, no new interface is made, so there is nothing to try again. */
    @Test fun nothingIsTriedWithoutAnApp() {
        startRouting()
        shell("pm uninstall $TEST_APP")
        LocalNetwork.setEnabled(context, true)
        send(RouterVpnService.ACTION_RESTART)
        waitFor("the change was looked at") { looks() == 1 }
        SystemClock.sleep(RETRY_MS)
        assertEquals("looked at once", 1, looks())
        installTestApp()
        waitFor("home traffic bypasses the VPN") { homeBypassesVpn() }
    }

    private fun startRouting() {
        screen = ActivityScenario.launch(MainActivity::class.java) // Android starts a VPN service only for an app in front
        send(RouterVpnService.ACTION_START)
        waitFor("routing is on") { RoutingState.phase == RoutingState.Phase.ON }
    }

    /** Until a try has failed and the network has nothing more to say, which would bring a try of its own. */
    private fun waitForFailure() {
        val before = tries.get()
        waitFor("a try failed") { RoutingState.recentLog().any { "VPN not established" in it } }
        var seen = before
        var since = SystemClock.elapsedRealtime()
        waitFor("the network has settled") {
            if (tries.get() != seen) {
                seen = tries.get()
                since = SystemClock.elapsedRealtime()
            }
            SystemClock.elapsedRealtime() - since > SETTLE_MS
        }
    }

    private fun assertNoMoreTries() {
        SystemClock.sleep(SETTLE_MS)
        val before = tries.get()
        SystemClock.sleep(RETRY_MS)
        assertEquals("the interface is made once", before, tries.get())
    }

    private fun failureShown() = RoutingState.unseenRoutingNotices().any { it.line == context.getString(R.string.notice_update_failed) }

    private fun looks() = RoutingState.recentLog().count { "No app with a country or blocking is installed now" in it }

    /** Whether Android sends the home network's subnet around the VPN. */
    private fun homeBypassesVpn(): Boolean {
        val home = homeSubnets()
        val around = vpn()?.routes.orEmpty().filter { it.type == RouteInfo.RTN_THROW }.map { it.destination }
        // Android's own ranges bypass it whenever local access works at all.
        return home.isNotEmpty() && around.containsAll(home) && around.any { it.contains(InetAddress.getByName("224.0.0.251")) }
    }

    private fun homeSubnets() = cm.getLinkProperties(cm.activeNetwork)?.linkAddresses.orEmpty()
        .map { it.address to it.prefixLength }.let(LocalNetwork::homeSubnets)

    @Suppress("DEPRECATION") // the only list that has a VPN without a callback
    private fun vpn(): LinkProperties? = cm.allNetworks
        .firstOrNull { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
        ?.let(cm::getLinkProperties)

    private companion object {
        const val SETTLE_MS = 5_000L

        /** Longer than the service waits between its checks (30 s). */
        const val RETRY_MS = 40_000L
    }
}
