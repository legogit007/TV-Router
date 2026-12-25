package io.github.legogit007.tvrouter

import android.content.Context
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.Inet4Address
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import tvroute.Tvroute

/**
 * Routing hears about the home network while its own VPN is up. With
 * always-on VPN, Android starts routing at boot before the TV has a network,
 * so filtering for apps on the normal connection can only start afterwards.
 *
 * Emulator only: it takes the network away.
 */
@RunWith(AndroidJUnit4::class)
class LateNetworkTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val filtered = instrumentation.context.packageName // any installed app without a country
    private lateinit var screen: ActivityScenario<MainActivity>

    @Before fun takeTheNetworkAway() {
        assumeTrue("emulator only", Build.HARDWARE == "ranchu")
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN allowed", VpnService.prepare(context))
        RoutingState.clearLog()
        RouteStore(context).add(filtered)
        Blocking.setHomeLevel(context, filtered, Blocking.Level.TRACKERS)
        network(false)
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
            removeTestApp()
            RouteStore(context).remove(TEST_APP)
            RouteStore(context).remove(filtered)
            Blocking.setHomeLevel(context, filtered, Blocking.Level.OFF)
            ConfigStore(context).delete("IN")
            network(true)
        }
    }

    @Test fun filteringStartsWhenTheNetworkArrives() {
        addCountry()
        startRouting()
        network(true)
        waitFor("filtering has DNS servers") { filteringHasDns() }
        assertEquals(listOf(filtered), RoutingState.filteredHome)
    }

    /** Without a country, filtering is all there is to keep routing on. */
    @Test fun filteringAloneWaitsForTheNetwork() {
        startRouting()
        network(true)
        waitFor("filtering has DNS servers") { filteringHasDns() }
        assertEquals(listOf(filtered), RoutingState.filteredHome)
    }

    @Test fun tunnelsMoveToANewNetwork() {
        addCountry()
        startRouting()
        network(true)
        waitFor("filtering has DNS servers") { filteringHasDns() }
        network(false)
        RoutingState.clearLog() // losing Wi-Fi first can be a move of its own
        network(true)
        waitFor("tunnels moved") { RoutingState.recentLog().any { "tunnel(s) rebound" in it } }
    }

    private fun addCountry() {
        copyTestApp()
        installTestApp()
        ConfigStore(context).put("IN", DEAD_CONFIG)
        RouteStore(context).set(TEST_APP, "IN")
    }

    private fun startRouting() {
        screen = ActivityScenario.launch(MainActivity::class.java) // Android starts a VPN service only for an app in front
        send(RouterVpnService.ACTION_START)
        waitFor("routing is on") { RoutingState.phase == RoutingState.Phase.ON }
        assertTrue("filtering waits for DNS servers", filterSaid()?.contains("none yet") == true)
    }

    /** What the filter said last about the DNS servers it uses. */
    private fun filterSaid(): String? = RoutingState.recentLog().lastOrNull { "[DIRECT]" in it && "DNS" in it }

    /** The home network's own: the VPN's would lead lookups back into the VPN. */
    private fun filteringHasDns(): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val home = cm.getLinkProperties(cm.activeNetwork)?.dnsServers.orEmpty().filterIsInstance<Inet4Address>()
        val said = filterSaid() ?: return false
        return home.isNotEmpty() && home.all { it.hostAddress!! in said } && Tvroute.DNSIPv4 !in said
    }

    private fun network(on: Boolean) {
        val word = if (on) "enable" else "disable"
        shell("svc wifi $word")
        shell("svc data $word")
        // The Android TV image is on Ethernet, which has no shell command: this is
        // IEthernetManager.setEthernetEnabled, number 13 on Android 16. If the
        // number changes, the wait below fails.
        shell("service call ethernet 13 i32 ${if (on) 1 else 0}")
        val cm = context.getSystemService(ConnectivityManager::class.java)
        waitFor("network $word") { (cm.activeNetwork != null) == on }
    }
}
