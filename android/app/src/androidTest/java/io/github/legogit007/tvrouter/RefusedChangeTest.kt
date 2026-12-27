package io.github.legogit007.tvrouter

import android.content.Context
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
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
 * A change to which apps are in the VPN is tried again when Android fails to
 * make the interface for it. The earlier interface stays then, with the
 * earlier apps in it.
 *
 * Emulator only: on a TV this would take the VPN from the app you use.
 */
@RunWith(AndroidJUnit4::class)
class RefusedChangeTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context: Context = instrumentation.targetContext
    private val other = instrumentation.context.packageName // any installed app
    private val realEstablish = RouterVpnService.establish
    private val tries = AtomicInteger()

    @Volatile private var failing = false

    @Volatile private var broken = false

    @Volatile private var throwing = false
    private lateinit var screen: ActivityScenario<MainActivity>

    @Before fun routeTheTestApp() {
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
            when {
                failing -> null

                throwing -> error("Cannot set address")

                // The router can't take it.
                broken -> ParcelFileDescriptor.open(File("/dev/null"), ParcelFileDescriptor.MODE_READ_WRITE)

                else -> realEstablish(it)
            }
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
            removeTestApp()
            RouteStore(context).remove(TEST_APP)
            RouteStore(context).remove(other)
            Blocking.setHomeLevel(context, other, Blocking.Level.OFF)
            ConfigStore(context).delete("IN")
        }
    }

    @Test fun anAppWhoseCountryWasRemovedLeavesTheVpn() {
        RouteStore(context).set(other, "IN")
        startRouting()
        refuse { RouteStore(context).set(TEST_APP, null) }
        assertTrue("the earlier interface holds the app", inVpn(uidOf(TEST_APP)))
        shell("am start -W -n $TEST_APP/android.app.Activity") // Android cuts off apps in the background
        assertFalse("the app has no network", hasNetwork())
        failing = false
        waitFor("the app is out of the VPN", RETRY_MS) { !inVpn(uidOf(TEST_APP)) }
        waitFor("the app has network") { hasNetwork() }
        assertTrue("the other app stays in it", inVpn(uidOf(other)))
        assertNoMoreTries()
    }

    @Test fun anAppGivenBlockingJoinsTheVpn() {
        startRouting()
        refuse {
            RouteStore(context).add(other)
            Blocking.setHomeLevel(context, other, Blocking.Level.TRACKERS)
        }
        assertFalse("the earlier interface is without the app", inVpn(uidOf(other)))
        failing = false
        waitFor("the app is in the VPN", RETRY_MS) { inVpn(uidOf(other)) }
        waitFor("the app is filtered") { RoutingState.filteredHome == listOf(other) }
        assertNoMoreTries()
    }

    /** The change itself said that it failed; trying it again is not news. */
    @Test fun aRefusedChangeIsShownOnce() {
        RouteStore(context).set(other, "IN")
        startRouting()
        screen.moveToState(Lifecycle.State.CREATED) // a screen in front would take the notices
        refuse { RouteStore(context).set(TEST_APP, null) }
        val before = tries.get()
        waitFor("it was tried again twice", 2 * RETRY_MS) { tries.get() >= before + 2 }
        SystemClock.sleep(1_000) // what a try said is shown just after it
        assertEquals(1, timesShown())
    }

    /** Also when a try in between got an interface that the router couldn't take. */
    @Test fun aRefusalAfterAnInterruptionIsNotNews() {
        RouteStore(context).set(other, "IN")
        startRouting()
        screen.moveToState(Lifecycle.State.CREATED) // a screen in front would take the notices
        refuse { RouteStore(context).set(TEST_APP, null) }
        broken = true
        failing = false
        waitFor("the VPN was interrupted", RETRY_MS) { context.getString(R.string.notice_interrupted) in RoutingState.recentLog() }
        failing = true
        val before = refusals()
        waitFor("a later try was refused", RETRY_MS) { refusals() > before && RoutingState.phase == RoutingState.Phase.ON }
        SystemClock.sleep(1_000) // what a try said is shown just after it
        assertEquals(1, timesShown())
        broken = false
        failing = false
        waitFor("the app is out of the VPN", RETRY_MS) { !inVpn(uidOf(TEST_APP)) }
    }

    @Test fun theFailureLeavesTheScreenOnceTheChangeWorks() {
        startRouting()
        refuse { RouteStore(context).set(other, "IN") }
        val failure = context.getString(R.string.notice_update_failed)
        waitFor("the failure is on the screen") { failure in screenText() }
        failing = false
        waitFor("the other app is in the VPN", RETRY_MS) { inVpn(uidOf(other)) }
        waitFor("the failure is off the screen") { screenText().let { it.isNotEmpty() && failure !in it } }
    }

    /** The VPN is allowed here, so asking the user to allow it would lead nowhere. */
    @Test fun aStartThatFailsDoesNotBlameThePermission() {
        throwing = true
        screen = ActivityScenario.launch(MainActivity::class.java)
        send(RouterVpnService.ACTION_START)
        waitFor("the start failed") { context.getString(R.string.notice_start_failed) in RoutingState.recentLog() }
        assertFalse("the permission is blamed", context.getString(R.string.notice_vpn_not_allowed) in RoutingState.recentLog())
    }

    private fun startRouting() {
        screen = ActivityScenario.launch(MainActivity::class.java) // Android starts a VPN service only for an app in front
        send(RouterVpnService.ACTION_START)
        waitFor("routing is on") { RoutingState.phase == RoutingState.Phase.ON }
        waitFor("the app is in the VPN") { inVpn(uidOf(TEST_APP)) }
    }

    /** Makes [change] while Android refuses new interfaces, and waits until it has failed. */
    private fun refuse(change: () -> Unit) {
        failing = true
        change()
        send(RouterVpnService.ACTION_RESTART)
        waitFor("the change failed") { refusals() > 0 && RoutingState.phase == RoutingState.Phase.ON }
    }

    /** Whether the test app reaches the emulator's own gateway, which answers without internet. */
    private fun hasNetwork() = "1 received" in shell("run-as $TEST_APP ping -c 1 -W 1 10.0.2.2")

    private fun timesShown() = RoutingState.unseenRoutingNotices().count { it.line == context.getString(R.string.notice_update_failed) }

    /**
     * What TV Router's screen says; empty when another one is in front. TV
     * Router's is then brought back: the launcher may show a message of its own
     * over it, and notices wait until TV Router is in front again.
     */
    private fun screenText(): String {
        fun textOf(node: AccessibilityNodeInfo?): String =
            if (node == null) "" else "${node.text ?: ""}\n" + (0 until node.childCount).joinToString("") { textOf(node.getChild(it)) }
        val front = instrumentation.uiAutomation.rootInActiveWindow
        if (front != null && front.packageName != context.packageName) {
            // As the launcher does it, so that the open screen comes back rather than a second one.
            val screen = "${context.packageName}/${MainActivity::class.java.name}"
            shell("am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n $screen")
            return ""
        }
        return textOf(front).trim()
    }

    private fun refusals() = RoutingState.recentLog().count { "VPN not established" in it }

    private fun assertNoMoreTries() {
        val before = tries.get()
        SystemClock.sleep(RETRY_MS)
        assertEquals("the interface is made once", before, tries.get())
    }
}
