package io.github.legogit007.tvrouter.ui

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.heightIn
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isFocused
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.legogit007.tvrouter.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The screen on a device, driven with D-pad keys as a remote would. Covers
 * what the JVM screenshot tests can't: focus, key handling and Back.
 */
@RunWith(AndroidJUnit4::class)
class RouterScreenTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val actions = RecordingActions()
    private var state by mutableStateOf(UiState())
    private var stats = LiveStats()
    private var log by mutableStateOf(emptyList<String>())

    /** [height]: a shorter screen than the device's, so what fits doesn't depend on the device. */
    private fun show(initial: UiState, fontScale: Float = 1f, height: Dp = Dp.Unspecified) {
        state = initial
        rule.setContent {
            CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, fontScale)) {
                TvRouterTheme {
                    Box(Modifier.heightIn(max = height)) { RouterScreen(state, { stats }, { log }, actions) }
                }
            }
        }
    }

    private fun change(new: UiState) {
        rule.runOnUiThread { state = new }
        rule.waitForIdle()
    }

    /** Fails unless the focused control shows [text] (a row's title or its second line). */
    private fun assertFocusOn(text: String): SemanticsNodeInteraction = rule.onNode(isFocused()).assert(hasText(text)).assertIsDisplayed()

    private fun assertPane(title: String) = rule.onNode(isHeading() and hasText(title)).assertIsDisplayed()

    @OptIn(ExperimentalTestApi::class)
    private fun press(key: Key) {
        rule.onRoot().performKeyInput { pressKey(key) }
        rule.waitForIdle()
    }

    private fun back() {
        rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
        rule.waitForIdle()
    }

    /** Down until [text] has focus. */
    private fun downTo(text: String) {
        repeat(40) {
            if (rule.onAllNodes(isFocused() and hasText(text)).fetchSemanticsNodes().isNotEmpty()) return
            press(Key.DirectionDown)
        }
        fail("never reached $text")
    }

    @Test
    fun firstRunStartsOnGetStarted() {
        show(UiState(loaded = true))
        assertFocusOn("Get started")
    }

    @Test
    fun setUpTvStartsOnYourApps() {
        show(running())
        assertFocusOn("Your apps")
    }

    @Test
    fun okOnAppOpensDetailAndBackReturnsToRow() {
        show(running())
        press(Key.DirectionRight)
        assertFocusOn("News Player")
        press(Key.DirectionDown)
        assertFocusOn("Sport Live")
        press(Key.DirectionCenter)
        assertPane("Sport Live")
        assertFocusOn(countryName("NZ"))
        back()
        assertFocusOn("Sport Live")
        back()
        assertFocusOn("Your apps")
        press(Key.DirectionRight)
        assertFocusOn("Sport Live")
    }

    @Test
    fun leftFromDetailReturnsToRail() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionCenter, Key.DirectionLeft).forEach(::press)
        assertFocusOn("Your apps")
    }

    @Test
    fun selectInPanePicksCountry() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        assertFocusOn(countryName("GB"))
        // Options in order: Normal connection, then each country (NZ, GB).
        press(Key.DirectionUp)
        assertFocusOn(countryName("NZ"))
        press(Key.DirectionUp)
        assertFocusOn("Normal connection")
        press(Key.DirectionCenter)
        assertEquals(listOf("setCountry com.example.news null"), actions.calls)
    }

    @Test
    fun yourAppsWithNoAppsLandsOnAdd() {
        show(running().copy(apps = emptyList()))
        downTo("Your apps")
        press(Key.DirectionRight)
        assertFocusOn("Add an app")
    }

    @Test
    fun addingAppLandsOnItsCountryList() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionUp).forEach(::press)
        assertFocusOn("Add an app")
        press(Key.DirectionCenter)
        assertPane("Add an app")
        assertFocusOn("Films")
        press(Key.DirectionCenter)
        assertEquals(listOf("addApp com.example.films"), actions.calls)
        change(state.copy(apps = state.apps + state.candidates, candidates = emptyList()))
        assertPane("Films")
        assertFocusOn("Normal connection")
        back()
        assertFocusOn("Films")
    }

    @Test
    fun removingAppLandsOnTheNextOne() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        downTo(rule.activity.getString(R.string.remove_from_list))
        press(Key.DirectionCenter)
        assertEquals(listOf("removeApp com.example.news"), actions.calls)
        change(state.copy(apps = state.apps.drop(1)))
        assertPane("Your apps")
        assertFocusOn("Sport Live")
    }

    @Test
    fun openAppThatDisappearsReturnsToList() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionDown, Key.DirectionCenter).forEach(::press)
        assertPane("Sport Live")
        change(state.copy(apps = state.apps.filter { it.label != "Sport Live" }))
        assertPane("Your apps")
        assertFocusOn("Music")
    }

    @Test
    fun getStartedStepOpensItsPaneAndBackReturnsToItsRow() {
        show(UiState(loaded = true))
        listOf(Key.DirectionRight, Key.DirectionDown, Key.DirectionCenter).forEach(::press)
        assertPane("Add an app")
        back()
        assertFocusOn("Add an app")
        back()
        assertFocusOn("Your apps")
    }

    /** Six countries: the chosen one starts below the bottom of the pane. */
    @Test
    fun openingAnAppLandsOnItsCountryHoweverFarDown() {
        val s = running()
        show(
            s.copy(
                countries = listOf("AU", "CA", "FR", "JP", "NZ", "US"),
                apps = s.apps.map { it.copy(country = "US") }
            )
        )
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        assertFocusOn(countryName("US"))
    }

    /** The message about a country that failed says to choose another one: that must not land on Normal connection. */
    @Test
    fun openingABlockedAppBelowAMessageLandsOnItsCountry() {
        val s = running()
        stats = LiveStats(blockedByPkg = s.apps.associate { it.pkg to 12L })
        show(
            s.copy(
                apps = s.apps.map { if (it.country == "GB") it.copy(blocked = true) else it },
                notice = rule.activity.getString(R.string.notice_countries_failed, "United Kingdom")
            )
        )
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        assertPane("News Player")
        assertFocusOn(countryName("GB"))
    }

    @Test
    fun downFromAMessageStaysInTheAppsPane() {
        show(running().copy(notice = "Something happened"))
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        repeat(4) { press(Key.DirectionUp) }
        assertFocusOn("Something happened")
        press(Key.DirectionDown)
        assertPane("News Player")
        assertFocusOn("Normal connection")
    }

    @Test
    fun backFromAddLandsOnAdd() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionUp, Key.DirectionCenter).forEach(::press)
        assertFocusOn("Films")
        back()
        assertPane("Your apps")
        assertFocusOn("Add an app")
    }

    @Test
    fun backLandsOnAnAppAddedFarDownTheList() {
        val s = running()
        show(s.copy(apps = List(9) { s.apps[0].copy(pkg = "com.example.app$it", label = "App $it") }))
        listOf(Key.DirectionRight, Key.DirectionUp, Key.DirectionCenter, Key.DirectionCenter).forEach(::press)
        change(state.copy(apps = state.apps + s.candidates, candidates = emptyList()))
        assertPane("Films")
        back()
        assertFocusOn("Films")
    }

    @Test
    fun removingTheOnlyAppLandsOnAdd() {
        val s = running()
        show(s.copy(apps = s.apps.take(1)))
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        downTo(rule.activity.getString(R.string.remove_from_list))
        press(Key.DirectionCenter)
        change(state.copy(apps = emptyList()))
        assertPane("Your apps")
        assertFocusOn("Add an app")
    }

    @Test
    fun dismissingANoticeReturnsToTheAppsPane() {
        show(running().copy(notice = "Something happened"))
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        assertPane("News Player")
        repeat(4) { press(Key.DirectionUp) }
        assertFocusOn("Something happened")
        press(Key.DirectionCenter)
        change(state.copy(notice = null))
        assertPane("News Player")
        // The last row focus was on, on the way up.
        assertFocusOn("Normal connection")
    }

    /** The second Back comes before the list it returns to is laid out. */
    @Test
    fun twoQuickBacksEndOnTheRail() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        rule.mainClock.autoAdvance = false
        repeat(2) {
            rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
            rule.mainClock.advanceTimeByFrame()
        }
        rule.mainClock.advanceTimeBy(1000)
        rule.mainClock.autoAdvance = true
        rule.waitForIdle()
        assertFocusOn("Your apps")
    }

    /** Until routing has been turned on once, the last step stays in sight. */
    @Test
    fun getStartedStaysUntilRoutingHasBeenOn() {
        show(running().copy(routingOn = false, phase = RoutingPhase.OFF, vpnAllowed = false))
        assertFocusOn("Get started")
        change(state.copy(routingOn = true, phase = RoutingPhase.ON, vpnAllowed = true))
        rule.onAllNodesWithText("Get started").assertCountEquals(0)
        assertFocusOn("Routing")
    }

    @Test
    fun switchesAndChoicesSayTheirState() {
        show(running())
        press(Key.DirectionUp)
        assertFocusOn("Routing").assertIsOn().assertIsSelected()
        press(Key.DirectionRight)
        assertFocusOn("Block ads and trackers").assertIsOn().assertIsSelected()
        back()
        listOf(Key.DirectionDown, Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        assertFocusOn(countryName("GB")).assertIsSelected()
        press(Key.DirectionUp)
        assertFocusOn(countryName("NZ")).assertIsNotSelected()
    }

    /** The server stopped answering: the app has no network, whatever routing says. */
    @Test
    fun appOnASilentServerDoesNotLookConnected() {
        stats = LiveStats(notResponding = listOf("GB"))
        show(running())
        rule.onNode(hasContentDescription("News Player, routed via United Kingdom")).assertDoesNotExist()
        rule.onNode(hasContentDescription("Sport Live, routed via New Zealand")).assertExists()
        assertEquals("Routing on · 1 app without network", pillText(state, rule.activity.resources, listOf("GB")))
    }

    /** Only the DNS server in the proxy link is silent: the app's pane blames that, not the country's server. */
    @Test
    fun silentLinkDnsIsNotBlamedOnTheProxy() {
        stats = LiveStats(notResponding = listOf("GB"), dnsNotResponding = listOf("GB"))
        show(running())
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        rule.onNodeWithText(rule.activity.getString(R.string.route_help_dns_not_responding, countryName("GB"))).assertExists()
        rule.onNodeWithText(rule.activity.getString(R.string.route_help_not_responding, countryName("GB"))).assertDoesNotExist()
    }

    /** The line at the top of an app's pane follows the choice that has focus, and returns to the real one. */
    @Test
    fun routeIsAimedAtTheFocusedChoice() {
        show(running())
        listOf(Key.DirectionRight, Key.DirectionCenter).forEach(::press)
        val gb = countryName("GB")
        val nz = countryName("NZ")
        rule.onAllNodesWithText(gb).assertCountEquals(2) // the line and its row
        press(Key.DirectionUp)
        rule.onAllNodesWithText(gb).assertCountEquals(1)
        rule.onAllNodesWithText(nz).assertCountEquals(2)
        assertEquals(emptyList<String>(), actions.calls)
        press(Key.DirectionDown)
        rule.onAllNodesWithText(gb).assertCountEquals(2)
    }

    /** A country whose tunnel never started isn't "Not in use" while an app is set to it. */
    @Test
    fun failedCountrySaysSo() {
        val s = running()
        stats = LiveStats(tunnels = mapOf("GB" to 5L))
        show(s.copy(apps = s.apps.map { if (it.country == "NZ") it.copy(blocked = true) else it }))
        press(Key.DirectionDown)
        rule.onAllNodesWithText(rule.activity.getString(R.string.country_failed), substring = true).assertCountEquals(1)
        rule.onAllNodesWithText(rule.activity.getString(R.string.country_unused), substring = true).assertCountEquals(0)
    }

    /** One app stopped by strict mode doesn't break the country's line while others on it still connect. */
    @Test
    fun countryLineBreaksOnlyWhenEveryAppOnItIsBlocked() {
        val app = running().apps[0]
        val private = app.copy(pkg = "com.example.other", blockedPrivacy = true)
        fun group(vararg apps: UiApp) = routeGroups(apps.toList(), true, RoutingPhase.ON, emptyList()).single().state
        assertEquals(RouteState.CONNECTED, group(private, app))
        assertEquals(RouteState.BLOCKED_PRIVACY, group(private))
    }

    @Test
    fun routingRowTogglesRouting() {
        show(running())
        press(Key.DirectionUp)
        assertFocusOn("Routing")
        press(Key.DirectionCenter)
        assertEquals(listOf("toggleRouting"), actions.calls)
    }

    @Test
    fun downReachesEveryRailRow() {
        show(running())
        for (row in listOf("Countries", "Privacy check", "Permissions", "Diagnostics")) {
            press(Key.DirectionDown)
            assertFocusOn(row)
        }
    }

    /** Get started and a second line on every row that can have one: the most the rail ever holds. */
    @Test
    fun railFitsWithoutScrolling() {
        val s = running()
        show(
            s.copy(
                apps = s.apps.map { it.copy(country = null) },
                update = s.update.copy(available = "0.22.0")
            )
        )
        val bottom = rule.onRoot().getBoundsInRoot().bottom
        for (row in listOf("Get started", "Routing", "Your apps", "Countries", "Privacy check", "Permissions", "Diagnostics")) {
            val box = rule.onNode(hasClickAction() and hasText(row)).assertIsDisplayed().getBoundsInRoot()
            assertTrue("$row ends at ${box.bottom} of $bottom", box.bottom <= bottom)
        }
    }

    @Test
    fun appRowReadsAsOnePhrase() {
        show(running().copy(apps = listOf(running().apps[0], running().apps[1].copy(blocked = true))))
        rule.onNode(hasContentDescription("News Player, routed via United Kingdom")).assertExists()
        rule.onNode(hasContentDescription("Sport Live, Blocked · New Zealand isn’t connected")).assertExists()
    }

    @Test
    fun countriesInUseComeFirstAndNameTheirApps() {
        show(running().copy(countries = listOf("FR", "NZ", "GB")))
        listOf(Key.DirectionDown, Key.DirectionRight).forEach(::press)
        assertFocusOn(countryName("NZ"))
        assertFocusOn("Used by Sport Live")
        rule.onAllNodesWithText("In use").assertCountEquals(1)
        press(Key.DirectionDown)
        assertFocusOn(countryName("GB"))
        press(Key.DirectionDown)
        assertFocusOn(countryName("FR"))
        press(Key.DirectionDown)
        assertFocusOn("Back up with phone")
    }

    @Test
    fun notesUnderCountriesScrollIntoView() {
        show(running().copy(psk = mapOf("NZ" to (1 to 2), "GB" to (1 to 1))))
        downTo("Countries")
        press(Key.DirectionRight)
        downTo("Location check")
        // The last control: its explanation takes half the pane, so the notes under it start out of view.
        for (note in listOf(R.string.country_quantum_caveat, R.string.country_psk_howto)) {
            press(Key.DirectionDown)
            val row = assertFocusOn(rule.activity.getString(note))
            assertEquals("cut off", row.getUnclippedBoundsInRoot(), row.getBoundsInRoot())
        }
        press(Key.DirectionUp)
        press(Key.DirectionUp)
        assertFocusOn("Location check")
    }

    @Test
    fun socks5CountrySaysItIsNotEncrypted() {
        show(running().copy(proxies = mapOf("NZ" to ConfigCount(socks5 = 1), "GB" to ConfigCount(shadowsocks = 1))))
        downTo("Countries")
        press(Key.DirectionRight)
        rule.onAllNodesWithText(rule.activity.getString(R.string.country_socks5), substring = true).assertCountEquals(1)
        downTo("Location check")
        press(Key.DirectionDown)
        assertFocusOn(rule.activity.getString(R.string.socks5_warning))
    }

    /**
     * Down through the focused [text], which is taller than its space, to its
     * end without skipping any of it; then Up to its start. Both ends come
     * clear of the list's faded edges, unless the list ends there ([last]).
     */
    private fun assertReadsToBothEnds(text: String, last: Boolean = false) {
        val row = rule.onNode(hasText(text))
        fun all() = row.getUnclippedBoundsInRoot()
        fun seen() = row.getBoundsInRoot()
        val bottomEdge = seen().bottom
        val start = all().top
        assertTrue("fits, so nothing is tested", all().bottom > bottomEdge + 1.dp)
        var topEdge = 0.dp
        for ((key, atEnd) in listOf<Pair<Key, () -> Boolean>>(
            Key.DirectionDown to { all().bottom <= seen().bottom + 1.dp },
            Key.DirectionUp to { all().top >= seen().top - 1.dp }
        )) {
            var presses = 0
            if (key == Key.DirectionUp) {
                topEdge = seen().top
                assertTrue("start still in view, so nothing is tested", all().top < topEdge - 1.dp)
            }
            while (!atEnd()) {
                assertTrue("never reached the end", presses++ < 60)
                val top = all().top
                val space = seen().bottom - seen().top
                press(key)
                assertFocusOn(text)
                val moved = if (all().top > top) all().top - top else top - all().top
                assertTrue("skipped some: moved $moved of $space", moved < space)
            }
            if (key == Key.DirectionUp) {
                assertTrue("start under the fade", all().top >= topEdge + 23.dp)
                assertTrue("start under the fade on arrival", start >= topEdge + 23.dp)
            } else if (!last) {
                assertTrue("end under the fade", all().bottom <= bottomEdge - 23.dp)
            }
        }
    }

    @Test
    fun noteTallerThanItsSpaceScrolls() {
        show(running().copy(psk = mapOf("NZ" to (1 to 2))), fontScale = 2f, height = 440.dp)
        downTo("Countries")
        press(Key.DirectionRight)
        downTo("Location check")
        press(Key.DirectionDown)
        val note = rule.activity.getString(R.string.country_psk_howto)
        assertFocusOn(note)
        assertReadsToBothEnds(note, last = true)
    }

    /** With a message showing, the last note starts above the rail's top row, which is then below it for a focus search. */
    @Test
    fun downAtTheEndOfAPaneStaysInIt() {
        show(running().copy(psk = mapOf("NZ" to (1 to 2)), notice = "Something happened"), fontScale = 2f)
        downTo("Countries")
        press(Key.DirectionRight)
        val note = rule.activity.getString(R.string.country_psk_howto)
        downTo(note)
        repeat(8) {
            press(Key.DirectionDown)
            assertFocusOn(note)
        }
    }

    @Test
    fun longReleaseNotesScroll() {
        val notes = (1..46).joinToString("\n") { "Change $it in this release, and what it means for you." }
        show(running().let { it.copy(update = it.update.copy(available = "9.9.9", canInstall = true, notes = notes)) })
        downTo("Diagnostics")
        press(Key.DirectionRight)
        downTo(notes)
        assertReadsToBothEnds(notes)
        // At the end, Down moves on.
        repeat(20) { press(Key.DirectionDown) }
        rule.onNode(isFocused()).assert(!hasText(notes))
    }

    @Test
    fun pillSaysWhatNeedsYou() {
        val res = rule.activity.resources
        val s = running()
        val review = s.copy(privacy = s.privacy.copy(locationOn = true))
        val blocked = s.apps.map { it.copy(blocked = true) }
        assertEquals("Routing on", pillText(s, res))
        assertEquals("Routing on · 1 to review", pillText(review, res))
        assertEquals("2 apps without network · 1 to review", pillText(review.copy(apps = blocked), res))
        assertEquals("Routing off", pillText(review.copy(routingOn = false, phase = RoutingPhase.OFF), res))
    }

    /** Lines draw when routing turns on, are whole at the end however fast it's toggled, and are whole at launch. */
    @Test
    fun linesDrawWhenRoutingTurnsOn() {
        var phase by mutableStateOf(RoutingPhase.ON)
        lateinit var reveal: RouteReveal
        rule.setContent { reveal = rememberRouteReveal(true, phase) }
        rule.waitForIdle()
        assertEquals(1f, reveal.progress(0), 0f)
        rule.mainClock.autoAdvance = false
        fun to(p: RoutingPhase, ms: Long) {
            rule.runOnUiThread { phase = p }
            rule.mainClock.advanceTimeBy(ms)
        }
        to(RoutingPhase.OFF, 100)
        to(RoutingPhase.ON, 150)
        assertTrue(reveal.progress(0) in 0.01f..0.99f)
        assertEquals(0f, reveal.progress(8), 0f)
        to(RoutingPhase.OFF, 50)
        to(RoutingPhase.ON, 1000)
        assertEquals(1f, reveal.progress(8), 0f)
    }

    /** From the rail: Diagnostics, then its How it works row. */
    private fun openHowItWorks() {
        show(running())
        downTo("Diagnostics")
        press(Key.DirectionRight)
        downTo("How it works")
        press(Key.DirectionCenter)
    }

    /** How it works has a page of its own: Down reaches its last line, Up its first, and Back returns to its row. */
    @Test
    fun howItWorksOpensScrollsAndGoesBack() {
        openHowItWorks()
        assertPane("How it works")
        val firstLine = hasText(rule.activity.getString(R.string.routing_explainer))
        val lastLine = hasText(rule.activity.getString(R.string.countries_howto_after))
        rule.onNode(firstLine).assertIsDisplayed()
        var presses = 0
        while (rule.onAllNodes(lastLine).fetchSemanticsNodes().isEmpty() && presses++ < 40) press(Key.DirectionDown)
        repeat(3) { press(Key.DirectionDown) }
        rule.onNode(lastLine).assertIsDisplayed()
        repeat(presses + 6) { press(Key.DirectionUp) }
        rule.onNode(firstLine).assertIsDisplayed()
        back()
        assertFocusOn("How it works")
        assertPane("Diagnostics")
        back()
        assertFocusOn("Diagnostics")
    }

    /** Its texts are on that page only: in Diagnostics the log comes straight after the tools. */
    @Test
    fun diagnosticsGoesFromTheToolsToTheLog() {
        show(running())
        downTo("Diagnostics")
        press(Key.DirectionRight)
        downTo("Licences")
        press(Key.DirectionDown)
        rule.onNode(isHeading() and hasText("Log")).assertIsDisplayed()
        rule.onAllNodesWithText(rule.activity.getString(R.string.routing_explainer)).assertCountEquals(0)
    }

    /** Clear log is under the Log heading, next to the lines it clears, and keeps focus once they're gone. */
    @Test
    fun clearLogIsWithTheLog() {
        log = listOf("Routing on.")
        show(running())
        downTo("Diagnostics")
        press(Key.DirectionRight)
        downTo("Licences")
        press(Key.DirectionDown)
        assertFocusOn("Clear log")
        press(Key.DirectionDown)
        assertFocusOn("Routing on.")
        press(Key.DirectionUp)
        rule.runOnUiThread { log = emptyList() }
        rule.waitForIdle()
        assertFocusOn("Clear log")
    }

    /** From the rail: Diagnostics, its Licences row, then the list of licences. */
    private fun openLicences() {
        show(running())
        downTo("Diagnostics")
        press(Key.DirectionRight)
        downTo("Licences")
        press(Key.DirectionCenter)
        rule.waitUntil(5_000) { rule.onAllNodes(isFocused() and hasText("TV Router’s licence")).fetchSemanticsNodes().isNotEmpty() }
    }

    @Test
    fun licencesOpenAndBackReturnsLevelByLevel() {
        openLicences()
        assertPane("Licences")
        downTo("WireGuard-go")
        press(Key.DirectionCenter)
        assertPane("WireGuard-go")
        rule.onNode(hasText("Copyright (C) 2017-2025 WireGuard LLC", substring = true)).assertIsDisplayed()
        back()
        assertFocusOn("WireGuard-go")
        back()
        assertFocusOn("Licences")
        assertPane("Diagnostics")
        back()
        assertFocusOn("Diagnostics")
        press(Key.DirectionRight)
        assertFocusOn("Licences")
    }

    /** The longest text, the GPL: Down reaches its last line, and Up its first. */
    @Test
    fun licenceTextScrollsToBothEnds() {
        openLicences()
        press(Key.DirectionCenter)
        assertPane("TV Router’s licence")
        val firstLine = hasText("Copyright © 2026 legogit007", substring = true)
        val lastLine = hasText("why-not-lgpl.html", substring = true)
        rule.onNode(firstLine).assertIsDisplayed()
        var presses = 0
        while (rule.onAllNodes(lastLine).fetchSemanticsNodes().isEmpty() && presses++ < 150) press(Key.DirectionDown)
        repeat(3) { press(Key.DirectionDown) }
        rule.onNode(lastLine).assertIsDisplayed()
        repeat(presses + 6) { press(Key.DirectionUp) }
        rule.onNode(firstLine).assertIsDisplayed()
        press(Key.DirectionLeft)
        assertFocusOn("Diagnostics")
    }

    /** Top edge of the info strip's text, while it shows [explanation]. */
    private fun stripTop(explanation: Int) =
        rule.onNodeWithText(rule.activity.getString(explanation), useUnmergedTree = true).getUnclippedBoundsInRoot().top.value

    private fun showRoutingPane() {
        show(running().copy(adJumpAccess = true))
        press(Key.DirectionUp) // to Routing
        press(Key.DirectionRight)
        assertFocusOn("Block ads and trackers")
    }

    /** After a long explanation the info strip goes back to the size a shorter one needs. */
    @Test
    fun infoStripShrinksAfterALongExplanation() {
        showRoutingPane()
        downTo("Update lists now")
        val short = stripTop(R.string.update_lists_info)
        press(Key.DirectionUp)
        val long = stripTop(R.string.auto_lists_info)
        assertTrue("strip top $long isn't above $short", long < short - 1f)
        press(Key.DirectionDown)
        assertEquals(short, stripTop(R.string.update_lists_info), 0.5f)
    }

    /** The strip eases to its new size rather than jumping there. */
    @OptIn(ExperimentalTestApi::class)
    @Test
    fun infoStripEasesToItsNewSize() {
        showRoutingPane()
        downTo("Update lists now")
        val short = stripTop(R.string.update_lists_info)
        press(Key.DirectionUp)
        val long = stripTop(R.string.auto_lists_info)
        rule.mainClock.autoAdvance = false
        rule.onRoot().performKeyInput { pressKey(Key.DirectionDown) }
        val tops = List(30) {
            rule.mainClock.advanceTimeByFrame()
            rule.onAllNodesWithText(rule.activity.getString(R.string.update_lists_info), useUnmergedTree = true)
                .fetchSemanticsNodes().firstOrNull()?.let { stripTop(R.string.update_lists_info) }
        }.filterNotNull()
        rule.mainClock.autoAdvance = true
        assertTrue("no size in between: $tops", tops.any { it > long + 1f && it < short - 1f })
        assertEquals(short, tops.last(), 0.5f)
    }

    /** However the strip's size changes, the focused row ends up whole and above it. */
    @Test
    fun focusedRowStaysAboveTheInfoStrip() {
        showRoutingPane()
        val rows = listOf(
            R.string.blocking_explainer,
            R.string.auto_lists_info,
            R.string.update_lists_info,
            R.string.adjump_explainer,
            R.string.block_site_info,
            R.string.local_devices_explainer
        )
        fun check(explanation: Int) {
            val row = rule.onNode(isFocused())
            val whole = row.getUnclippedBoundsInRoot()
            val seen = row.getBoundsInRoot()
            assertEquals("row cut off", (whole.bottom - whole.top).value, (seen.bottom - seen.top).value, 0.5f)
            assertTrue("row under the strip", whole.bottom.value <= stripTop(explanation))
        }
        check(rows.first())
        rows.drop(1).forEach {
            press(Key.DirectionDown)
            check(it)
        }
        rows.dropLast(1).reversed().forEach {
            press(Key.DirectionUp)
            check(it)
        }
    }

    /** Closing Block a site returns to its row, far below the pane's first one, and to the site just added. */
    @Test
    fun blockASiteReturnsToItsRow() {
        val s = running().copy(blockedSites = emptyList())
        show(s)
        press(Key.DirectionUp) // to Routing
        press(Key.DirectionRight)
        downTo("Block a site")
        change(s.copy(addingSite = true))
        change(s.copy(blockedSites = listOf("ads.example.com")))
        assertFocusOn("Block a site")
        press(Key.DirectionDown)
        assertFocusOn("ads.example.com")
    }

    /** From Your apps to Countries, and into [country]. */
    private fun openCountry(country: String) {
        show(running())
        downTo("Countries")
        press(Key.DirectionRight)
        downTo(countryName(country))
        press(Key.DirectionCenter)
        assertPane(countryName(country))
        assertFocusOn("Main config")
    }

    @Test
    fun spareCanBecomeTheMainConfig() {
        openCountry("NZ")
        press(Key.DirectionDown)
        assertFocusOn("Spare 1")
        press(Key.DirectionCenter)
        assertFocusOn("Make this the main config")
        press(Key.DirectionCenter)
        assertEquals("makeMain NZ 1 7", actions.calls.last())
        // Done: the country's own pane, on the config that is the main one now.
        val s = running()
        change(s.copy(configs = s.configs + ("NZ" to CountryConfigs(9, s.configs.getValue("NZ").list.reversed()))))
        assertPane(countryName("NZ"))
        assertFocusOn("Main config")
        back()
        assertFocusOn(countryName("NZ"))
    }

    @Test
    fun removingACountryAsksFirstAndLandsInCountries() {
        openCountry("NZ")
        downTo("Remove country")
        press(Key.DirectionCenter)
        assertFocusOn("Cancel")
        press(Key.DirectionCenter)
        assertFocusOn("Remove country")
        assertTrue(actions.calls.none { it.startsWith("removeConfig") })
        press(Key.DirectionCenter)
        press(Key.DirectionDown)
        assertFocusOn("Remove")
        press(Key.DirectionCenter)
        assertEquals(listOf("removeConfig NZ null 7"), actions.calls.filter { it.startsWith("removeConfig") })
        val s = running()
        change(s.copy(countries = listOf("GB"), configs = s.configs - "NZ"))
        assertPane("Countries")
        assertFocusOn(countryName("GB"))
    }
}
