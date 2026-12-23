package io.github.legogit007.tvrouter

import io.github.legogit007.tvrouter.ui.ConfigCount
import io.github.legogit007.tvrouter.ui.PrivacyUi
import io.github.legogit007.tvrouter.ui.PskLine
import io.github.legogit007.tvrouter.ui.Speed
import io.github.legogit007.tvrouter.ui.countConfigs
import io.github.legogit007.tvrouter.ui.countryName
import io.github.legogit007.tvrouter.ui.formatBps
import io.github.legogit007.tvrouter.ui.formatBytes
import io.github.legogit007.tvrouter.ui.lastHeard
import io.github.legogit007.tvrouter.ui.newestFirst
import io.github.legogit007.tvrouter.ui.pskLine
import io.github.legogit007.tvrouter.ui.shownDown
import io.github.legogit007.tvrouter.ui.toReview
import io.github.legogit007.tvrouter.ui.tzMismatch
import java.util.Locale
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class PureLogicTest {
    private lateinit var saved: Locale

    @Before fun englishLocale() {
        saved = Locale.getDefault()
        Locale.setDefault(Locale.UK)
    }

    @After fun restoreLocale() {
        Locale.setDefault(saved)
    }

    @Test fun pskLineByCoverage() {
        assertNull(pskLine(0, 0))
        assertEquals(PskLine(true, 0, 2), pskLine(2, 2))
        assertEquals(PskLine(false, 1, 2), pskLine(1, 2))
        assertEquals(PskLine(false, 1, 1), pskLine(0, 1))
        assertEquals(PskLine(false, 3, 3), pskLine(0, 3))
    }

    /** Proxies have no preshared keys: they're not counted as missing one, and a country with one is never quantum-resistant. */
    @Test fun pskLineBesideProxies() {
        fun line(vararg c: Pair<String, Boolean>) = countConfigs(c.toList()).pskLine()
        val keyed = "wireguard" to true
        val plain = "amneziawg" to false
        val ss = "shadowsocks" to false
        val socks = "socks5" to false
        val hy2 = "hysteria2" to false
        assertNull(line(ss))
        assertNull(line(socks, ss))
        assertNull(line(keyed, ss))
        assertNull(line(keyed, hy2))
        assertEquals(PskLine(false, 1, 1), line(plain, socks))
        assertEquals(PskLine(false, 1, 2), line(keyed, plain, ss))
        assertEquals(PskLine(true, 0, 1), line(keyed))
    }

    @Test fun configsAreCountedByKind() {
        assertEquals(
            ConfigCount(withPsk = 1, keyed = 2, shadowsocks = 1, socks5 = 2),
            countConfigs(listOf("wireguard" to true, "amneziawg" to false, "shadowsocks" to false, "socks5" to false, "socks5" to false))
        )
        assertEquals(5, ConfigCount(1, 2, 1, 2).total)
        val hy2 = countConfigs(listOf("hysteria2" to false, "socks5" to false))
        assertEquals(ConfigCount(socks5 = 1, hysteria2 = 1), hy2)
        assertEquals(2, hy2.proxies)
    }

    @Test fun proxiesHaveAnswersNotHandshakes() {
        assertEquals("handshake 5s ago", lastHeard("wireguard", 5))
        assertEquals("handshake none", lastHeard("amneziawg", -1))
        assertEquals("handshake 5s ago", lastHeard("", 5))
        assertEquals("last answer 5s ago", lastHeard("socks5", 5))
        assertEquals("last answer none", lastHeard("shadowsocks", -1))
        assertEquals("last answer 5s ago", lastHeard("hysteria2", 5))
    }

    @Test fun countryCodes() {
        for (ok in listOf("IN", "UK", "nz", " us ")) assertTrue(ok, ConfigStore.checkCountry(ok).length == 2)
        assertEquals("NZ", ConfigStore.checkCountry(" nz "))
        for (bad in listOf("", "I", "IND", "1N", "../", "DIRECT", "Ü1")) {
            assertFalse(bad, ConfigStore.isCountry(bad))
            try {
                ConfigStore.checkCountry(bad)
                throw AssertionError("$bad accepted")
            } catch (_: IllegalArgumentException) {}
        }
    }

    @Test fun ukIsIsoGb() {
        assertEquals("GB", Privacy.isoRegion("UK"))
        assertEquals("IN", Privacy.isoRegion("IN"))
        assertEquals("GB", Privacy.suggestedLanguage("UK").country)
        assertEquals("en", Privacy.suggestedLanguage("NZ").language)
    }

    @Test fun countryNames() {
        assertEquals("New Zealand", countryName("NZ"))
        assertEquals("India", countryName("IN"))
    }

    @Test fun speedsAndSizes() {
        assertEquals("999 bit/s", formatBps(999))
        assertEquals("480 kbit/s", formatBps(480_000))
        assertEquals("6.2 Mbit/s", formatBps(6_200_000))
        assertEquals("800 kB", formatBytes(800_000))
        assertEquals("35 MB", formatBytes(35_000_000))
        assertEquals("1.2 GB", formatBytes(1_200_000_000))
    }

    @Test fun shownDownloadSpeed() {
        assertNull("no sample yet", (null as Speed?).shownDown())
        assertNull("below 1 kbit/s isn't shown", Speed(999, 5_000_000, 0, 0).shownDown())
        assertEquals("1 kbit/s", Speed(1_000, 0, 0, 0).shownDown())
        assertEquals("6.2 Mbit/s", Speed(6_200_000, 0, 7, 8).shownDown())
    }

    @Test fun logNewestFirst() {
        val log = listOf("a", "b", "c")
        assertEquals(listOf("c", "b", "a"), (0 until 3).map { log.newestFirst(it) })
        assertEquals("same as asReversed()", log.asReversed().take(2), (0 until 2).map { log.newestFirst(it) })
        assertEquals("cleared log reads empty, no crash", "", emptyList<String>().newestFirst(0))
        assertEquals("", log.newestFirst(3))
    }

    @Test fun timeZoneCheck() {
        val homeTz = PrivacyUi(tzRegion = "JP")
        assertFalse("nothing routed: nothing to compare", homeTz.tzMismatch(emptySet()))
        assertTrue(homeTz.tzMismatch(setOf("UK", "US")))
        assertFalse(homeTz.tzMismatch(setOf("UK", "JP")))
        assertFalse("UK counts as GB", PrivacyUi(tzRegion = "GB").tzMismatch(setOf("UK")))
        assertFalse("unknown region: no warning", PrivacyUi(tzRegion = null).tzMismatch(setOf("UK")))
        assertEquals(2, PrivacyUi(locationOn = true, tzRegion = "JP").toReview(setOf("UK")))
    }

    /** What [NetworkMoves] says to each report; "vpn" is TV Router's own VPN. */
    private fun moves(vararg networks: String) = NetworkMoves<String>().run { networks.map { moved(it, it == "vpn") } }

    @Test fun firstNetworkIsNoMove() = assertEquals(listOf(false), moves("wifi"))

    @Test fun sameNetworkAgainIsNoMove() = assertEquals(listOf(false, false, false), moves("wifi", "wifi", "wifi"))

    @Test fun ownVpnComingAndGoingIsNoMove() {
        assertEquals(listOf(false, false, false, false, false), moves("wifi", "vpn", "wifi", "vpn", "wifi"))
        assertEquals("on at the start", listOf(false, false), moves("vpn", "wifi"))
    }

    @Test fun anotherNetworkIsAMove() = assertEquals(listOf(false, true, false, true), moves("wifi", "ethernet", "ethernet", "wifi"))

    @Test fun anotherNetworkAfterTheVpnIsAMove() = assertEquals(listOf(false, false, true), moves("wifi", "vpn", "ethernet"))
}
