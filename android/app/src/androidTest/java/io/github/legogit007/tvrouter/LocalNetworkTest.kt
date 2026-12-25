package io.github.legogit007.tvrouter

import android.net.IpPrefix
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** On a device: IpPrefix is Android's own. */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 33)
class LocalNetworkTest {
    private fun subnets(vararg addresses: Pair<String, Int>) =
        LocalNetwork.homeSubnets(addresses.map { (a, len) -> InetAddress.getByName(a) to len })

    /** Or the VPN would be rebuilt each time Android changes its IPv6 privacy address. */
    @Test fun anotherAddressInTheSameSubnetChangesNothing() =
        assertEquals(subnets("192.168.1.5" to 24, "fd00::1" to 64), subnets("192.168.1.5" to 24, "fd00::2" to 64, "fd00::3" to 64))

    @Test fun publicAddressesStayInTheVpn() =
        assertEquals(setOf(IpPrefix(InetAddress.getByName("10.0.0.0"), 8)), subnets("10.1.2.3" to 8, "2001:db8::1" to 64))
}
