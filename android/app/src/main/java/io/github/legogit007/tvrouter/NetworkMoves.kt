package io.github.legogit007.tvrouter

/**
 * Tells a move to another network, such as from Wi-Fi to Ethernet, from TV
 * Router's own VPN coming and going as the default network.
 */
class NetworkMoves<T : Any> {
    private var last: T? = null

    /** Call for each default network, as often as it is reported. True when the TV moved to [network]. */
    fun moved(network: T, isVpn: Boolean): Boolean {
        if (isVpn) return false
        val before = last
        last = network
        return before != null && before != network
    }
}
