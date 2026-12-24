package io.github.legogit007.tvrouter

/**
 * Whether [every] ms have passed at [now] since [last], both by the wall clock.
 * Also true when [last] is in the future: the clock was wrong then (a TV starts
 * with one until it is online), and waiting for it to come round again could
 * take years.
 */
internal fun elapsed(now: Long, last: Long, every: Long): Boolean = last > now || now - last >= every
