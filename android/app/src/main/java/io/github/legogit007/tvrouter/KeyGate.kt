package io.github.legogit007.tvrouter

import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Keeps a country's key from running twice at once. The checks on the screen
 * (exit IPs, speed, location) start the countries' tunnels themselves, and
 * routing can start at any time: the switch, a reboot, the watchdog, always-on.
 * So the service closes this before it starts a tunnel, whoever asked for it.
 * It also orders two checks, and two services when Android makes a new one
 * while the last is still stopping.
 */
internal class KeyGate {
    /** A check that runs tunnels. After [stop] returns, none of them runs and no other can start. */
    fun interface Check {
        fun stop()
    }

    private val lock = ReentrantLock()
    private val changed = lock.newCondition()
    private var running: Check? = null
    private var routing: Any? = null

    /** Calls of [close] that wait for the keys: no check may start before them. */
    private var closing = 0

    /**
     * Lets [check] run its tunnels until [leave], after the check before it has
     * left; false when routing has the keys or is about to.
     */
    fun enter(check: Check): Boolean = lock.withLock {
        while (running != null && routing == null && closing == 0) changed.await()
        if (routing != null || closing > 0) return false
        running = check
        true
    }

    fun leave(check: Check) = lock.withLock {
        if (running === check) running = null
        changed.signalAll()
    }

    /**
     * Gives the keys to [owner]: stops the check that runs and waits until it
     * has left, and until a service that is stopping has closed its tunnels,
     * [waitMs] at most. Returns whether it stopped a check.
     */
    fun close(owner: Any, waitMs: Long): Boolean {
        val check = lock.withLock {
            closing++
            changed.signalAll()
            running
        }
        try {
            check?.stop()
        } finally {
            lock.withLock {
                var ns = TimeUnit.MILLISECONDS.toNanos(waitMs)
                while ((running != null || (routing != null && routing !== owner)) && ns > 0) ns = changed.awaitNanos(ns)
                routing = owner
                closing--
            }
        }
        return check != null
    }

    /** [owner]'s tunnels are closed. Does nothing if another service has the keys since. */
    fun open(owner: Any) = lock.withLock {
        if (routing === owner) routing = null
        changed.signalAll()
    }

    companion object {
        /** The app's one gate. */
        val keys = KeyGate()
    }
}
