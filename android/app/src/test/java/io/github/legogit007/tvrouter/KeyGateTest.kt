package io.github.legogit007.tvrouter

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyGateTest {
    private val gate = KeyGate()

    @Test fun routingWaitsUntilTheCheckHasLeft() {
        val stopped = CountDownLatch(1)
        val gone = AtomicBoolean()
        val check = KeyGate.Check { stopped.countDown() }
        assertTrue(gate.enter(check))
        val t = thread {
            stopped.await(5, TimeUnit.SECONDS)
            Thread.sleep(50) // closing its tunnels
            gone.set(true)
            gate.leave(check)
        }
        assertTrue(gate.close(this, 5_000))
        assertTrue(gone.get())
        t.join()
    }

    @Test fun noCheckStartsWhileRoutingHasTheKeys() {
        val check = KeyGate.Check {}
        assertFalse(gate.close(this, 5_000))
        assertFalse(gate.enter(check))
        gate.open(this)
        assertTrue(gate.enter(check))
    }

    /** A service that stops late must not open the gate for the one started since. */
    @Test fun onlyTheOwnerOpensIt() {
        gate.close("old", 0)
        gate.close("new", 0)
        gate.open("old")
        assertFalse(gate.enter {})
    }

    /** Routing must start, or apps stay on the normal connection. */
    @Test fun aCheckThatNeverLeavesDoesNotHoldRoutingUp() {
        assertTrue(gate.enter {})
        assertTrue(gate.close(this, 20))
    }

    /** The screen was closed and opened again: the old one's check is still ending. */
    @Test fun aCheckWaitsForTheOneBefore() {
        val first = KeyGate.Check {}
        assertTrue(gate.enter(first))
        val gone = AtomicBoolean()
        val t = thread {
            Thread.sleep(50)
            gone.set(true)
            gate.leave(first)
        }
        assertTrue(gate.enter {})
        assertTrue(gone.get())
        t.join()
    }

    /** A waiting check must not get in once routing wants the keys. */
    @Test fun routingGoesBeforeAWaitingCheck() {
        val first = KeyGate.Check {}
        assertTrue(gate.enter(first))
        val entered = AtomicBoolean(true)
        val t = thread { entered.set(gate.enter {}) }
        while (t.state != Thread.State.WAITING) Thread.sleep(1)
        gate.close(this, 20)
        t.join(5_000)
        assertFalse(t.isAlive || entered.get())
    }

    /** Android made a new service while the last one was still closing its tunnels. */
    @Test fun aNewServiceWaitsForTheOneThatStops() {
        gate.close("old", 0)
        val gone = AtomicBoolean()
        val t = thread {
            Thread.sleep(50)
            gone.set(true)
            gate.open("old")
        }
        gate.close("new", 5_000)
        assertTrue(gone.get())
        assertFalse(gate.enter {})
        t.join()
    }
}
