package io.github.legogit007.tvrouter

import java.util.concurrent.atomic.AtomicBoolean
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Which install session Android's answer is about (Updater.finished). */
class UpdaterResultTest {
    private fun field(name: String) = Updater::class.java.getDeclaredField(name).apply { isAccessible = true }
    private val busy get() = field("busy").get(Updater) as AtomicBoolean

    /** Puts the updater where install() and commit() leave it. */
    private fun during(phase: Updater.Phase, session: Int) {
        field("status").set(Updater, Updater.Status(phase = phase))
        field("session").setInt(Updater, session)
        busy.set(phase != Updater.Phase.IDLE)
    }

    @Before fun setUp() {
        RoutingState.logcat = {}
    }

    @After fun tearDown() = during(Updater.Phase.IDLE, -1)

    /** install() abandons a session left from earlier, and Android reports that while the new one downloads. */
    @Test fun anEarlierSessionsAnswerDoesntEndTheDownload() {
        during(Updater.Phase.DOWNLOADING, -1)
        Updater.finished(7, false, "it was cancelled")
        assertEquals(Updater.Phase.DOWNLOADING, Updater.status.phase)
        assertNull(Updater.status.error)
        assertTrue("a second install could start in the same folder", busy.get())
    }

    @Test fun anEarlierSessionsAnswerDoesntEndTheNextInstall() {
        during(Updater.Phase.INSTALLING, 8)
        Updater.finished(7, false, "it was cancelled")
        assertEquals(Updater.Phase.INSTALLING, Updater.status.phase)
        assertTrue(busy.get())
    }

    @Test fun theCurrentSessionsAnswerEndsIt() {
        during(Updater.Phase.INSTALLING, 8)
        Updater.finished(8, false, "it was cancelled")
        assertEquals(Updater.Phase.IDLE, Updater.status.phase)
        assertEquals("it was cancelled", Updater.status.error)
        assertFalse(busy.get())
    }
}
