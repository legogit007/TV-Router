package io.github.legogit007.tvrouter

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ElapsedTest {
    private val day = 24 * 60 * 60 * 1000L

    @Test fun waitsForTheWholeTime() {
        assertTrue(elapsed(now = day, last = 0, every = day))
        assertFalse(elapsed(now = day - 1, last = 0, every = day))
        assertFalse(elapsed(now = 5, last = 5, every = day))
    }

    /** The clock ran ahead at the last check and was put right since. */
    @Test fun aTimeInTheFutureDoesNotStopChecks() {
        assertTrue(elapsed(now = 10 * day, last = 4000 * day, every = day))
    }
}
