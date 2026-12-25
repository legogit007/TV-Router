package io.github.legogit007.tvrouter

import java.time.OffsetDateTime
import java.time.ZoneId
import org.junit.Assert.assertEquals
import org.junit.Test

class BackupDateTest {
    private val sydney = ZoneId.of("Australia/Sydney")

    @Test
    fun stampKeepsTheTvsOffsetAndItsSeconds() {
        assertEquals("2026-12-25T08:00:00+11:00", Backup.stamp(OffsetDateTime.parse("2026-12-25T08:00:00.123456789+11:00")))
    }

    @Test
    fun madeOnIsTheTvsDay() {
        assertEquals("2026-12-25", Backup.madeOn("2026-12-25T08:00:00+11:00", sydney))
        assertEquals("2026-12-25", Backup.madeOn("2026-12-24T21:00:00.123Z", sydney))
    }

    @Test
    fun madeOnShowsWhatItCannotRead() {
        assertEquals("", Backup.madeOn("", sydney))
        assertEquals("2026-12-25", Backup.madeOn("2026-12-25 odd", sydney))
    }
}
