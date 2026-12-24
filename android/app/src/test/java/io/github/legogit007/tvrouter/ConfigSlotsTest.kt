package io.github.legogit007.tvrouter

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The files behind a country's configs: a change is either not made or made whole. */
class ConfigSlotsTest {
    @get:Rule val tmp = TemporaryFolder()

    private val slots by lazy { ConfigSlots(tmp.root) }

    private fun given(vararg content: String) = content.forEachIndexed { i, c -> slots.file("NZ", i + 1).writeText(c) }

    private fun now(from: ConfigSlots = slots) = from.of("NZ").map { from.file("NZ", it).readText() }

    private fun bytes(vararg p: Pair<Int, String>) = p.associate { (slot, c) -> slot to c.toByteArray() }

    private fun leftovers() = tmp.root.list().orEmpty().filterNot { it.endsWith(".enc") }

    @Test fun movesAndRemovesTogether() {
        given("a", "b", "c", "d")
        slots.change("NZ", 3, bytes(1 to "c2", 2 to "a2"))
        assertEquals(listOf("c2", "a2", "c"), now())
        assertEquals(emptyList<String>(), leftovers())
    }

    @Test fun noConfigsLeftMeansNoCountry() {
        given("a", "b")
        slots.file("GB", 1).writeText("g")
        slots.change("NZ", 0, emptyMap())
        assertEquals(listOf("GB"), slots.countries())
        assertEquals(listOf("GB.enc"), tmp.root.list().orEmpty().toList())
    }

    /** Power lost while the new files were being written: nothing has changed. */
    @Test fun unfinishedStagingIsDropped() {
        given("a", "b")
        File(tmp.root, "NZ.staging").apply { mkdirs() }.resolve("1").writeText("half")
        slots.settle()
        assertEquals(listOf("a", "b"), now())
        assertEquals(emptyList<String>(), leftovers())
    }

    /** Power lost at every point after the decision: the change is finished whole the next time. */
    @Test fun decidedChangeIsFinishedFromAnyPoint() {
        for (done in 0..4) {
            tmp.root.listFiles().orEmpty().forEach { it.deleteRecursively() }
            given("a", "b", "c", "d")
            val decided = File(tmp.root, "NZ.new-3").apply { mkdirs() }
            listOf("b2", "c2", "d2").forEachIndexed { i, c -> File(decided, "${i + 1}").writeText(c) }
            // As far as it got: slots moved in order, then the last one removed.
            for (slot in 1..minOf(done, 3)) File(decided, "$slot").renameTo(slots.file("NZ", slot))
            if (done == 4) slots.file("NZ", 4).delete()
            val again = ConfigSlots(tmp.root)
            again.settle()
            assertEquals("stopped after $done", listOf("b2", "c2", "d2"), now(again))
            assertEquals("stopped after $done", emptyList<String>(), leftovers())
        }
    }

    @Test fun refusesMoreThanACountryHolds() {
        given("a")
        assertThrows(IllegalArgumentException::class.java) { slots.change("NZ", ConfigStore.MAX_SPARES + 2, emptyMap()) }
        assertThrows(IllegalArgumentException::class.java) { slots.change("NZ", 1, bytes(2 to "x")) }
        assertEquals(listOf("a"), now())
    }

    @Test fun spareFilesAreNotCountries() {
        given("a", "b")
        assertEquals(listOf("NZ"), slots.countries())
    }
}
