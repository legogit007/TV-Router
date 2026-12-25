package io.github.legogit007.tvrouter

import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RouteStoreTest {
    @get:Rule val tmp = TemporaryFolder()

    private fun store() = RouteStore(tmp.root)

    @Test fun emptyWhenNothingSaved() {
        assertTrue(store().read().isEmpty())
        assertTrue(store().added().isEmpty())
    }

    @Test fun setReadRemove() {
        val s = store()
        s.set("com.example.a", "in")
        s.set("com.example.b", "UK")
        assertEquals(mapOf("com.example.a" to "IN", "com.example.b" to "UK"), s.read())
        s.set("com.example.a", null)
        assertEquals(mapOf("com.example.b" to "UK"), s.read())
        assertFalse("no temp file left", File(tmp.root, "routes.conf.tmp").exists())
    }

    @Test(expected = IllegalArgumentException::class)
    fun setRejectsANonCountry() {
        store().set("com.example.a", "IND")
    }

    @Test fun readSkipsCommentsAndBadLines() {
        File(tmp.root, "routes.conf").writeText(
            "# saved by hand\ncom.example.a = in  # note\nnot a route\n=UK\ncom.example.b=XYZ\ncom.example.c=nz\n"
        )
        assertEquals(mapOf("com.example.a" to "IN", "com.example.c" to "NZ"), store().read())
    }

    @Test fun addedKeepsOrderAndIncludesRoutedApps() {
        val s = store()
        s.add("com.example.z")
        s.add("com.example.y")
        s.add("com.example.z") // already there
        s.set("com.example.routed", "UK")
        assertEquals(listOf("com.example.z", "com.example.y", "com.example.routed"), s.added())
        s.remove("com.example.routed")
        assertEquals(listOf("com.example.z", "com.example.y"), s.added())
        assertTrue(s.read().isEmpty())
    }

    /** A save that can't finish leaves the routes as they were. */
    @Test fun failedSaveKeepsTheRoutes() {
        val s = store()
        s.set("com.example.a", "IN")
        File(tmp.root, "routes.conf.tmp").mkdir() // where the new file would be written
        assertThrows(IOException::class.java) { s.set("com.example.a", "UK") }
        assertEquals(mapOf("com.example.a" to "IN"), s.read())
    }

    /** Stores made by different components share one lock, so no update is lost. */
    @Test fun concurrentWritersLoseNothing() {
        val start = CountDownLatch(1)
        val writers = (0 until 8).map { w ->
            thread {
                start.await()
                for (i in 0 until 25) store().set("com.example.w$w.a$i", "UK")
            }
        }
        start.countDown()
        writers.forEach { it.join() }
        assertEquals(8 * 25, store().read().size)
    }
}
