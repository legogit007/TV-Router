package io.github.legogit007.tvrouter

import android.content.Context
import android.content.ContextWrapper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

/** On a device because the configs are encrypted by the real Android Keystore. */
@RunWith(AndroidJUnit4::class)
class ConfigStoreTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext

    /** Its own folder, so configs on the device are never touched. */
    private val dir = File(app.cacheDir, "config-store-test").apply {
        deleteRecursively()
        mkdirs()
    }
    private val context: Context = object : ContextWrapper(app) {
        override fun getFilesDir() = dir
    }

    @After fun tearDown() {
        dir.deleteRecursively()
    }

    /** Each import makes its own store, on its own thread: two at once must both be kept. */
    @Test fun sparesAddedAtTheSameTimeAreAllKept() {
        ConfigStore(context).put("ZZ", "main")
        repeat(10) { round ->
            val errors = ConcurrentLinkedQueue<Throwable>()
            val start = CountDownLatch(1)
            val added = (1..ConfigStore.MAX_SPARES).map { "spare $round.$it" }
            added.map { text ->
                thread {
                    start.await()
                    try {
                        ConfigStore(context).addSpare("ZZ", text)
                    } catch (e: Exception) {
                        errors += e
                    }
                }
            }.also { start.countDown() }.forEach { it.join() }
            assertEquals("round $round", emptyList<Throwable>(), errors.toList())
            assertEquals("round $round", added.toSet(), ConfigStore(context).spares("ZZ").toSet())
            assertEquals(added.size, ConfigStore(context).deleteSpares("ZZ"))
        }
    }

    private fun all() = ConfigStore(context).run { listOf(get("ZZ")) + spares("ZZ") }

    /** A moved config is encrypted for its new place, so it must still open there. */
    @Test fun configsMoveAndGo() {
        val store = ConfigStore(context)
        store.replaceAll("ZZ", listOf("a", "b", "c"))
        store.makeMain("ZZ", 2, store.stamp("ZZ"))
        assertEquals(listOf("c", "a", "b"), all())
        store.remove("ZZ", 1, store.stamp("ZZ"))
        assertEquals(listOf("c", "b"), all())
        store.remove("ZZ", 0, store.stamp("ZZ"))
        assertEquals(listOf("b"), all())
        store.remove("ZZ", 0, store.stamp("ZZ"))
        assertEquals(emptyList<String>(), store.countries())
    }

    @Test fun aChoiceFromAnOlderListDoesNothing() {
        val store = ConfigStore(context)
        store.replaceAll("ZZ", listOf("a", "b"))
        val seen = store.stamp("ZZ")
        store.addSpare("ZZ", "c")
        assertThrows(IllegalStateException::class.java) { store.remove("ZZ", 1, seen) }
        assertEquals(listOf("a", "b", "c"), all())
    }

    /** One that can't be read must not keep itself, or the country, on the TV. */
    @Test fun aDamagedConfigCanBeRemoved() {
        val store = ConfigStore(context)
        store.replaceAll("ZZ", listOf("a", "b", "c"))
        File(dir, "store/ZZ.enc").writeText("damaged")
        assertEquals("", store.configs("ZZ").list.first().kind)
        assertEquals(listOf(null, "b", "c"), store.load("ZZ").configs.map { it.getOrNull() })
        val e = assertThrows(IllegalStateException::class.java) { store.makeMain("ZZ", 1, store.stamp("ZZ")) }
        assertEquals("the main config can't be read; remove it first", e.message)
        store.remove("ZZ", 0, store.stamp("ZZ"))
        assertEquals(listOf("b", "c"), all())
    }
}
