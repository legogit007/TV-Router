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
}
