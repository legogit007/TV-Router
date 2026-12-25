package io.github.legogit007.tvrouter

import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption

/**
 * The files a country's configs are kept in: `CC.enc` for the main config
 * (slot 1) and `CC.2.enc`, `CC.3.enc`… for its spares, with no gaps.
 *
 * Moving or removing one can change several files at once, and the TV can lose
 * power between any two of them. So [change] first writes every new file into
 * a folder of its own, then renames that folder. That one rename decides:
 * before it, nothing has changed; after it, the change is finished here, or by
 * [settle] the next time the app runs. A country is never left with half of
 * its old configs and half of its new ones.
 *
 * Not locked: [ConfigStore] calls it under its own lock.
 */
internal class ConfigSlots(private val dir: File) {
    companion object {
        private val COUNTRY = Regex("[A-Z]{2}")

        /** A decided change: the country, and how many configs it has afterwards. */
        private val DECIDED = Regex("([A-Z]{2})\\.new-(\\d)")
        private const val STAGING = ".staging"

        fun name(country: String, slot: Int) = if (slot == 1) country else "$country.$slot"
    }

    /** The highest slot a country can have. */
    private val last = 1 + ConfigStore.MAX_SPARES

    fun file(country: String, slot: Int) = File(dir, name(country, slot) + ".enc")

    fun countries(): List<String> = dir.listFiles().orEmpty()
        .map { it.name }.filter { it.endsWith(".enc") }.map { it.removeSuffix(".enc") }.filter(COUNTRY::matches).sorted()

    /** The slots [country] has, main config first; empty without a main config. */
    fun of(country: String): List<Int> = if (file(country, 1).isFile) (1..last).filter { file(country, it).isFile } else emptyList()

    /**
     * Leaves [country] with [count] configs: [changed] holds the new content of
     * each slot that changes, the other slots up to [count] stay as they are,
     * and those after it are removed.
     */
    fun change(country: String, count: Int, changed: Map<Int, ByteArray>) {
        require(count in 0..last && changed.keys.all { it in 1..count }) { "wrong number of configs" }
        settle()
        val staging = File(dir, country + STAGING)
        check(staging.mkdirs()) { "could not prepare the change" }
        for ((slot, content) in changed) {
            File(staging, slot.toString()).outputStream().use {
                it.write(content)
                it.fd.sync()
            }
        }
        sync(staging)
        check(staging.renameTo(File(dir, "$country.new-$count"))) { "could not save the change" }
        sync(dir)
        settle()
    }

    /** Finishes a change that was decided and drops one that wasn't. Cheap when there is none. */
    fun settle() {
        for (f in dir.listFiles().orEmpty()) {
            if (f.name.endsWith(STAGING)) {
                check(f.deleteRecursively()) { "could not clear ${f.name}" }
                continue
            }
            val (country, count) = DECIDED.matchEntire(f.name)?.destructured ?: continue
            finish(f, country, count.toInt())
        }
    }

    /** Every step can be done again: a slot whose new file is gone was already moved. */
    private fun finish(decided: File, country: String, count: Int) {
        for (slot in 1..last) {
            val to = file(country, slot)
            if (slot > count) {
                check(!to.exists() || to.delete()) { "could not remove ${to.name}" }
            } else {
                val new = File(decided, slot.toString())
                if (new.exists()) check(new.renameTo(to)) { "could not save ${to.name}" }
            }
        }
        sync(dir) // the files are in place before the record of the change goes
        check(decided.deleteRecursively()) { "could not finish the change" }
    }

    /** Makes the names in [folder] survive a power cut, where the file system allows asking for it. */
    private fun sync(folder: File) {
        try {
            FileChannel.open(folder.toPath(), StandardOpenOption.READ).use { it.force(true) }
        } catch (_: IOException) {
            // The order of the renames still holds; only the moment they reach the disk is left to the system.
        }
    }
}
