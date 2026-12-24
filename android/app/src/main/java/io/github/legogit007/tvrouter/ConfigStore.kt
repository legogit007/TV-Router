package io.github.legogit007.tvrouter

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import io.github.legogit007.tvrouter.ui.CountryConfigs
import io.github.legogit007.tvrouter.ui.UiConfig
import java.io.File
import java.io.RandomAccessFile
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * WireGuard and AmneziaWG configs and proxy links, encrypted at rest with an AES-256-GCM key held in the
 * Android Keystore (developer.android.com/privacy-and-security/keystore;
 * KeyGenParameterSpec "AES key for encryption/decryption in GCM mode").
 * The key never enters this process; the Keystore generates each IV
 * (randomized encryption is required by default).
 *
 * Configs arrive over adb (ImportProvider) or from a phone (PhoneImport),
 * are validated and stored in files/store/<CC>.enc; plain text never
 * touches storage. File format: [1 byte version][12 byte IV][ciphertext + 16 byte tag].
 * The country code is bound in as GCM associated data, so a file renamed to
 * another country fails to decrypt.
 *
 * Spare configs (golib/tvroute/spares.go): up to [MAX_SPARES] more
 * per country, in files/store/<CC>.<n>.enc for n = 2… in the order added,
 * bound to "<CC>.<n>" the same way. The router moves a country's apps to the
 * next one when its server stops answering. A config that moves to another
 * slot is encrypted again for that slot ([ConfigSlots] makes the move safe).
 */
class ConfigStore(private val context: Context) {

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "wireguard-configs-v1"
        private const val VERSION: Byte = 1
        private const val IV_LEN = 12
        private const val TAG_BITS = 128
        private val COUNTRY = Regex("^[A-Z]{2}$")

        /** Country → its [configs] when last read; shared because stores are made per call. */
        private val configCache = java.util.concurrent.ConcurrentHashMap<String, CountryConfigs>()

        /**
         * One lock for every store, as they are made per call: imports from adb,
         * a phone and a backup each run on a thread of their own. Without it two
         * spares added at once take the same slot and one is lost.
         */
        private val lock = Any()

        /** Spares a country can have besides its main config (golib tvroute.MaxSpares). */
        val MAX_SPARES = tvroute.Tvroute.MaxSpares.toInt()

        /** Largest config accepted from any import path (a real one is under 1 KB). */
        const val MAX_CONFIG_BYTES = 64 * 1024

        /** Whether code is already a two-letter country code A–Z. */
        fun isCountry(code: String) = COUNTRY.matches(code)

        /** Throws IllegalArgumentException unless code is two letters A–Z. */
        fun checkCountry(code: String): String {
            val c = code.trim().uppercase()
            require(COUNTRY.matches(c)) { "Country must be a two-letter code (file name like IN.conf)" }
            return c
        }
    }

    private val storeDir = File(context.filesDir, "store").apply { mkdirs() }

    /** Where builds before 0.17.1 took plaintext configs from (adb run-as). */
    private val legacyDirs = listOf(File(context.filesDir, "inbox"), File(context.filesDir, "configs"))

    /** Locked: two threads that both find no key would each make one, and the second replaces the first. */
    private fun key(): SecretKey = synchronized(lock) {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return@synchronized it.secretKey }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        val hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        try {
            gen.init(spec(hasStrongBox))
            gen.generateKey()
        } catch (_: StrongBoxUnavailableException) {
            // Keystore docs: if StrongBox can't do it, generate without it.
            gen.init(spec(false))
            gen.generateKey()
        }
    }

    private val slots = ConfigSlots(storeDir)

    /** Runs [block] with the files to itself, after finishing a change a power cut interrupted. */
    private fun <T> locked(block: () -> T): T = synchronized(lock) {
        slots.settle()
        block()
    }

    /** Countries with a main config. */
    fun countries(): List<String> = locked { slots.countries() }

    fun put(country: String, confText: String) = locked { write(checkCountry(country), 1, confText) }

    /**
     * Adds [confText] as a spare for [country], after the ones it has.
     * Throws when the country has no main config or already has [MAX_SPARES].
     */
    fun addSpare(country: String, confText: String) = locked {
        val cc = checkCountry(country)
        val used = slots.of(cc).size
        require(used > 0) { "$cc has no config yet; import it first" }
        require(used <= MAX_SPARES) { "$cc already has $MAX_SPARES spare configs" }
        write(cc, used + 1, confText)
    }

    /** Leaves [country] with exactly [confTexts], main config first (a restored backup). */
    fun replaceAll(country: String, confTexts: List<String>) = locked {
        val cc = checkCountry(country)
        slots.change(cc, confTexts.size, confTexts.withIndex().associate { (i, text) -> i + 1 to encrypt(cc, i + 1, text) })
    }

    /** Makes config [index] of [seen] (0 is the main one) the main config; the others keep their order after it. */
    fun makeMain(country: String, index: Int, seen: Long) = rearrange(country, seen) { listOf(it[index]) + (it - it[index]) }

    /**
     * Removes config [index] of [seen]; without the main config the first
     * spare takes its place, and without any the country is gone.
     */
    fun remove(country: String, index: Int, seen: Long) = rearrange(country, seen) { it - it[index] }

    /** Removes [country] with all its configs, as they were in [seen]. */
    fun removeAll(country: String, seen: Long) = rearrange(country, seen) { emptyList() }

    /**
     * Puts [country]'s slots in the order [order] gives, and removes those it
     * leaves out. [seen] is the stamp of the configs the choice was made from:
     * if they have changed since (over adb, say), a place in the list may mean
     * another config by now, so nothing is done. A config that stays where it is
     * isn't read, so one that can't be read can still be removed.
     */
    private fun rearrange(country: String, seen: Long, order: (List<Int>) -> List<Int>) = locked {
        val cc = checkCountry(country)
        check(stamp(cc) == seen) { "the configs have changed; try again" }
        val next = order(slots.of(cc))
        val moved = next.withIndex().filter { (i, from) -> from != i + 1 }
        slots.change(
            cc,
            next.size,
            moved.associate { (i, from) ->
                // Each is encrypted for its place, so one that can't be read can't move.
                val conf = runCatching {
                    read(cc, from)
                }.getOrElse {
                    val name = if (from == 1) "the main config" else "spare ${from - 1}"
                    throw IllegalStateException("$name can't be read; remove it first", it)
                }
                i + 1 to encrypt(cc, i + 1, conf)
            }
        )
    }

    private fun encrypt(cc: String, slot: Int, confText: String): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(ConfigSlots.name(cc, slot).toByteArray(Charsets.UTF_8))
        val iv = cipher.iv
        check(iv.size == IV_LEN) { "unexpected IV length" }
        return byteArrayOf(VERSION) + iv + cipher.doFinal(confText.toByteArray(Charsets.UTF_8))
    }

    private fun write(cc: String, slot: Int, confText: String) {
        val to = slots.file(cc, slot)
        val tmp = File(storeDir, "${to.name}.tmp")
        try {
            tmp.outputStream().use {
                it.write(encrypt(cc, slot, confText))
                it.fd.sync()
            }
            check(tmp.renameTo(to)) { "could not save ${to.name}" }
        } finally {
            tmp.delete() // no-op after a successful rename
        }
    }

    fun get(country: String): String = locked { read(checkCountry(country), 1) }

    /** [country]'s spare configs, in the order to try them. */
    fun spares(country: String): List<String> = locked {
        val cc = checkCountry(country)
        slots.of(cc).drop(1).map { read(cc, it) }
    }

    /** A country's configs as they are at one moment, main one first, with the [stamp] they had; a failure is one that can't be read. */
    class Loaded(val stamp: Long, val configs: List<Result<String>>)

    /** All of [country]'s configs, read together, so one never shows up in two places. */
    fun load(country: String): Loaded = locked {
        val cc = checkCountry(country)
        Loaded(stamp(cc), slots.of(cc).map { runCatching { read(cc, it) } })
    }

    fun spareCount(country: String): Int = locked { (slots.of(checkCountry(country)).size - 1).coerceAtLeast(0) }

    private fun read(cc: String, slot: Int): String {
        val b = slots.file(cc, slot).readBytes()
        val name = ConfigSlots.name(cc, slot)
        require(b.size > 1 + IV_LEN && b[0] == VERSION) { "$name: unknown file format" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, b, 1, IV_LEN))
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        return String(cipher.doFinal(b, 1 + IV_LEN, b.size - 1 - IV_LEN), Charsets.UTF_8)
    }

    /** Removes [country]'s main config and its spares; true if the main config was there. */
    fun delete(country: String): Boolean = locked {
        val cc = checkCountry(country)
        slots.of(cc).isNotEmpty().also { slots.change(cc, 0, emptyMap()) }
    }

    /** Removes [country]'s spares; returns how many there were. */
    fun deleteSpares(country: String): Int = locked {
        val cc = checkCountry(country)
        val spares = spareCount(cc)
        if (spares > 0) slots.change(cc, 1, emptyMap())
        spares
    }

    /**
     * Changes whenever the country's main config is (re)imported or a spare
     * is added, moved or removed; 0 if there is no main config.
     */
    fun stamp(country: String): Long = locked {
        val cc = checkCountry(country)
        slots.of(cc).fold(0L) { acc, slot -> acc * 31 + slot * 7 + slots.file(cc, slot).lastModified() }
    }

    /**
     * What the screen says about [country]'s configs, main one first: kind,
     * server and preshared key, no key material. One that can't be read or
     * parsed has no kind. Remembered per [stamp], so the list doesn't decrypt
     * every config each time it loads.
     */
    fun configs(country: String): CountryConfigs = locked {
        val cc = checkCountry(country)
        val stamp = stamp(cc)
        configCache[cc]?.takeIf { it.stamp == stamp }?.let { return@locked it }
        var failed = false
        val list = slots.of(cc).map { slot ->
            try {
                val text = read(cc, slot)
                UiConfig(tvroute.Tvroute.configKind(text), tvroute.Tvroute.configHasPSK(text), tvroute.Tvroute.configServer(text))
            } catch (_: Exception) {
                failed = true
                UiConfig()
            }
        }
        // A Keystore hiccup shows as unreadable for now, but isn't remembered.
        CountryConfigs(stamp, list).also { if (!failed) configCache[cc] = it }
    }

    /**
     * Destroys plaintext configs a build before 0.17.1 may have left in
     * files/inbox or files/configs (release builds since 0.5.2 never wrote
     * there), then removes both folders. Nothing is imported from them any
     * more. Returns how many files were wiped; after the first run the
     * folders are gone and this only checks that they don't exist.
     */
    fun wipeLegacyPlaintext(): Int {
        var n = 0
        for (dir in legacyDirs) {
            if (!dir.exists()) continue
            for (f in dir.listFiles().orEmpty()) {
                if (f.isFile) {
                    wipe(f)
                    n++
                }
            }
            dir.delete()
        }
        return n
    }

    /**
     * Overwrites then deletes a plaintext file. On flash storage overwriting
     * is best effort (the controller may remap blocks), so the real
     * protection is that plaintext only ever lives in app-private storage
     * for the moment between import and encryption.
     */
    private fun wipe(f: File) {
        try {
            RandomAccessFile(f, "rw").use { raf ->
                val zeros = ByteArray(8192)
                var left = raf.length()
                while (left > 0) {
                    val n = minOf(left, zeros.size.toLong()).toInt()
                    raf.write(zeros, 0, n)
                    left -= n
                }
                raf.fd.sync()
            }
        } catch (_: Exception) {}
        f.delete()
    }
}
