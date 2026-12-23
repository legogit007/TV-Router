package io.github.legogit007.tvrouter

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import io.github.legogit007.tvrouter.ui.ConfigCount
import io.github.legogit007.tvrouter.ui.countConfigs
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
 * next one when its server stops answering.
 */
class ConfigStore(private val context: Context) {

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "wireguard-configs-v1"
        private const val VERSION: Byte = 1
        private const val IV_LEN = 12
        private const val TAG_BITS = 128
        private val COUNTRY = Regex("^[A-Z]{2}$")

        /** Country → (stamp when checked, [configs]); shared because stores are made per call. */
        private val countCache = java.util.concurrent.ConcurrentHashMap<String, Pair<Long, ConfigCount>>()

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

    /** Countries with a main config. Spare files (<CC>.<n>.enc) aren't countries. */
    fun countries(): List<String> = storeDir.listFiles { f -> f.name.endsWith(".enc") }
        ?.map { it.name.removeSuffix(".enc") }
        ?.filter(::isCountry)
        ?.sorted()
        .orEmpty()

    private fun file(name: String) = File(storeDir, "$name.enc")

    /** Slot names of [cc]'s spares ("UK.2", "UK.3", …) in the order they were added. */
    private fun spareNames(cc: String): List<String> = (2..MAX_SPARES + 1).map { "$cc.$it" }.filter { file(it).isFile }

    fun put(country: String, confText: String) = synchronized(lock) { write(checkCountry(country), confText) }

    /**
     * Adds [confText] as a spare for [country], after the ones it has.
     * Throws when the country has no main config or already has [MAX_SPARES].
     */
    fun addSpare(country: String, confText: String) = synchronized(lock) {
        val cc = checkCountry(country)
        require(file(cc).isFile) { "$cc has no config yet; import it first" }
        val used = spareNames(cc)
        require(used.size < MAX_SPARES) { "$cc already has $MAX_SPARES spare configs" }
        // Spares are only ever removed all together, so slots 2… have no gaps
        // and the next one keeps the order added.
        write("$cc.${used.size + 2}", confText)
    }

    private fun write(name: String, confText: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        val iv = cipher.iv
        check(iv.size == IV_LEN) { "unexpected IV length" }
        val ct = cipher.doFinal(confText.toByteArray(Charsets.UTF_8))
        val tmp = File(storeDir, "$name.enc.tmp")
        try {
            tmp.outputStream().use {
                it.write(byteArrayOf(VERSION))
                it.write(iv)
                it.write(ct)
                it.fd.sync()
            }
            check(tmp.renameTo(file(name))) { "could not save $name" }
        } finally {
            tmp.delete() // no-op after a successful rename
        }
    }

    fun get(country: String): String = read(checkCountry(country))

    /** [country]'s spare configs, in the order to try them. */
    fun spares(country: String): List<String> = spareNames(checkCountry(country)).map(::read)

    fun spareCount(country: String): Int = spareNames(checkCountry(country)).size

    private fun read(name: String): String {
        val b = file(name).readBytes()
        require(b.size > 1 + IV_LEN && b[0] == VERSION) { "$name: unknown file format" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, b, 1, IV_LEN))
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        return String(cipher.doFinal(b, 1 + IV_LEN, b.size - 1 - IV_LEN), Charsets.UTF_8)
    }

    /** Removes [country]'s main config and its spares; true if the main config was there. */
    fun delete(country: String): Boolean = synchronized(lock) {
        val cc = checkCountry(country)
        deleteSpares(cc)
        file(cc).delete()
    }

    /** Removes [country]'s spares; returns how many there were. */
    fun deleteSpares(country: String): Int = synchronized(lock) { spareNames(checkCountry(country)).count { file(it).delete() } }

    /**
     * Changes whenever the country's main config is (re)imported or a spare
     * is added or removed; 0 if there is no main config.
     */
    fun stamp(country: String): Long {
        val cc = checkCountry(country)
        val main = file(cc).lastModified()
        if (main == 0L) return 0L
        val spares = spareNames(cc)
        return spares.fold(main * 31 + spares.size) { acc, n -> acc * 31 + n.hashCode() * 7 + file(n).lastModified() }
    }

    /**
     * [country]'s configs (main and spares) by kind, and how many carry a
     * preshared key. A config that can't be read or parsed counts as a
     * WireGuard one without. Cached per [stamp] so the list doesn't decrypt
     * every config each time it loads.
     */
    fun configs(country: String): ConfigCount {
        val cc = checkCountry(country)
        val stamp = stamp(cc)
        if (stamp == 0L) return ConfigCount()
        countCache[cc]?.let { if (it.first == stamp) return it.second }
        val names = listOf(cc) + spareNames(cc)
        var failed = false
        val count = countConfigs(
            names.map { n ->
                try {
                    val text = read(n)
                    tvroute.Tvroute.configKind(text) to tvroute.Tvroute.configHasPSK(text)
                } catch (_: Exception) {
                    failed = true
                    "" to false
                }
            }
        )
        // A Keystore hiccup shows as no key for now, but isn't remembered.
        if (!failed) countCache[cc] = stamp to count
        return count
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
