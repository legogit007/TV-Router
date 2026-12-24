package io.github.legogit007.tvrouter

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.net.Inet4Address
import org.json.JSONObject
import phonesend.Events
import phonesend.Phonesend
import phonesend.Receiver

/** A config the phone sent, waiting for Import / Don't import on the TV. Held in memory only. */
class PendingConfig(
    val country: String,
    val endpoints: List<String>,
    val addresses: List<String>,
    val fromIp: String,
    val replaces: Boolean,
    /** Spares the country already has (ConfigStore.spareCount). */
    val spares: Int,
    /** The config has a preshared key for every peer (the Go summary's "psk"). */
    val psk: Boolean,
    /** What kind of config it is (the summary's "kind", as Tvroute.configKind). */
    val kind: String,
    /** Plaintext config. Never logged or shown; cleared from state after the decision. */
    val text: String
)

/** A phone asked for a backup; waits for Allow / Don't allow on the TV. */
class BackupAsk(val code: String, val fromIp: String)

/** A backup the phone sent, decrypted and checked, waiting for Restore on the TV. Memory only. */
class PendingRestore(
    val summary: Backup.Summary,
    val fromIp: String,
    /** The decrypted backup, with keys. Never logged or shown; dropped after the decision. */
    val json: String
)

/**
 * "Send from phone" session (docs/send-from-phone.md), or with [backup], "Back
 * up with phone": the phone makes an encrypted backup or restores one. Wraps the Go http receiver
 * and holds at most one pending config. Callbacks arrive on Go threads; the
 * owner posts them to the main thread.
 */
class PhoneImport(
    private val context: Context,
    private val onPending: (PendingConfig) -> Unit,
    private val onOpened: (String) -> Unit,
    private val onStopped: (String) -> Unit,
    private val log: (String) -> Unit,
    val backup: Boolean = false,
    private val onBackupAsk: (BackupAsk) -> Unit = {},
    private val onRestore: (PendingRestore) -> Unit = {}
) {
    companion object {
        /** Long enough to find the file on the phone and send it. */
        const val SESSION_SECONDS = 10 * 60

        /**
         * The TV's private IPv4 address on its current home network. Uses the
         * active network only if it's Wi-Fi or Ethernet and not a VPN (this
         * app is never routed through its own VPN, so activeNetwork is the
         * underlying network). Returns null if there's no private address;
         * the Go side refuses non-private addresses again.
         */
        fun lanIPv4(context: Context): String? {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            val net = cm.activeNetwork ?: return null
            val caps = cm.getNetworkCapabilities(net) ?: return null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            ) {
                return null
            }
            return cm.getLinkProperties(net)?.linkAddresses
                ?.map { it.address }
                ?.firstOrNull { it is Inet4Address && it.isSiteLocalAddress }
                ?.hostAddress
        }

        /** Black-on-white QR code (quiet zone included), error correction M. */
        fun qrBitmap(text: String, sizePx: Int): Bitmap {
            val m = QRCodeWriter().encode(
                text,
                BarcodeFormat.QR_CODE,
                sizePx,
                sizePx,
                mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 4)
            )
            val px = IntArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) Color.BLACK else Color.WHITE }
            return Bitmap.createBitmap(px, m.width, m.height, Bitmap.Config.ARGB_8888)
        }
    }

    /** [url] is what the QR code holds, with the hash of the TV's public key after "#h=" (the page carries the full key); [address] is the part to type. */
    class Session(val url: String) {
        val address: String get() = url.substringBefore('#')
    }

    /** Something the TV is asking about: a config, a backup request or a restore. */
    @Volatile private var pending: Any? = null
    private val receiver: Receiver = Phonesend.newReceiver(object : Events {
        // Go threads. gobind: an exception crossing the boundary ends the process.
        override fun offer(country: String, summaryJSON: String, confText: String, fromIP: String): Boolean = try {
            synchronized(this@PhoneImport) {
                if (pending != null) return@synchronized false
                val s = JSONObject(summaryJSON)
                fun list(k: String) = s.optJSONArray(k)?.let { a -> List(a.length()) { a.getString(it) } }.orEmpty()
                val cc = ConfigStore.checkCountry(country)
                val store = ConfigStore(context)
                val replaces = cc in store.countries()
                val p = PendingConfig(
                    cc,
                    list("endpoints"),
                    list("addresses"),
                    fromIP,
                    replaces = replaces,
                    spares = if (replaces) store.spareCount(cc) else 0,
                    psk = s.optBoolean("psk", false),
                    kind = s.optString("kind"),
                    text = confText
                )
                pending = p
                onPending(p)
                true
            }
        } catch (_: Throwable) {
            false
        }

        override fun backupRequested(code: String, fromIP: String): Boolean = try {
            synchronized(this@PhoneImport) {
                if (pending != null || !backup) return@synchronized false
                val a = BackupAsk(code, fromIP)
                pending = a
                onBackupAsk(a)
                true
            }
        } catch (_: Throwable) {
            false
        }

        override fun restoreOffered(summaryJSON: String, payloadJSON: String, fromIP: String): Boolean = try {
            synchronized(this@PhoneImport) {
                if (pending != null || !backup) return@synchronized false
                val p = PendingRestore(Backup.parseSummary(summaryJSON), fromIP, payloadJSON)
                pending = p
                onRestore(p)
                true
            }
        } catch (_: Throwable) {
            false
        }

        override fun opened(fromIP: String) {
            try {
                onOpened(fromIP)
            } catch (_: Throwable) {}
        }

        // Codes only, no keys: lets the phone page say what the TV will offer.
        override fun countries(): String = try {
            val store = ConfigStore(context)
            store.countries().joinToString(",") { if (store.spareCount(it) >= ConfigStore.MAX_SPARES) "$it+" else it }
        } catch (_: Throwable) {
            ""
        }

        // this@PhoneImport.log: a plain log(line) here would call this
        // method itself (endless recursion, swallowed by the catch), and every
        // phone-send log line would be silently dropped.
        override fun log(line: String) {
            try {
                this@PhoneImport.log(line)
            } catch (_: Throwable) {}
        }
        override fun stopped(reason: String) {
            try {
                onStopped(reason)
            } catch (_: Throwable) {}
        }
    })

    /** Starts listening; throws with a user-readable message on failure. */
    fun start(lanIp: String): Session {
        val info = JSONObject(
            if (backup) receiver.startBackup(lanIp, SESSION_SECONDS.toLong()) else receiver.start(lanIp, SESSION_SECONDS.toLong())
        )
        return Session(info.getString("url"))
    }

    fun stop() = receiver.stop()

    /**
     * After Allow: encrypts the backup [build] makes with the phone's
     * passphrase so the phone can download it. Slow (scrypt, seconds): worker
     * thread. Throws if it couldn't, after telling the phone.
     */
    fun sealBackup(build: () -> String) {
        try {
            receiver.sealBackup(build())
        } catch (e: Exception) {
            // Answers the phone if the TV failed before sealing (a no-op if
            // sealBackup already did).
            resolve(Phonesend.StateFailed, e.message.orEmpty())
            throw e
        } finally {
            synchronized(this) { pending = null }
        }
    }

    /**
     * Clears the pending item so the phone may send the next one, and
     * tells the phone the outcome ([Phonesend.StateImported],
     * [Phonesend.StateDeclined] or [Phonesend.StateFailed]); [message] is
     * shown on the phone, so it never contains config text.
     */
    fun resolve(outcome: String, message: String = "") {
        synchronized(this) { pending = null }
        try {
            receiver.answer(outcome, message)
        } catch (_: Throwable) {}
    }
}
