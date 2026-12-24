package io.github.legogit007.tvrouter

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.os.Build
import android.os.storage.StorageManager
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import org.json.JSONObject

/**
 * In-app updates from this project's GitHub Releases.
 *
 * Check: one request to GitHub's REST API for the latest release
 * ("the most recent non-prerelease, non-draft release", docs.github.com/rest/
 * releases/releases#get-the-latest-release), when you select Check for updates
 * or, if you turn on the daily check (off by default), at most once a day when
 * TV Router opens or its routing watchdog runs. Unauthenticated, as GitHub
 * allows 60 such requests an hour per address. Requests carry the User-Agent
 * GitHub requires and the API version header (2026-03-10, the newest version
 * on docs.github.com/rest/about-the-rest-api/api-versions, read 2026-12-11).
 *
 * Install, only when you select it: TV Router downloads the APK itself, over
 * HTTPS from GitHub only. Not with DownloadManager: on some Google TV
 * devices, the Google TV Streamer among them, it has been reported to accept
 * a download and never start it. Before anything is installed, every one of
 * these must hold:
 * - the release is published, not a pre-release, and immutable (GitHub
 *   locks an immutable release's files and tag once it's published,
 *   docs.github.com "Immutable releases"; scripts/release.sh publishes this way);
 * - the APK's SHA-256 matches both GitHub's digest for the file and the
 *   release's SHA256SUMS, and its size matches;
 * - the APK is this app's package, a higher versionCode than the one
 *   running, with the release's version name;
 * - it's signed by exactly one signer whose current certificate is the
 *   release certificate in README.md ([RELEASE_CERT_SHA256]), the one this
 *   app was installed with. On Android 16 and later the signature is also
 *   checked with PackageManager.getVerifiedSigningInfo (API 36).
 * Then it's handed to Android's PackageInstaller in a session, hashed again
 * as it's written so the file can't change between check and install, and
 * Android checks the signature once more: an update signed with another key
 * is refused (STATUS_FAILURE_CONFLICT).
 *
 * The session asks for no extra confirmation (USER_ACTION_NOT_REQUIRED,
 * API 31). PackageInstaller.SessionParams.setRequireUserAction: no user
 * action is needed when the installer is granted REQUEST_INSTALL_PACKAGES,
 * declares UPDATE_PACKAGES_WITHOUT_USER_ACTION (AndroidManifest.xml), is
 * "Updating itself", and the new APK targets a recent enough API (35+ on
 * Android 17, 31+ on Android 14). You still choose to install in TV Router,
 * and Android's own dialog is shown whenever Android asks for it
 * (STATUS_PENDING_USER_ACTION). If that dialog is left without an answer,
 * the session is abandoned after [CONFIRM_WAIT_MS] once TV Router is back in
 * front. Android closes TV Router to replace it; BootReceiver restarts
 * routing afterwards (MY_PACKAGE_REPLACED).
 *
 * Only official release builds update this way: package
 * io.github.legogit007.tvrouter signed with the release key. Debug, e2e and
 * self-signed builds can't install an official release over themselves
 * anyway (Android requires the same signer), so they don't offer it.
 *
 * Nothing is sent but the requests: GitHub sees the TV's address. TV Router
 * never routes its own traffic through the VPN, so they use the normal
 * connection.
 */
object Updater {
    /** SHA-256 of the release signing certificate (README.md, every release's notes). */
    const val RELEASE_CERT_SHA256 = "06429726bc4c24beec2c38cf47051ebd98cd500de1f9875c0454a0a2f88d068d"
    private const val OFFICIAL_PACKAGE = "io.github.legogit007.tvrouter"
    private const val LATEST_URL = "https://api.github.com/repos/legogit007/tv-router/releases/latest"
    private const val API_VERSION = "2026-03-10"
    private const val SUMS = "SHA256SUMS"

    private const val MAX_JSON_BYTES = 1L shl 20
    private const val MAX_SUMS_BYTES = 16L shl 10

    /** The APK is about 35 MB (0.19.1); anything far bigger isn't ours. */
    private const val MAX_APK_BYTES = 256L shl 20
    private const val MAX_REDIRECTS = 5

    internal const val FILE = "updates"
    internal val KEY_DAILY = booleanPreferencesKey("daily")
    internal val KEY_OK = longPreferencesKey("checkedOk")
    internal val KEY_TRY = longPreferencesKey("checkedTry")
    private val KEY_STORE = stringPreferencesKey("firstStore")
    private const val DAY_MS = 24 * 60 * 60 * 1000L
    private const val RETRY_MS = 60 * 60 * 1000L

    /** After Android's confirmation was shown and TV Router is back in front, how long to wait for its answer. */
    const val CONFIRM_WAIT_MS = 15_000L

    /** A newer release that passed the checks a release must pass to be offered. */
    data class Release(
        val version: String,
        val notes: String,
        val apkUrl: String,
        val apkSize: Long,
        val apkSha256: String,
        val sumsUrl: String
    )

    enum class Phase { IDLE, CHECKING, DOWNLOADING, VERIFYING, INSTALLING }

    data class Status(
        val phase: Phase = Phase.IDLE,
        /** Set once a check found a newer release. */
        val available: Release? = null,
        /** A check found nothing newer (since the screen opened). */
        val upToDate: Boolean = false,
        /** Download progress 0–100, or -1 when not downloading. */
        val progress: Int = -1,
        /** Why the last check or install failed, for the screen. */
        val error: String? = null,
        /** [error] is from an install, not a check. */
        val installFailed: Boolean = false
    )

    @Volatile var status = Status()
        private set

    /** Called (any thread) when [status] changes, or Android asks to confirm ([takeConfirm]). */
    val listeners = CopyOnWriteArrayList<() -> Unit>()

    /** Android's confirmation screen, waiting for TV Router's screen to show it. */
    @Volatile private var confirm: Intent? = null

    private val busy = AtomicBoolean(false)

    /** The committed session waiting for Android's answer, or -1. */
    @Volatile private var session = -1

    /** Android's confirmation was started for [session]. */
    @Volatile private var confirmShown = false

    private fun settings(ctx: Context) = Settings.file(ctx, FILE)

    fun dailyEnabled(ctx: Context) = settings(ctx)[KEY_DAILY] ?: false

    fun setDaily(ctx: Context, on: Boolean) = settings(ctx).edit { it[KEY_DAILY] = on }

    /**
     * TV Router was first installed from F-Droid, which also offers each
     * release, so the Updates group says that installing from GitHub skips
     * F-Droid's own checks.
     */
    fun fromFDroid(ctx: Context): Boolean = try {
        val store = UpdateLogic.firstStore(settings(ctx)[KEY_STORE], installer(ctx))
        if (store != null && settings(ctx)[KEY_STORE] == null) settings(ctx).edit { it[KEY_STORE] = store }
        store != null
    } catch (_: Exception) {
        false
    }

    /** The installer of record: the app that installed or last updated TV Router. */
    private fun installer(ctx: Context): String? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        ctx.packageManager.getInstallSourceInfo(ctx.packageName).installingPackageName
    } else {
        @Suppress("DEPRECATION") // getInstallSourceInfo is API 30; minSdk is 29
        ctx.packageManager.getInstallerPackageName(ctx.packageName)
    }

    /** When the last check reached GitHub and read the release (0 = never). */
    fun lastChecked(ctx: Context) = settings(ctx)[KEY_OK] ?: 0L

    /**
     * This is an official release build: the official package, signed with
     * the release certificate. Only these offer updates.
     */
    fun supported(ctx: Context): Boolean = ctx.packageName == OFFICIAL_PACKAGE && try {
        @Suppress("DEPRECATION") // the PackageInfoFlags overload is API 33; minSdk is 29
        val info = ctx.packageManager.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        currentCert(info.signingInfo) == RELEASE_CERT_SHA256
    } catch (_: Exception) {
        false
    }

    /**
     * The user lets TV Router install apps ("Install unknown apps" for TV
     * Router). PackageManager.canRequestPackageInstalls (API 26).
     */
    fun canInstall(ctx: Context): Boolean = try {
        ctx.packageManager.canRequestPackageInstalls()
    } catch (_: Exception) {
        false
    }

    private fun set(s: Status) {
        status = s
        notifyListeners()
    }

    private fun notifyListeners() {
        for (l in listeners) {
            try {
                l()
            } catch (_: Throwable) {}
        }
    }

    /**
     * Runs a check if the daily check is on and one is due. Never throws.
     * Returns true when a check started; [done] then runs when it ends.
     */
    fun checkIfDue(ctx: Context, done: (() -> Unit)? = null): Boolean {
        val s = settings(ctx)
        val now = System.currentTimeMillis()
        if (!dailyEnabled(ctx) || !elapsed(now, s[KEY_OK] ?: 0L, DAY_MS) || !elapsed(now, s[KEY_TRY] ?: 0L, RETRY_MS)) return false
        return checkNow(ctx, done)
    }

    /**
     * Asks GitHub for the latest release on its own thread, unless a check or
     * install is running. Never throws; the outcome goes to [status] and the log.
     * Returns true when a check started; [done] then runs when it ends.
     */
    fun checkNow(ctx: Context, done: (() -> Unit)? = null): Boolean {
        if (!supported(ctx) || !busy.compareAndSet(false, true)) return false
        val app = ctx.applicationContext
        set(status.copy(phase = Phase.CHECKING, error = null, upToDate = false, installFailed = false))
        Thread({
            try {
                settings(app).edit { it[KEY_TRY] = System.currentTimeMillis() }
                val newer = latest()
                settings(app).edit { it[KEY_OK] = System.currentTimeMillis() }
                if (newer == null) {
                    RoutingState.log("Update check: TV Router ${BuildConfig.VERSION_NAME} is the latest release.")
                } else {
                    RoutingState.log("Update check: TV Router ${newer.version} is available.")
                }
                set(Status(available = newer, upToDate = newer == null))
            } catch (e: Exception) {
                RoutingState.log("Update check failed: ${e.javaClass.simpleName}: ${e.message}")
                set(Status(available = status.available, error = e.message ?: e.javaClass.simpleName))
            } finally {
                busy.set(false)
                try {
                    done?.invoke()
                } catch (_: Throwable) {}
            }
        }, "update-check").apply { isDaemon = true }.start()
        return true
    }

    /**
     * Downloads, checks and installs [Status.available] on its own thread.
     * Needs [canInstall]. Never throws; failures go to [status] and the log.
     */
    fun install(ctx: Context) {
        val release = status.available ?: return
        if (!supported(ctx) || !canInstall(ctx) || !busy.compareAndSet(false, true)) return
        val app = ctx.applicationContext
        set(status.copy(phase = Phase.DOWNLOADING, progress = 0, error = null, installFailed = false))
        Thread({
            val dir = File(app.cacheDir, "update")
            var failed = false
            try {
                abandonOwnSessions(app)
                dir.deleteRecursively()
                check(dir.mkdirs()) { "no space for the download" }
                val apk = File(dir, "update.apk")
                download(app, release, apk)
                set(status.copy(phase = Phase.VERIFYING, progress = -1))
                verifyApk(app, release, apk)
                set(status.copy(phase = Phase.INSTALLING))
                RoutingState.log("Update ${release.version} downloaded and checked; installing.")
                commit(app, release, apk)
                // The result arrives in UpdateReceiver. If the update goes
                // ahead, Android closes TV Router.
            } catch (e: Exception) {
                RoutingState.log("Update not installed: ${e.javaClass.simpleName}: ${e.message}")
                set(status.copy(phase = Phase.IDLE, progress = -1, error = e.message ?: e.javaClass.simpleName, installFailed = true))
                failed = true
            } finally {
                // Clean up before another install may start in the same folder.
                dir.deleteRecursively()
                if (failed) busy.set(false)
            }
        }, "update-install").apply { isDaemon = true }.start()
    }

    /**
     * Abandons sessions TV Router left open earlier (PackageInstaller.mySessions),
     * for example when it was closed while Android waited for an answer.
     */
    private fun abandonOwnSessions(ctx: Context) {
        val installer = ctx.packageManager.packageInstaller
        for (info in installer.mySessions) {
            try {
                installer.abandonSession(info.sessionId)
            } catch (_: Exception) {}
        }
        session = -1
        confirmShown = false
    }

    /** Reads the latest release and returns it when it's newer and fit to offer, else null. */
    private fun latest(): Release? {
        val json = JSONObject(String(fetch(LATEST_URL, "application/vnd.github+json", MAX_JSON_BYTES), Charsets.UTF_8))
        val tag = json.getString("tag_name")
        val version = tag.removePrefix("v")
        check(tag.startsWith("v") && UpdateLogic.parseVersion(version) != null) { "the latest release has an unexpected tag ($tag)" }
        check(!json.optBoolean("draft") && !json.optBoolean("prerelease")) { "the latest release isn't a published release" }
        if (!UpdateLogic.isNewer(version, BuildConfig.VERSION_NAME)) return null
        // Immutable: its files can't have been swapped since it was published.
        check(json.optBoolean("immutable")) { "release $tag isn't immutable, so it isn't offered" }
        val assets = json.getJSONArray("assets")
        fun asset(name: String): JSONObject {
            val found = (0 until assets.length()).map { assets.getJSONObject(it) }.filter { it.optString("name") == name }
            val a = found.singleOrNull() ?: error("release $tag has no single $name")
            check(a.optString("state") == "uploaded") { "$name in release $tag isn't fully uploaded" }
            return a
        }
        val apk = asset(UpdateLogic.apkName(version))
        val sums = asset(SUMS)
        val size = apk.getLong("size")
        check(size in 1..MAX_APK_BYTES) { "the APK in release $tag has an unexpected size" }
        val sha = UpdateLogic.sha256FromDigest(if (apk.isNull("digest")) null else apk.getString("digest"))
            ?: error("GitHub gives no SHA-256 for the APK in release $tag")
        val apkUrl = apk.getString("browser_download_url")
        val sumsUrl = sums.getString("browser_download_url")
        check(UpdateLogic.allowedUrl(apkUrl) && UpdateLogic.allowedUrl(sumsUrl)) { "release $tag points outside GitHub" }
        return Release(version, UpdateLogic.releaseNotes(json.optString("body")), apkUrl, size, sha, sumsUrl)
    }

    /** Downloads SHA256SUMS and the APK into [apk], checking size and SHA-256 as it goes. */
    private fun download(ctx: Context, r: Release, apk: File) {
        val sums = String(fetch(r.sumsUrl, "application/octet-stream", MAX_SUMS_BYTES), Charsets.UTF_8)
        val listed = UpdateLogic.sha256FromSums(sums, UpdateLogic.apkName(r.version))
            ?: error("SHA256SUMS doesn't list ${UpdateLogic.apkName(r.version)}")
        check(MessageDigest.isEqual(listed.toByteArray(), r.apkSha256.toByteArray())) { "SHA256SUMS and GitHub give different SHA-256s" }
        // Room for the download and Android's own copy of it in the session.
        // StorageManager.getAllocatableBytes (API 26) counts cached data
        // Android would clear to make room, which usableSpace doesn't.
        val sm = ctx.getSystemService(StorageManager::class.java)
        check(sm.getAllocatableBytes(sm.getUuidForPath(ctx.cacheDir)) > r.apkSize * 3) { "not enough free space on the TV" }
        val md = MessageDigest.getInstance("SHA-256")
        val c = open(r.apkUrl, "application/octet-stream")
        try {
            val declared = c.contentLengthLong
            check(declared == -1L || declared == r.apkSize) { "the download's size doesn't match the release" }
            var total = 0L
            var shown = -1
            c.inputStream.use { input ->
                apk.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        check(total <= r.apkSize) { "the download is larger than the release says" }
                        md.update(buf, 0, n)
                        out.write(buf, 0, n)
                        val pct = (total * 100 / r.apkSize).toInt()
                        if (pct != shown) {
                            shown = pct
                            set(status.copy(progress = pct))
                        }
                    }
                }
            }
            check(total == r.apkSize) { "the download stopped early" }
        } finally {
            c.disconnect()
        }
        check(MessageDigest.isEqual(UpdateLogic.hex(md.digest()).toByteArray(), r.apkSha256.toByteArray())) {
            "the download's SHA-256 doesn't match the release"
        }
    }

    /** Package, version and signer checks on the downloaded APK. Throws when one fails. */
    private fun verifyApk(ctx: Context, r: Release, apk: File) {
        val pm = ctx.packageManager

        @Suppress("DEPRECATION") // the PackageInfoFlags overload is API 33; minSdk is 29
        val info = pm.getPackageArchiveInfo(apk.path, PackageManager.GET_SIGNING_CERTIFICATES)
            ?: error("the download isn't an app Android can read")
        check(info.packageName == ctx.packageName) { "the download is another app (${info.packageName})" }
        check(info.versionName == r.version) { "the download's version (${info.versionName}) isn't ${r.version}" }
        check(info.longVersionCode > BuildConfig.VERSION_CODE) { "the download isn't newer than this version" }
        check(currentCert(info.signingInfo) == RELEASE_CERT_SHA256) { "the download isn't signed with TV Router's release key" }
        if (Build.VERSION.SDK_INT >= 36) {
            val verified = try {
                PackageManager.getVerifiedSigningInfo(apk.path, SigningInfo.VERSION_SIGNING_BLOCK_V2)
            } catch (e: Exception) {
                error("the download's signature doesn't verify (${e.javaClass.simpleName})")
            }
            check(currentCert(verified) == RELEASE_CERT_SHA256) { "the download isn't signed with TV Router's release key" }
        }
    }

    /**
     * SHA-256 (hex) of the one current signing certificate in [info]; null
     * when there's none or more than one signer. SigningInfo: the history is
     * "in the order of rotation with ... the current signing certificate at
     * the last index", and is null for multiple signers.
     */
    private fun currentCert(info: SigningInfo?): String? {
        if (info == null || info.hasMultipleSigners()) return null
        val cert = info.signingCertificateHistory?.lastOrNull() ?: return null
        return UpdateLogic.hex(MessageDigest.getInstance("SHA-256").digest(cert.toByteArray()))
    }

    /** Writes the checked APK into an install session and commits it. */
    private fun commit(ctx: Context, r: Release, apk: File) {
        val installer = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(ctx.packageName)
            setSize(r.apkSize)
            setInstallReason(PackageManager.INSTALL_REASON_USER)
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            // From the app's own releases: none of the store or file sources fits.
            if (Build.VERSION.SDK_INT >= 33) setPackageSource(PackageInstaller.PACKAGE_SOURCE_OTHER)
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                val md = MessageDigest.getInstance("SHA-256")
                session.openWrite("base.apk", 0, r.apkSize).use { out ->
                    apk.inputStream().use { input -> copyHashing(input, out, md) }
                    session.fsync(out)
                }
                // The bytes Android got are the bytes that were checked.
                check(MessageDigest.isEqual(UpdateLogic.hex(md.digest()).toByteArray(), r.apkSha256.toByteArray())) {
                    "the file changed after it was checked"
                }
                // Mutable, as Session.commit requires for apps targeting API 35+;
                // the intent is explicit (TV Router's own receiver), as PendingIntent
                // requires for a mutable one from API 34.
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                val result = PendingIntent.getBroadcast(ctx, id, Intent(ctx, UpdateReceiver::class.java), flags)
                Updater.session = id
                session.commit(result.intentSender)
            }
        } catch (e: Exception) {
            Updater.session = -1
            try {
                installer.abandonSession(id)
            } catch (_: Exception) {}
            throw e
        }
    }

    private fun copyHashing(input: InputStream, out: java.io.OutputStream, md: MessageDigest) {
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            md.update(buf, 0, n)
            out.write(buf, 0, n)
        }
    }

    /** GETs [url] whole (at most [max] bytes). */
    private fun fetch(url: String, accept: String, max: Long): ByteArray {
        val c = open(url, accept)
        try {
            c.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    check(out.size() + n <= max) { "GitHub's answer is too large" }
                    out.write(buf, 0, n)
                }
                return out.toByteArray()
            }
        } finally {
            c.disconnect()
        }
    }

    /**
     * Opens a GET on [url], following redirects only to addresses
     * [UpdateLogic.allowedUrl] accepts. Returns the connection once it
     * answers 200.
     */
    private fun open(url: String, accept: String): HttpsURLConnection {
        var u = url
        repeat(MAX_REDIRECTS + 1) {
            check(UpdateLogic.allowedUrl(u)) { "refused to connect outside GitHub" }
            val c = URL(u).openConnection() as HttpsURLConnection
            c.connectTimeout = 30_000
            c.readTimeout = 60_000
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.setRequestProperty("Accept", accept)
            c.setRequestProperty("User-Agent", "TV-Router")
            if (u.startsWith("https://api.github.com/")) c.setRequestProperty("X-GitHub-Api-Version", API_VERSION)
            val code = try {
                c.responseCode
            } catch (e: IOException) {
                c.disconnect()
                throw IOException("couldn't reach GitHub (${e.javaClass.simpleName}); check the TV's internet and try again", e)
            }
            when (code) {
                HttpURLConnection.HTTP_OK -> return c

                301, 302, 303, 307, 308 -> {
                    val next = c.getHeaderField("Location")
                    c.disconnect()
                    checkNotNull(next) { "GitHub redirected without an address" }
                    u = URL(URL(u), next).toString()
                }

                403, 429 -> {
                    // GitHub's rate limit answers 403 or 429 with x-ratelimit-remaining 0
                    // or a retry-after header (docs.github.com/rest "Rate limits for the
                    // REST API"); a 403 without them may be another refusal.
                    val limited = code == 429 || c.getHeaderField("x-ratelimit-remaining") == "0" ||
                        c.getHeaderField("retry-after") != null
                    c.disconnect()
                    error(
                        if (limited) {
                            "GitHub is limiting requests from your network; try again in an hour"
                        } else {
                            "GitHub refused the request (HTTP $code); try again later"
                        }
                    )
                }

                else -> {
                    c.disconnect()
                    error("GitHub answered HTTP $code")
                }
            }
        }
        error("too many redirects")
    }

    /**
     * Android's answer is about a session given up earlier, and something else
     * runs now. Abandoning a session makes Android report it as cancelled, which
     * can arrive when the next download has already started.
     */
    private fun fromEarlierSession(id: Int) = id != session && status.phase != Phase.IDLE

    /** UpdateReceiver: Android needs the user to confirm. Main thread. */
    internal fun needsConfirm(id: Int, intent: Intent) {
        if (fromEarlierSession(id)) return
        confirm = intent
        RoutingState.log("Android asks you to confirm the update.")
        notifyListeners()
    }

    /**
     * Android's confirmation screen, once: TV Router's screen starts it while
     * it's in front (an activity in front may start another; a receiver
     * mostly may not, under Android's background activity launch rules).
     */
    fun takeConfirm(): Intent? = confirm?.also {
        confirm = null
        confirmShown = true
    }

    /**
     * Ends the waiting session without installing: Android's confirmation
     * didn't open, or was left without an answer ([abandonIfUnanswered]).
     */
    fun abandon(ctx: Context, message: String) {
        val id = session
        if (id != -1) {
            try {
                ctx.packageManager.packageInstaller.abandonSession(id)
            } catch (_: Exception) {}
        }
        finished(id, false, message)
    }

    /**
     * TV Router's screen is back in front after Android's confirmation was
     * shown. If Android still hasn't answered after [CONFIRM_WAIT_MS] (the
     * dialog was left with Home or Back), abandons the session so Install
     * works again. An update that goes ahead closes TV Router first, and a
     * cancel answers at once, so neither reaches this. Main thread.
     */
    fun abandonIfUnanswered(ctx: Context, message: String) {
        val id = session
        if (id == -1 || !confirmShown || confirm != null || status.phase != Phase.INSTALLING) return
        val app = ctx.applicationContext
        android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
            if (session == id && status.phase == Phase.INSTALLING && confirm == null) abandon(app, message)
        }, CONFIRM_WAIT_MS)
    }

    /** UpdateReceiver: the install finished without TV Router being replaced (it failed or was declined). */
    internal fun finished(id: Int, ok: Boolean, message: String) {
        if (fromEarlierSession(id)) return
        if (status.phase == Phase.IDLE && session == -1) return // already ended (abandoned, then Android's answer)
        session = -1
        confirmShown = false
        confirm = null
        RoutingState.log(if (ok) "Update installed." else "Update not installed: $message")
        set(status.copy(phase = Phase.IDLE, progress = -1, error = if (ok) null else message, installFailed = !ok))
        busy.set(false)
    }
}

/**
 * Result of an update session (Updater.commit). Not exported: only the
 * system, through the PendingIntent TV Router created, can deliver here.
 */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val id = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
        when (val s = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                // The typed overload only from API 34, as AndroidX IntentCompat does:
                // Android 13's has a bug that can fail to find the extra.
                val confirm = if (Build.VERSION.SDK_INT >= 34) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_INTENT)
                }
                if (confirm == null) {
                    Updater.finished(id, false, "Android asked for confirmation but gave no screen for it")
                } else {
                    Updater.needsConfirm(id, confirm)
                }
            }

            PackageInstaller.STATUS_SUCCESS -> Updater.finished(id, true, "")

            else -> {
                val why = when (s) {
                    PackageInstaller.STATUS_FAILURE_ABORTED -> "it was cancelled"
                    PackageInstaller.STATUS_FAILURE_BLOCKED -> "Android blocked it"
                    PackageInstaller.STATUS_FAILURE_CONFLICT -> "it conflicts with the installed app (a different signing key?)"
                    PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "it isn't compatible with this TV"
                    PackageInstaller.STATUS_FAILURE_INVALID -> "Android found the file invalid"
                    PackageInstaller.STATUS_FAILURE_STORAGE -> "there isn't enough space"
                    else -> "Android reported status $s"
                }
                val detail = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                Updater.finished(id, false, if (detail.isNullOrBlank()) why else "$why ($detail)")
            }
        }
    }
}
