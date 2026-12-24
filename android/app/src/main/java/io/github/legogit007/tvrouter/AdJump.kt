package io.github.legogit007.tvrouter

import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.media.MediaMetadata
import android.media.session.MediaController
import android.media.session.MediaSession
import android.media.session.MediaSessionManager
import android.media.session.PlaybackState
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.service.notification.NotificationListenerService
import androidx.datastore.preferences.core.booleanPreferencesKey
import java.util.concurrent.atomic.AtomicLong

/**
 * Ad jump: moves YouTube's player past an ad.
 *
 * While an ad plays, YouTube's media session reports the ad's own length
 * (6, 15 or 30 s on the TV) as the duration; when the ad ends the session
 * resets and reports the video's length. A segment of 4–61 s is taken as an
 * ad and the player is asked to seek to its end. If YouTube answers by
 * pausing with the same length instead of resetting, it was a real short
 * video: it goes back to the start and plays, and that segment is left alone.
 *
 * Runs for YouTube when it is in TV Router's app list, on any connection
 * (a country or the normal one) and with routing on or off: it only watches
 * YouTube's player and sends no traffic, so it needs no VPN. Off when the
 * switch is off.
 *
 * Both YouTube apps run on Cobalt, YouTube's TV runtime, whose Android media
 * session (dev.cobalt.coat.CobaltMediaSession, github.com/youtube/cobalt,
 * read 2026-12-03) publishes the web player's duration as
 * METADATA_KEY_DURATION and answers ACTION_SEEK_TO: Google TV's
 * com.google.android.youtube.tv (tested on the Streamer) and Amazon's
 * com.amazon.firetv.youtube on Fire TV (not yet tested on Fire TV).
 *
 * Seeing another app's media session needs notification access
 * (MediaSessionManager.getActiveSessions). [AdJumpService] holds it but never
 * reads a notification: every notification type is filtered out in the
 * manifest, and no callback for notifications is implemented. Only counters
 * are kept, in memory. No titles are stored or logged.
 */
object AdJump {
    const val YOUTUBE = "com.google.android.youtube.tv"

    /** Amazon's YouTube on Fire TV (also a Cobalt app; see above). */
    const val YOUTUBE_FIRE_TV = "com.amazon.firetv.youtube"
    val SUPPORTED = setOf(YOUTUBE, YOUTUBE_FIRE_TV)

    internal const val FILE = "adjump"
    internal val KEY_ON = booleanPreferencesKey("on")
    internal const val AD_MIN_MS = 4_000L
    internal const val AD_MAX_MS = 61_000L

    /** Ad requests and beacons continue a little past the ad itself. */
    internal const val AD_SIGNAL_EXTRA_MS = 5_000L

    /** Ads jumped and wrong jumps undone since the app process started. */
    val jumped = AtomicLong()
    val undone = AtomicLong()

    fun enabled(ctx: Context): Boolean = Settings.file(ctx, FILE)[KEY_ON] ?: true

    fun setEnabled(ctx: Context, on: Boolean) = Settings.file(ctx, FILE).edit { it[KEY_ON] = on }

    /** NotificationManager.isNotificationListenerAccessGranted (API 27). */
    fun hasAccess(ctx: Context): Boolean = ctx.getSystemService(NotificationManager::class.java)
        .isNotificationListenerAccessGranted(ComponentName(ctx, AdJumpService::class.java))

    /** Whether ads in [pkg] should be jumped right now: a YouTube app you added, switch on. */
    fun activeFor(ctx: Context, pkg: String): Boolean = pkg in SUPPORTED && enabled(ctx) && pkg in RouteStore(ctx).added()
}

/** Holds notification access only to see media sessions; reads no notifications. */
class AdJumpService : NotificationListenerService() {
    private val main = Handler(Looper.getMainLooper())

    /** MediaSession.Token compares by session, so it works as a map key. */
    private val watched = HashMap<MediaSession.Token, Watch>()
    private var msm: MediaSessionManager? = null
    private val onChange = MediaSessionManager.OnActiveSessionsChangedListener { attach(it) }

    override fun onListenerConnected() {
        val m = getSystemService(MediaSessionManager::class.java)
        msm = m
        val me = ComponentName(this, AdJumpService::class.java)
        try {
            m.addOnActiveSessionsChangedListener(onChange, me, main)
            attach(m.getActiveSessions(me))
        } catch (_: SecurityException) {
            // Access was withdrawn between connect and now: nothing to watch.
        }
    }

    override fun onListenerDisconnected() {
        msm?.removeOnActiveSessionsChangedListener(onChange)
        for ((_, w) in watched) w.c.unregisterCallback(w)
        watched.clear()
        main.removeCallbacksAndMessages(null)
    }

    private fun attach(list: List<MediaController>?) {
        val live = list.orEmpty().filter { it.packageName in AdJump.SUPPORTED }
        val keys = live.map { it.sessionToken }.toSet()
        watched.keys.filter { it !in keys }.forEach { k -> watched.remove(k)?.let { it.c.unregisterCallback(it) } }
        for (c in live) {
            val k = c.sessionToken
            if (k in watched) continue
            val w = Watch(c)
            c.registerCallback(w, main)
            watched[k] = w
        }
    }

    private inner class Watch(val c: MediaController) : MediaController.Callback() {
        private var segment = -1L // length of the segment being handled
        private var segmentAt = 0L // uptime when it was seen
        private var notAd = -1L // a real short video found by an undone jump
        private var tries = 0

        /** One object, so that a new segment ends the steps of the last one. */
        private val step = Runnable { jump() }

        override fun onMetadataChanged(md: MediaMetadata?) {
            if (md == null || !AdJump.activeFor(this@AdJumpService, c.packageName)) return
            val dur = md.getLong(MediaMetadata.METADATA_KEY_DURATION)
            if (dur !in AdJump.AD_MIN_MS..AdJump.AD_MAX_MS || dur == notAd) return
            val now = SystemClock.uptimeMillis()
            if (dur == segment && now - segmentAt < dur + 5_000) return // same segment, metadata repeats
            main.removeCallbacks(step)
            countSkipped() // one ad followed another before the last step looked
            segment = dur
            segmentAt = now
            reportAdBreak(dur)
            main.postDelayed(step, 300)
        }

        /**
         * Tells "Find new trackers" an ad break started, so hosts YouTube
         * reaches around it are marked. A no-op while the finder is off.
         */
        private fun reportAdBreak(dur: Long) {
            val r = RoutingState.router ?: return
            try {
                val uid = packageManager.getApplicationInfo(c.packageName, 0).uid
                r.setAdSignal(uid.toLong(), dur + AdJump.AD_SIGNAL_EXTRA_MS)
            } catch (_: Exception) {
                // Package gone or router stopping: nothing to mark.
            }
        }

        /** The segment is over: it was skipped if a seek was asked for. */
        private fun countSkipped() {
            if (tries > 0) {
                AdJump.jumped.incrementAndGet()
                RoutingState.log("Ad jump: skipped a ${segment / 1000} s YouTube ad.")
            }
            tries = 0
        }

        private fun jump() {
            val dur = c.metadata?.getLong(MediaMetadata.METADATA_KEY_DURATION) ?: -1
            val st = c.playbackState
            // Done once the segment is over: the session resets (no state /
            // no actions, seen at every ad-to-video switch) or has another
            // length. Never seek again then: it would land in the video.
            if (dur != segment || st == null || st.actions == 0L) {
                countSkipped()
                return
            }
            if (tries > 0 && st.state == PlaybackState.STATE_PAUSED) {
                c.transportControls.seekTo(0)
                c.transportControls.play()
                notAd = dur
                tries = 0
                AdJump.undone.incrementAndGet()
                RoutingState.log("Ad jump: a ${dur / 1000} s video wasn't an ad; it plays from the start.")
                return
            }
            if (tries >= 3) {
                RoutingState.log("Ad jump: YouTube didn't move past a ${dur / 1000} s segment.")
                tries = 0
                return
            }
            tries++
            c.transportControls.seekTo(dur)
            main.postDelayed(step, 1_200)
        }

        override fun onSessionDestroyed() {
            main.removeCallbacks(step)
            watched.entries.removeAll { it.value === this }
        }
    }
}
