package io.github.legogit007.tvrouter

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import java.io.File
import java.io.IOException

/**
 * Keeps routing on when the user turned it on, so routed apps aren't left
 * on the home connection after a reboot, an app update, or the process
 * being killed.
 *
 * Sources:
 * - fgs/restrictions-bg-start: a foreground service may be started from the
 *   background after ACTION_BOOT_COMPLETED / ACTION_MY_PACKAGE_REPLACED.
 * - AOSP android17-release ActiveServices: any app whose ACTIVATE_VPN app-op
 *   is allowed (the user accepted the VPN dialog) may start a foreground
 *   service from the background (REASON_OP_ACTIVATE_VPN). That's why no
 *   battery-optimization exemption is asked for: Google TV's Settings maps
 *   both battery-optimization screens to an empty stub (EmptyStubActivity).
 * - Android 15 behaviour changes: BOOT_COMPLETED may not start dataSync,
 *   camera, mediaPlayback, phoneCall, mediaProjection or microphone services;
 *   this service is systemExempted, which isn't on that list.
 * - JobInfo.Builder: setPeriodic (at most once per interval) and
 *   setPersisted (needs RECEIVE_BOOT_COMPLETED).
 */
object AutoStart {
    private const val JOB_ID = 1001

    private fun flag(ctx: Context) = File(ctx.filesDir, "routing_wanted")

    fun isWanted(ctx: Context) = flag(ctx).isFile

    /** Called by the service: true when routing starts, false when the user stops it. */
    fun setWanted(ctx: Context, wanted: Boolean) {
        if (wanted) {
            mark(flag(ctx))
            val js = ctx.getSystemService(JobScheduler::class.java)
            if (js.getPendingJob(JOB_ID) == null) {
                js.schedule(
                    JobInfo.Builder(JOB_ID, ComponentName(ctx, WatchdogJob::class.java))
                        .setPeriodic(JobInfo.getMinPeriodMillis())
                        .setPersisted(true)
                        .build()
                )
            }
        } else {
            flag(ctx).delete()
            ctx.getSystemService(JobScheduler::class.java).cancel(JOB_ID)
        }
    }

    private fun liveFlag(ctx: Context) = File(ctx.filesDir, "routing_live")

    /** True while the VPN interface is up; cleared on every clean stop (GuardService). */
    fun isLive(ctx: Context) = liveFlag(ctx).isFile

    fun setLive(ctx: Context, live: Boolean) {
        if (live) mark(liveFlag(ctx)) else liveFlag(ctx).delete()
    }

    /** With no space left, routing still runs; only starting again by itself is lost. */
    private fun mark(flag: File) {
        if (flag.isFile) return
        try {
            flag.replaceText("1")
        } catch (e: IOException) {
            RoutingState.log("Routing may not start again by itself: ${e.message}")
        }
    }

    /**
     * Called by GuardService (":guard" process) after the main process died
     * while routing ran. Doesn't read RoutingState.router: that belongs to
     * the dead process. VpnService.prepare() has no side effect here: TV
     * Router is still the prepared VPN (only onRevoke, which clears the live
     * marker first, would change that), so Vpn.prepare returns true at once.
     */
    fun restartAfterDeath(ctx: Context) {
        if (!isWanted(ctx)) return
        try {
            if (VpnService.prepare(ctx) != null) return
            ctx.startForegroundService(
                Intent(ctx, RouterVpnService::class.java)
                    .setAction(RouterVpnService.ACTION_START)
                    .putExtra(RouterVpnService.EXTRA_REASON, "TV Router stopped unexpectedly")
            )
        } catch (_: Exception) {
            // ForegroundServiceStartNotAllowedException: the watchdog retries.
        }
    }

    /** Starts routing if the user wants it, consent still holds, and it isn't running. */
    fun tryStart(ctx: Context, reason: String) {
        if (!isWanted(ctx) || RoutingState.router != null) return
        if (VpnService.prepare(ctx) != null) {
            RoutingState.log("$reason: VPN permission is no longer granted; open TV Router to allow it.")
            return
        }
        try {
            ctx.startForegroundService(
                Intent(ctx, RouterVpnService::class.java).setAction(RouterVpnService.ACTION_START)
            )
            RoutingState.log("$reason: restarting routing.")
        } catch (e: Exception) {
            // ForegroundServiceStartNotAllowedException when no exemption applies.
            RoutingState.log("$reason: Android did not allow a background start (${e.javaClass.simpleName}).")
        }
    }
}

/** Starts routing after a reboot or an app update. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED -> AutoStart.tryStart(context, "After reboot")
            Intent.ACTION_MY_PACKAGE_REPLACED -> AutoStart.tryStart(context, "After update")
        }
    }
}

/**
 * Periodic check: restarts routing if the process was killed. Also runs the
 * daily update check when you turned it on and one is due (Updater.kt) on
 * its own thread, and the job lasts until that check ends.
 */
class WatchdogJob : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        AutoStart.tryStart(this, "Watchdog")
        // When a check starts, the job stays running until it ends (JobService:
        // return true and call jobFinished), so Android keeps the process for it.
        return Updater.checkIfDue(this) { jobFinished(params, false) }
    }
    override fun onStopJob(params: JobParameters?) = false
}
