package io.github.legogit007.tvrouter

import android.util.Log
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import tvroute.Router

/**
 * What routing is doing right now, and what it has to say: the single
 * source of truth for everything in the app process that reads it (the
 * screen, the adb provider, blocking, ad jump, the updater).
 *
 * [RouterVpnService] is the only writer of [snapshot]. Readers either take
 * the current value ([router], [snapshot]`.value`) or collect the flows.
 * Every function here is safe to call from any thread.
 *
 * A process-wide object rather than a class handed to each reader: Android
 * creates the VPN service, the content provider and the broadcast receivers
 * itself, so there is no constructor to pass a shared instance through, and
 * the routing engine itself exists once per process.
 */
object RoutingState {

    /** What the VPN service is doing, so the screen shows real progress. */
    enum class Phase { OFF, STARTING, ON, UPDATING }

    /** One consistent view of routing; replaced as a whole on every change. */
    data class Snapshot(
        /** The running routing engine; null while routing is off. */
        val router: Router? = null,
        val phase: Phase = Phase.OFF,
        /** Apps routed but blocked because their country's tunnel isn't up. */
        val blocked: List<String> = emptyList(),
        /** Routed apps blocked by strict mode because they can see location. */
        val blockedPrivacy: List<String> = emptyList(),
        /** Apps on the normal connection being filtered now (on the direct exit). */
        val filteredHome: List<String> = emptyList()
    )

    private val _snapshot = MutableStateFlow(Snapshot())
    val snapshot: StateFlow<Snapshot> = _snapshot.asStateFlow()

    /** The running routing engine, or null while routing is off. */
    val router: Router? get() = _snapshot.value.router
    val phase: Phase get() = _snapshot.value.phase
    val blocked: List<String> get() = _snapshot.value.blocked
    val blockedPrivacy: List<String> get() = _snapshot.value.blockedPrivacy
    val filteredHome: List<String> get() = _snapshot.value.filteredHome

    /**
     * Something the screen shows changed: the phase, or stored settings such
     * as countries (an adb import, a list update). The screen rebuilds on each.
     * Buffered and never suspends; a slow reader misses only repeats.
     */
    private val _changes = MutableSharedFlow<Unit>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    val changes: SharedFlow<Unit> = _changes.asSharedFlow()

    /** Lines for the in-app log. Never key material. */
    private val _log = MutableSharedFlow<String>(extraBufferCapacity = LOG_BUFFER, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    val log: SharedFlow<String> = _log.asSharedFlow()

    /**
     * Problems the viewer must see on the TV screen, not only in the
     * Diagnostics log (NN/g heuristics 1 and 9). Each is also logged.
     */
    private val _notices = MutableSharedFlow<String>(extraBufferCapacity = NOTICE_BUFFER, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    val notices: SharedFlow<String> = _notices.asSharedFlow()

    /**
     * The last log lines, in memory only, for the adb "status" read
     * (ImportProvider) when the screen isn't open. Same lines as the in-app
     * log.
     */
    private val recent = ArrayDeque<String>()

    /**
     * Where log lines also go. Logcat only in debug builds: lines name apps,
     * UIDs and destination addresses, and Android's "Log Info Disclosure"
     * guidance says to sanitize logcat output in non-debug builds. Replaced
     * in unit tests, which have no Android logcat.
     */
    @Volatile internal var logcat: (String) -> Unit = { if (BuildConfig.DEBUG) Log.i(TAG, it) }

    fun recentLog(): List<String> = synchronized(recent) { recent.toList() }

    /** Adds a line to the in-app log and the adb status log. */
    fun log(line: String) {
        logcat(line)
        synchronized(recent) {
            recent.addLast(line)
            while (recent.size > RECENT_LINES) recent.removeFirst()
        }
        _log.tryEmit(line)
    }

    /** Logs [line] and shows it on the TV screen. */
    fun notice(line: String) {
        log(line)
        _notices.tryEmit(line)
    }

    /** Tells the screen to rebuild, e.g. after a config was imported over adb. */
    fun stateChanged() {
        _changes.tryEmit(Unit)
    }

    // ---- Written only by RouterVpnService. ----

    internal fun setPhase(phase: Phase) {
        _snapshot.update { it.copy(phase = phase) }
        stateChanged()
    }

    internal fun setRouter(router: Router?) {
        _snapshot.update { it.copy(router = router) }
    }

    internal fun setApps(blocked: List<String>, blockedPrivacy: List<String>, filteredHome: List<String>) {
        _snapshot.update { it.copy(blocked = blocked, blockedPrivacy = blockedPrivacy, filteredHome = filteredHome) }
    }

    /**
     * [router] stopped: no engine, no blocked or filtered apps, phase OFF.
     * Does nothing when another router runs by now.
     */
    internal fun stopped(router: Router?) {
        _snapshot.update { if (it.router == null || it.router === router) Snapshot() else it }
        stateChanged()
    }

    private const val TAG = "TvRouter"
    internal const val RECENT_LINES = 200
    private const val LOG_BUFFER = 256
    private const val NOTICE_BUFFER = 16
}
