package com.pavelstsefanovich.simplepasswordmanager.security

import android.os.SystemClock
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Enforces both foreground inactivity auto-lock and background grace-period auto-lock
 * using monotonic SystemClock.elapsedRealtime() timestamps.
 */
class AutoLockController(
    private val isUnlocked: () -> Boolean,
    private val foregroundTimeoutSecProvider: () -> Int,
    private val backgroundGraceSecProvider: () -> Int,
    private val onAutoLock: () -> Unit,
) : DefaultLifecycleObserver {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var tickerJob: Job? = null
    private var lastActivityElapsedMs: Long = SystemClock.elapsedRealtime()
    private var backgroundedAtElapsedMs: Long = 0L
    private var inForeground: Boolean = true

    fun registerActivity() {
        lastActivityElapsedMs = SystemClock.elapsedRealtime()
    }

    fun startMonitoring() {
        if (tickerJob?.isActive == true) return
        lastActivityElapsedMs = SystemClock.elapsedRealtime()
        tickerJob = scope.launch {
            while (isActive) {
                delay(1000L)
                if (inForeground && isUnlocked()) {
                    val timeoutMs = foregroundTimeoutSecProvider().coerceAtLeast(15) * 1000L
                    val idleMs = SystemClock.elapsedRealtime() - lastActivityElapsedMs
                    if (idleMs >= timeoutMs) {
                        onAutoLock()
                    }
                }
            }
        }
    }

    override fun onStart(owner: LifecycleOwner) {
        inForeground = true
        val bgAt = backgroundedAtElapsedMs
        backgroundedAtElapsedMs = 0L
        if (bgAt > 0L && isUnlocked()) {
            val graceMs = backgroundGraceSecProvider().coerceAtLeast(0) * 1000L
            val awayMs = SystemClock.elapsedRealtime() - bgAt
            if (awayMs >= graceMs) {
                onAutoLock()
                return
            }
        }
        lastActivityElapsedMs = SystemClock.elapsedRealtime()
    }

    override fun onStop(owner: LifecycleOwner) {
        inForeground = false
        if (!isUnlocked()) {
            backgroundedAtElapsedMs = 0L
            return
        }
        val graceSec = backgroundGraceSecProvider().coerceAtLeast(0)
        if (graceSec == 0) {
            backgroundedAtElapsedMs = 0L
            onAutoLock()
        } else {
            backgroundedAtElapsedMs = SystemClock.elapsedRealtime()
        }
    }
}
