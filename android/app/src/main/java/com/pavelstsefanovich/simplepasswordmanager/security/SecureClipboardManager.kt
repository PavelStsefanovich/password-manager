package com.pavelstsefanovich.simplepasswordmanager.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

interface ClipboardCopier {
    fun copy(label: String, text: String, isSensitive: Boolean, clearAfterSeconds: Int)
    fun clearIfPending()
}

class SecureClipboardManager(context: Context) : ClipboardCopier {
    private val clipboard =
        context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val generation = AtomicLong(0L)
    private var clearJob: Job? = null

    override fun copy(label: String, text: String, isSensitive: Boolean, clearAfterSeconds: Int) {
        val clip = ClipData.newPlainText(label, text)
        if (isSensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)

        clearJob?.cancel()
        clearJob = null
        val token = generation.incrementAndGet()
        if (isSensitive && clearAfterSeconds > 0) {
            clearJob = scope.launch {
                delay(clearAfterSeconds * 1000L)
                if (generation.get() == token) {
                    clearSystemClipboard()
                }
            }
        }
    }

    override fun clearIfPending() {
        val job = clearJob
        if (job != null && job.isActive) {
            job.cancel()
            generation.incrementAndGet()
            clearSystemClipboard()
        }
        clearJob = null
    }

    private fun clearSystemClipboard() {
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }
}
