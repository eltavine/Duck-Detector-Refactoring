// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.nativeroot.data.service

import android.app.Service
import android.content.Intent
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.RemoteException
import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex

/** Only the isolated service performs a second observation. No addresses or credentials cross Binder. */
class PageResidencyService : Service() {
    private val workers = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val collecting = Mutex()
    private val endpoint = Messenger(Handler(Looper.getMainLooper()) { request ->
        if (request.what != COLLECT || request.sendingUid != applicationInfo.uid) return@Handler false
        val reply = request.replyTo ?: return@Handler true
        workers.launch {
            val sample = if (collecting.tryLock()) {
                try {
                    NativeRootNativeBridge().pageResidency()
                } finally {
                    collecting.unlock()
                }
            } else null
            ensureActive()
            try {
                reply.send(Message.obtain(null, COLLECT).apply { data.putIntArray(RESULT, sample) })
            } catch (_: SecurityException) {
                // The isolated sender may be unable to reply under a device-specific policy.
            } catch (_: RemoteException) {
                // The caller has already gone away. Never retry an observation for a different scan.
            }
        }
        true
    })

    override fun onBind(intent: Intent): IBinder? = if (Process.isIsolated()) endpoint.binder else null

    override fun onDestroy() {
        workers.cancel()
        super.onDestroy()
    }

    internal companion object {
        const val COLLECT = 1
        const val RESULT = "residency"
    }
}
