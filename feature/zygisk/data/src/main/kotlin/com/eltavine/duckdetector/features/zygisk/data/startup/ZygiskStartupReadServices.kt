/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.zygisk.data.startup

import android.app.Application
import android.app.Service
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.RemoteException
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupEarlyIoCapture

abstract class BaseZygiskStartupReadService : Service() {
    private var capturedBundle: Bundle = Bundle()
    private var disposableHelper: Boolean = false

    override fun onCreate() {
        super.onCreate()
        val processName = Application.getProcessName()
        disposableHelper = Process.isIsolated() ||
            (processName != null &&
                processName != applicationInfo.processName &&
                processName.contains(":zygisk_read_ord"))
        val bundle = Bundle()
        if (!disposableHelper) {
            bundle.putString(KEY_ERROR, "Unexpected helper process")
            capturedBundle = bundle
            return
        }
        try {
            val counters = StartupEarlyIoCapture.parseIoText(StartupEarlyIoCapture.readSelfIoText())
            bundle.putLong(KEY_SYSCR, counters.syscr)
            bundle.putLong(KEY_RCHAR, counters.rchar)
            bundle.putLong(KEY_EARLY_SYSCR, StartupEarlyIoCapture.getEarlySyscr())
            bundle.putLong(KEY_EARLY_RCHAR, StartupEarlyIoCapture.getEarlyRchar())
            StartupEarlyIoCapture.getEarlyError()?.let { bundle.putString(KEY_EARLY_ERROR, it) }
            bundle.putInt(KEY_PID, Process.myPid())
            bundle.putBoolean(KEY_ISOLATED, Process.isIsolated())
        } catch (error: Exception) {
            bundle.putString(KEY_ERROR, error.message ?: "Failed to read /proc/self/io")
        }
        capturedBundle = bundle
    }

    override fun onBind(intent: Intent?): IBinder {
        val handler = Handler(Looper.getMainLooper()) { request ->
            if (request.what != MSG_REQUEST) return@Handler true
            val recipient = request.replyTo ?: return@Handler true
            val reply = Message.obtain(null, MSG_REPLY)
            reply.data = Bundle(capturedBundle).apply {
                putProcfsSnapshot(StartupEarlyIoCapture.takeProcfsSnapshot())
            }
            try {
                recipient.send(reply)
            } catch (_: RemoteException) {
            }
            true
        }
        return Messenger(handler).binder
    }

    override fun onDestroy() {
        super.onDestroy()
        if (disposableHelper) {
            Process.killProcess(Process.myPid())
        }
    }

    companion object {
        const val MSG_REQUEST = 1
        const val MSG_REPLY = 2
        const val KEY_SYSCR = "syscr"
        const val KEY_RCHAR = "rchar"
        const val KEY_EARLY_SYSCR = "early_syscr"
        const val KEY_EARLY_RCHAR = "early_rchar"
        const val KEY_EARLY_ERROR = "early_error"
        const val KEY_PID = "pid"
        const val KEY_ISOLATED = "isolated"
        const val KEY_ERROR = "error"
    }
}

class ZygiskPlainIsoReadService1 : BaseZygiskStartupReadService()
class ZygiskPlainIsoReadService2 : BaseZygiskStartupReadService()
class ZygiskAppZygoteReadService1 : BaseZygiskStartupReadService()
class ZygiskAppZygoteReadService2 : BaseZygiskStartupReadService()
class ZygiskOrdinaryReadService1 : BaseZygiskStartupReadService()
class ZygiskOrdinaryReadService2 : BaseZygiskStartupReadService()
