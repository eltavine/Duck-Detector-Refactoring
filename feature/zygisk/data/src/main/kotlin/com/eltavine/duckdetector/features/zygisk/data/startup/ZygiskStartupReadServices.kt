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
import java.io.File

abstract class BaseZygiskStartupReadService : Service() {
    private var capturedBundle: Bundle = Bundle()

    override fun onCreate() {
        super.onCreate()
        val bundle = Bundle()
        try {
            var syscr = -1L
            var rchar = -1L
            File("/proc/self/io").useLines { lines ->
                for (line in lines) {
                    val trimmed = line.trim()
                    when {
                        trimmed.startsWith("syscr:") ->
                            syscr = trimmed.removePrefix("syscr:").trim().toLongOrNull() ?: -1L
                        trimmed.startsWith("rchar:") ->
                            rchar = trimmed.removePrefix("rchar:").trim().toLongOrNull() ?: -1L
                    }
                }
            }
            bundle.putLong(KEY_SYSCR, syscr)
            bundle.putLong(KEY_RCHAR, rchar)
            bundle.putInt(KEY_PID, Process.myPid())
            bundle.putBoolean(KEY_ISOLATED, Process.isIsolated())
        } catch (error: Exception) {
            bundle.putString(KEY_ERROR, error.message ?: "Failed to read /proc/self/io")
        }
        capturedBundle = bundle
    }

    override fun onBind(intent: Intent?): IBinder {
        val handler = Handler(Looper.getMainLooper()) { request ->
            val reply = Message.obtain(null, MSG_REPLY)
            reply.data = capturedBundle
            try {
                request.replyTo?.send(reply)
            } catch (_: RemoteException) {
            }
            true
        }
        return Messenger(handler).binder
    }

    override fun onDestroy() {
        super.onDestroy()
        if (Process.isIsolated()) {
            Process.killProcess(Process.myPid())
        }
    }

    companion object {
        const val MSG_REQUEST = 1
        const val MSG_REPLY = 2
        const val KEY_SYSCR = "syscr"
        const val KEY_RCHAR = "rchar"
        const val KEY_PID = "pid"
        const val KEY_ISOLATED = "isolated"
        const val KEY_ERROR = "error"
    }
}

class ZygiskPlainIsoReadService1 : BaseZygiskStartupReadService()
class ZygiskPlainIsoReadService2 : BaseZygiskStartupReadService()
class ZygiskAppZygoteReadService1 : BaseZygiskStartupReadService()
class ZygiskAppZygoteReadService2 : BaseZygiskStartupReadService()
