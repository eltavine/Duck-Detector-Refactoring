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

package com.eltavine.duckdetector.features.lsposed.data.startup

import android.app.Application
import android.app.Service
import android.content.ComponentName
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.RemoteException
import android.system.Os

class OrdinaryStartupService : StartupIoService(false, ":duck_startup_normal")
class IsolatedStartupService : StartupIoService(true, ":duck_startup_isolated")

abstract class StartupIoService(
    private val isolated: Boolean,
    private val suffix: String,
) : Service() {
    private var disposable = false
    private lateinit var sample: Bundle

    override fun onCreate() {
        super.onCreate()
        // Android 15 ActiveServices appends the component class for a plain isolated service.
        val instance = if (isolated) ":" + ComponentName(this, IsolatedStartupService::class.java).className else ""
        val process = Application.getProcessName()
        disposable = process == packageName + suffix + instance &&
            process != applicationInfo.processName && Process.isIsolated() == isolated &&
            applicationInfo.className == null
        sample = Bundle()
        if (Build.VERSION.SDK_INT != 35 || !disposable) {
            sample.putString("error", "Unexpected helper process or API")
            return
        }
        try {
            val counts = readStartupIo()
            sample.putLong("syscr", counts.syscr)
            sample.putLong("syscw", counts.syscw)
            sample.putLong("start", Process.getStartRequestedElapsedRealtime())
            sample.putInt("parent", Os.getppid())
            sample.putInt("pid", Process.myPid())
        } catch (error: Exception) {
            sample.putString("error", error.message ?: "Cannot read /proc/self/io")
        }
    }

    override fun onBind(intent: Intent?): IBinder {
        val handler = Handler(Looper.getMainLooper()) { request ->
            val result = Message.obtain()
            result.data = sample
            try {
                request.replyTo?.send(result)
            } catch (_: RemoteException) {
                // The client timed out or died. ActivityManager owns the remaining binding.
            }
            true
        }
        return Messenger(handler).binder
    }

    override fun onDestroy() {
        super.onDestroy()
        // A cached ordinary process would contaminate the next scan.
        if (disposable) Process.killProcess(Process.myPid())
    }
}
