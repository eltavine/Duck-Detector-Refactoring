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

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import com.eltavine.duckdetector.features.zygisk.domain.StartupReadSample
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignal
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

internal class ZygiskStartupReadProbe(
    private val context: Context,
) {
    suspend fun collect(): ZygiskStartupReadObservation = withContext(Dispatchers.IO) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return@withContext ZygiskStartupReadObservation(
                state = ZygiskStartupReadState.UNSUPPORTED,
                detail = "App Zygote isolated controls require Android 10 (API 29) or higher.",
            )
        }
        val plain = listOfNotNull(
            queryService(ZygiskPlainIsoReadService1::class.java),
            queryService(ZygiskPlainIsoReadService2::class.java),
        )
        val appZygote = listOfNotNull(
            queryService(ZygiskAppZygoteReadService1::class.java),
            queryService(ZygiskAppZygoteReadService2::class.java),
        )
        ZygiskStartupReadObservation.evaluate(plain = plain, appZygote = appZygote)
    }

    private suspend fun queryService(serviceClass: Class<*>): StartupReadSample? {
        val connected = CompletableDeferred<IBinder>()
        val result = CompletableDeferred<StartupReadSample?>()
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service != null) connected.complete(service) else result.complete(null)
            }
            override fun onServiceDisconnected(name: ComponentName?) {
                result.complete(null)
            }
            override fun onBindingDied(name: ComponentName?) {
                result.complete(null)
            }
            override fun onNullBinding(name: ComponentName?) {
                result.complete(null)
            }
        }
        val replyMessenger = Messenger(Handler(Looper.getMainLooper()) { msg ->
            if (msg.what == BaseZygiskStartupReadService.MSG_REPLY) {
                val data = msg.data
                val isolated = data.getBoolean(BaseZygiskStartupReadService.KEY_ISOLATED, false)
                val error = data.getString(BaseZygiskStartupReadService.KEY_ERROR)
                if (error == null && isolated) {
                    result.complete(
                        StartupReadSample(
                            syscr = data.getLong(BaseZygiskStartupReadService.KEY_SYSCR, -1L),
                            rchar = data.getLong(BaseZygiskStartupReadService.KEY_RCHAR, -1L),
                            pid = data.getInt(BaseZygiskStartupReadService.KEY_PID, -1),
                        ),
                    )
                } else {
                    result.complete(null)
                }
            }
            true
        })

        return withTimeoutOrNull(3_000L) {
            try {
                val bound = context.bindService(
                    Intent(context, serviceClass),
                    conn,
                    Context.BIND_AUTO_CREATE,
                )
                if (!bound) return@withTimeoutOrNull null
                val binder = connected.await()
                val req = Message.obtain(null, BaseZygiskStartupReadService.MSG_REQUEST).apply {
                    replyTo = replyMessenger
                }
                Messenger(binder).send(req)
                result.await()
            } catch (_: Exception) {
                null
            } finally {
                runCatching { context.unbindService(conn) }
            }
        }
    }
}

internal fun ZygiskStartupReadObservation.methodResult(): ZygiskMethodResult = ZygiskMethodResult(
    method = ZygiskMethod.STARTUP_READ_DIFF,
    summary = when (state) {
        ZygiskStartupReadState.DETECTED -> "Elevated (+$deltaSyscr reads)"
        else -> state.label
    },
    outcome = when (state) {
        ZygiskStartupReadState.DETECTED -> ZygiskMethodOutcome.DETECTED
        ZygiskStartupReadState.CLEAN -> ZygiskMethodOutcome.CLEAN
        else -> ZygiskMethodOutcome.SUPPORT
    },
    detail = detail.ifBlank {
        "Compares cold-start /proc/self/io syscr and rchar between plain isolated services and app_zygote isolated controls."
    },
)

internal fun ZygiskStartupReadObservation.signalOrNull(): ZygiskSignal? {
    if (!detected) return null
    return ZygiskSignal(
        id = "zygisk_startup_read_diff",
        label = "Startup read I/O anomaly",
        value = "+$deltaSyscr reads (${"%.1f".format(syscrRatio)}x)",
        group = ZygiskSignalGroup.CROSS_PROCESS,
        severity = ZygiskSignalSeverity.DANGER,
        detail = detail,
        direct = true,
    )
}
