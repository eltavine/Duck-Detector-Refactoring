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

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.SystemClock
import android.system.Os
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStartupIo
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoCounters
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoPair
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

class StartupIoProbe(private val context: Context) {
    suspend fun collect(): LSPosedStartupIo = withContext(Dispatchers.IO) {
        val pairs = mutableListOf<StartupIoPair>()
        try {
            val kernel = Os.uname().release
            if (Build.VERSION.SDK_INT != 35 || !Process.is64Bit() ||
                Build.SUPPORTED_64_BIT_ABIS.firstOrNull() != "arm64-v8a" ||
                !kernel.startsWith("6.6.") || context.applicationInfo.className != null
            ) return@withContext LSPosedStartupIo(supported = false)
            val reference = startupIoReference(
                Build.FINGERPRINT, kernel, context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            )
            withTimeoutOrNull(15_000L) {
                repeat(LSPosedStartupIo.PAIR_COUNT) {
                    pairs += coroutineScope {
                        val ordinary = async { sample(false) }
                        val isolated = async { sample(true) }
                        StartupIoPair(ordinary.await(), isolated.await())
                    }
                }
                LSPosedStartupIo(pairs.toList(), reference = reference)
            } ?: LSPosedStartupIo(pairs.toList(), "Startup I/O services timed out")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            LSPosedStartupIo(pairs.toList(), error.message ?: "Startup I/O collection failed")
        }
    }

    private suspend fun sample(isolated: Boolean): StartupIoCounters {
        val type = if (isolated) IsolatedStartupService::class.java else OrdinaryStartupService::class.java
        val intent = Intent(context, type)
        val connected = CompletableDeferred<IBinder>()
        val sample = CompletableDeferred<StartupIoCounters>()
        val role = if (isolated) "Isolated" else "Ordinary"
        fun failed(reason: String) {
            val failure = IllegalStateException("$role helper · $reason")
            connected.completeExceptionally(failure)
            sample.completeExceptionally(failure)
        }
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, service: IBinder) {
                if (name != intent.component) failed("Unexpected component") else connected.complete(service)
            }
            override fun onNullBinding(name: ComponentName) = failed("Null binding")
            override fun onBindingDied(name: ComponentName) = failed("Binding died")
            override fun onServiceDisconnected(name: ComponentName) = failed("Service disconnected")
        }
        val started = SystemClock.elapsedRealtime()
        val parent = Os.getppid()
        val receiver = Messenger(Handler(Looper.getMainLooper()) { message ->
            try {
                sample.complete(message.readSample(isolated, started, parent))
            } catch (error: RuntimeException) {
                failed(error.message ?: "Invalid startup response")
            }
            true
        })
        val retired = CompletableDeferred<Unit>()
        val death = IBinder.DeathRecipient { retired.complete(Unit) }
        var endpoint: IBinder? = null
        try {
            val result = try {
                check(context.bindService(intent, connection, Context.BIND_AUTO_CREATE)) { "$role service unavailable" }
                val service = connected.await()
                service.linkToDeath(death, 0)
                endpoint = service
                Messenger(service).send(Message.obtain().apply { replyTo = receiver })
                sample.await()
            } finally {
                connected.cancel()
                sample.cancel()
                runCatching { context.unbindService(connection) }
            }
            // Unbinding permits caching. Keep the endpoint alive until the fork actually exits.
            retired.await()
            return result
        } finally {
            runCatching { endpoint?.unlinkToDeath(death, 0) }
            retired.cancel()
        }
    }

    private fun Message.readSample(isolated: Boolean, started: Long, parent: Int): StartupIoCounters {
        check(sendingUid >= 0 && (sendingUid != Process.myUid()) == isolated) { "Unexpected UID" }
        data.getString("error")?.let { error(it) }
        check(data.getLong("start") in started..SystemClock.elapsedRealtime()) { "Reused process" }
        check(parent > 1 && data.getInt("parent") == parent) { "Different zygote parents" }
        val pid = data.getInt("pid")
        check(pid > 1 && pid != Process.myPid()) { "Invalid PID" }
        val reads = data.getLong("syscr", -1)
        val writes = data.getLong("syscw", -1)
        check(reads > 0 && writes > 0) { "Invalid startup counters" }
        return StartupIoCounters(reads, writes)
    }
}
