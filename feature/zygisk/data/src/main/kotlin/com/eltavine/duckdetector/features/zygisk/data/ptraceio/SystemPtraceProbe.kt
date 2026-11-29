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

package com.eltavine.duckdetector.features.zygisk.data.ptraceio

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.system.Os
import com.eltavine.duckdetector.features.zygisk.data.native.SystemPtraceNativeBridge
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceObservation
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

class SystemPtraceProbe(private val context: Context?) {
    suspend fun collect(): SystemPtraceObservation = withContext(Dispatchers.IO) {
        val api = Build.VERSION.SDK_INT
        fun unavailable(reason: String) = SystemPtraceObservation(requested = true, api = api, error = reason)
        if (api < 29) return@withContext unavailable("Android 10 or later is required")
        val host = context ?: return@withContext unavailable("No service binding context")
        val connected = CompletableDeferred<IBinder>()
        val result = CompletableDeferred<String>()
        fun lost(reason: String) {
            val failure = IllegalStateException(reason)
            connected.completeExceptionally(failure)
            result.completeExceptionally(failure)
        }
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service == null) lost("Isolated service returned no binder") else connected.complete(service)
            }
            override fun onServiceDisconnected(name: ComponentName?) = lost("Isolated service disconnected")
            override fun onBindingDied(name: ComponentName?) = lost("Isolated service binding died")
            override fun onNullBinding(name: ComponentName?) = lost("Isolated service rejected the binding")
        }
        val callback = object : Binder() {
            override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
                if (code != SystemPtraceProtocol.RESULT) return super.onTransact(code, data, reply, flags)
                data.enforceInterface(SystemPtraceProtocol.CALLBACK)
                data.readString()?.let { result.complete(it) } ?: lost("Empty I/O report")
                return true
            }
        }
        try {
            val payload = withTimeoutOrNull(180_000L) {
                check(host.bindIsolatedService(
                    Intent(host, SystemPtraceService::class.java), Context.BIND_AUTO_CREATE,
                    "ptrace_" + UUID.randomUUID().toString().replace("-", ""),
                    Dispatchers.IO.asExecutor(), connection,
                )) { "Isolated I/O service could not be bound" }
                val service = connected.await()
                val request = Parcel.obtain()
                try {
                    request.writeInterfaceToken(SystemPtraceProtocol.SERVICE)
                    request.writeInt(Os.getppid())
                    request.writeStrongBinder(callback)
                    check(service.transact(SystemPtraceProtocol.MEASURE, request, null, IBinder.FLAG_ONEWAY)) {
                        "Isolated I/O service rejected the request"
                    }
                } finally {
                    request.recycle()
                }
                result.await()
            } ?: return@withContext unavailable("Isolated I/O probe timed out")
            SystemPtraceNativeBridge.parse(payload)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            unavailable(failure.message ?: "Isolated I/O probe failed")
        } finally {
            runCatching { host.unbindService(connection) }
            connected.cancel()
            result.cancel()
        }
    }
}
