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

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import android.system.Os
import com.eltavine.duckdetector.features.zygisk.data.native.SystemPtraceNativeBridge
import java.util.concurrent.atomic.AtomicBoolean

internal object SystemPtraceProtocol {
    const val SERVICE = "com.eltavine.duckdetector.ptraceio.SERVICE"
    const val CALLBACK = "com.eltavine.duckdetector.ptraceio.CALLBACK"
    const val MEASURE = IBinder.FIRST_CALL_TRANSACTION
    const val RESULT = IBinder.FIRST_CALL_TRANSACTION
}

class SystemPtraceService : Service() {
    private val used = AtomicBoolean(false)
    private val endpoint = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code != SystemPtraceProtocol.MEASURE) return super.onTransact(code, data, reply, flags)
            data.enforceInterface(SystemPtraceProtocol.SERVICE)
            val zygotePid = data.readInt()
            val callback = data.readStrongBinder() ?: return true
            val payload = when {
                !Process.isIsolated() -> "FAILURE=Service is not isolated"
                !used.compareAndSet(false, true) -> "FAILURE=Service already used"
                // Both processes must be children of the same system zygote
                zygotePid <= 1 || zygotePid != Os.getppid() -> "FAILURE=App and isolated service have different zygote parents"
                else -> SystemPtraceNativeBridge().collectPayload(zygotePid)
            }
            val result = Parcel.obtain()
            try {
                result.writeInterfaceToken(SystemPtraceProtocol.CALLBACK)
                result.writeString(payload)
                callback.transact(SystemPtraceProtocol.RESULT, result, null, IBinder.FLAG_ONEWAY)
            } finally {
                result.recycle()
            }
            return true
        }
    }

    override fun onBind(intent: Intent?): IBinder = endpoint

    override fun onDestroy() {
        super.onDestroy()
        // ActivityManager handles our death and clears the service's process cgroup
        Process.killProcess(Process.myPid())
    }
}
