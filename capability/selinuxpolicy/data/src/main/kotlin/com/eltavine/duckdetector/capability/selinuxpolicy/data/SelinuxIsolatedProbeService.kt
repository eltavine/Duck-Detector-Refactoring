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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process

/** Runs only in an isolatedProcess service, so its SELinux domain is isolated_app. */
public class SelinuxIsolatedProbeService : Service() {

    private val bridge = SelinuxIsolatedProbeNativeBridge()

    private val binder = object : Binder() {
        override fun onTransact(
            code: Int,
            data: Parcel,
            reply: Parcel?,
            flags: Int,
        ): Boolean {
            return when (code) {
                INTERFACE_TRANSACTION -> {
                    reply?.writeString(SelinuxIsolatedProbeProtocol.DESCRIPTOR)
                    true
                }

                SelinuxIsolatedProbeProtocol.TRANSACTION_COLLECT_PROBE -> {
                    data.enforceInterface(SelinuxIsolatedProbeProtocol.DESCRIPTOR)
                    val payload = SelinuxIsolatedProbePayloadCodec.encode(
                        bridge.collectSnapshot(resolveDataDir()),
                    )
                    reply?.writeNoException()
                    reply?.writeString(payload)
                    true
                }

                else -> super.onTransact(code, data, reply, flags)
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? {
        if (!Process.isIsolated()) return null
        return binder
    }

    private fun resolveDataDir(): String {
        val direct = runCatching { applicationInfo.dataDir }.getOrNull().orEmpty()
        if (direct.isNotBlank()) return direct
        val name = runCatching { packageName }.getOrNull().orEmpty()
        val uid = Process.myUid()
        if (name.isBlank() || uid < 0) return ""
        return "/data/user/${uid / 100000}/$name"
    }
}
