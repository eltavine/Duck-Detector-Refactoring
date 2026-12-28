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
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Binds the isolatedProcess carrier that probes app-data access as isolated_app. */
public open class SelinuxIsolatedProbeManager(
    private val context: Context? = null,
    private val serviceClass: Class<out Service> = SelinuxIsolatedProbeService::class.java,
) {

    public open suspend fun collectSnapshot(): SelinuxIsolatedProbeSnapshot {
        val appContext = context?.applicationContext
            ?: return failure("SELinux isolated probe context unavailable.")
        return SelinuxIsolatedProbeSession(
            bind = { connection, executor -> bindIsolated(appContext, connection, executor) },
            unbind = { connection -> runCatching { appContext.unbindService(connection) } },
            call = { binder -> SelinuxIsolatedProbeProxy(binder).collectProbe() },
            callbackExecutor = CALLBACK_EXECUTOR,
            probeExecutor = PROBE_EXECUTOR,
            probeInFlight = PROBE_CALL_IN_FLIGHT,
            timeoutMs = DETECTION_TIMEOUT_MS,
            bindAttempts = BIND_ATTEMPTS,
        ).collect()
    }

    private fun bindIsolated(
        context: Context,
        connection: ServiceConnection,
        executor: Executor,
    ): Boolean {
        val intent = Intent(context, serviceClass)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.bindIsolatedService(
                intent,
                Context.BIND_AUTO_CREATE,
                ISOLATED_INSTANCE_NAME,
                executor,
                connection,
            )
        } else {
            context.bindService(intent, Context.BIND_AUTO_CREATE, executor, connection)
        }
    }

    private fun failure(reason: String): SelinuxIsolatedProbeSnapshot =
        SelinuxIsolatedProbeSnapshot(reason = reason)

    public companion object {
        private const val ISOLATED_INSTANCE_NAME = "duck_selinux_isolated_probe"
        private const val BIND_ATTEMPTS = 2
        private const val DETECTION_TIMEOUT_MS = 6_000L

        private fun daemonExecutor(name: String): Executor =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, name).apply { isDaemon = true }
            }

        private val CALLBACK_EXECUTOR = daemonExecutor("selinux-isolated-callback")
        private val PROBE_EXECUTOR = daemonExecutor("selinux-isolated-probe")
        private val PROBE_CALL_IN_FLIGHT = AtomicBoolean(false)
    }
}

internal fun parseIsolatedProbeResponse(raw: String): SelinuxIsolatedProbeSnapshot {
    val snapshot = SelinuxIsolatedProbeSnapshot.parse(raw)
    if (!snapshot.available) return snapshot
    val remainder = snapshot.uid % 100000
    if (snapshot.uid < 0 || remainder < 90000 || remainder >= 100000) {
        return SelinuxIsolatedProbeSnapshot(
            reason = "Isolated UID check failed: uid=${snapshot.uid}",
        )
    }
    return snapshot
}
