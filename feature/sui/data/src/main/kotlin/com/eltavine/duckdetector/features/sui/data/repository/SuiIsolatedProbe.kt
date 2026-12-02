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


package com.eltavine.duckdetector.features.sui.data.repository

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.Mutex

/** Independent observations from a real ordinary isolated UID. */
internal object SuiIsolatedProbe {
    const val DESCRIPTOR = "com.eltavine.duckdetector.sui.isolated"
    const val ROW_DESCRIPTOR = "com.eltavine.duckdetector.sui.isolated.row"
    private enum class Phase(val code: Int, val label: String, val timeout: Long) {
        DIRECT(IBinder.FIRST_CALL_TRANSACTION, "Isolated Sui Binder", 3000),
        RAW(IBinder.FIRST_CALL_TRANSACTION + 1, "Isolated legacy raw Binder", 3000),
        FRAMEWORK(IBinder.FIRST_CALL_TRANSACTION + 3, "Isolated legacy Shizuku broadcast", 3000),
        PASSIVE(IBinder.FIRST_CALL_TRANSACTION + 2, "Isolated passive coverage", 10000),
    }

    internal const val DIRECT = IBinder.FIRST_CALL_TRANSACTION
    internal const val FRAMEWORK = IBinder.FIRST_CALL_TRANSACTION + 3
    internal const val RAW = IBinder.FIRST_CALL_TRANSACTION + 1
    internal const val PASSIVE = IBinder.FIRST_CALL_TRANSACTION + 2

    private val workers = Phase.entries.associateWith { phase ->
        BoundedBinderCall({ reason -> unavailable(phase.label, reason) }, timeoutMillis = phase.timeout)
    }

    private val scanMutex = Mutex()
    private val PASSIVE_GROUPS = setOf(
        SuiSignalGroup.MOUNTS, SuiSignalGroup.FILES, SuiSignalGroup.PROCESS,
        SuiSignalGroup.PACKAGES, SuiSignalGroup.ENVIRONMENT,
    )

    suspend fun collect(context: Context): List<SuiSignal> = scanMutex.withLock {
        val canRequest = try { !SuiProbes.shizukuInstalled(context) } catch (_: Exception) { false }
        val ready = CompletableDeferred<IBinder?>()
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) { ready.complete(service) }
            override fun onNullBinding(name: ComponentName?) { ready.complete(null) }
            override fun onBindingDied(name: ComponentName?) { ready.complete(null) }
            override fun onServiceDisconnected(name: ComponentName?) { ready.complete(null) }
        }
        withBindingCleanup(
            bind = { context.bindService(Intent(context, SuiIsolatedService::class.java), connection, Context.BIND_AUTO_CREATE) },
            unbind = { context.unbindService(connection) },
        ) { bound ->
            val binder = if (bound) withTimeoutOrNull(5000) { ready.await() } else null
            collectIndependent(*Phase.entries.map { phase ->
                phase.label to suspend {
                    val rows = collectIndependent(phase.label to { collectPhase(binder, phase, canRequest) })
                    if (phase == Phase.PASSIVE) rows else rows.map { it.copy(group = SuiSignalGroup.BINDER) }
                }
            }.toTypedArray())
        }
    }

    // Context.bindService may register the connection before returning false
    // or throwing. Always attempt cleanup; an unregistered connection is OK.
    internal suspend fun <T> withBindingCleanup(
        bind: () -> Boolean,
        unbind: () -> Unit,
        collect: suspend (Boolean) -> T,
    ): T = try {
        val bound = try {
            bind()
        } catch (failure: kotlinx.coroutines.CancellationException) {
            throw failure
        } catch (_: Exception) {
            false
        }
        collect(bound)
    } finally {
        try {
            unbind()
        } catch (_: IllegalArgumentException) {
            // Connection was never registered, or was already removed.
        } catch (_: SecurityException) {
            // The platform rejected the cleanup request.
        }
    }

    private fun collectPhase(binder: IBinder?, phase: Phase, canRequest: Boolean): List<SuiSignal> {
        if (phase == Phase.RAW && VerifiedLegacyBroadcastCarrier.supportedCodes() == null) {
            return listOf(SuiSignal(phase.label, "Unsupported AIDL transaction layout", SuiSignalState.UNSUPPORTED))
        }
        if ((phase == Phase.RAW || phase == Phase.FRAMEWORK) && !canRequest) {
            return listOf(SuiSignal(phase.label, "Target package absence not verified; request skipped", SuiSignalState.UNSUPPORTED))
        }
        fun unavailable(reason: String) = unavailable(phase.label, reason)
        if (binder == null || !binder.isBinderAlive) return unavailable("Isolated service connection unavailable")
        val passive = phase == Phase.PASSIVE
        val retained = IsolatedEvidenceBuffer()
        // A per-request callback carries only completed evidence rows, not
        // service handles. Late replies from a timed-out scan are ignored.
        val sink = if (passive) object : Binder() {
            override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
                if (code != IBinder.FIRST_CALL_TRANSACTION || reply == null) return super.onTransact(code, data, reply, flags)
                data.enforceInterface(ROW_DESCRIPTOR)
                val uid = Binder.getCallingUid()
                val label = data.readString() ?: return false
                val state = SuiSignalState.entries.getOrNull(data.readInt()) ?: return false
                val group = SuiSignalGroup.entries.getOrNull(data.readInt()) ?: return false
                if (group !in PASSIVE_GROUPS) return false
                val accepted = retained.add(uid, SuiSignal(label, data.readString().orEmpty(), state, group))
                reply.writeNoException()
                reply.writeInt(if (accepted) 1 else 0)
                return true
            }
        } else null
        val result = try {
            workers.getValue(phase).run { expired ->
                if (expired()) return@run unavailable("Deadline exceeded")
                val data = Parcel.obtain()
                val reply = Parcel.obtain()
                try {
                    data.writeInterfaceToken(DESCRIPTOR)
                    data.writeInt(if (canRequest) 1 else 0)
                    if (passive) data.writeStrongBinder(sink)
                    if (!binder.transact(phase.code, data, reply, 0)) {
                        return@run unavailable("Isolated service rejected transaction")
                    }
                    reply.readException()
                    val uid = reply.readInt()
                    if (uid == Process.myUid() || uid % 100000 !in 99000..99999) {
                        return@run unavailable("Unexpected isolated process UID: $uid")
                    }
                    val count = reply.readInt()
                    if (passive) {
                        if (!retained.matchesCompletion(uid, count)) return@run unavailable("Incomplete passive evidence stream")
                        return@run emptyList()
                    }
                    if (count != 1) return@run unavailable("Invalid isolated result count: $count")
                    val label = reply.readString() ?: error("Missing isolated label")
                    if (label != phase.label) return@run unavailable("Unexpected isolated result label")
                    val state = SuiSignalState.entries.getOrNull(reply.readInt())
                        ?: error("Unexpected isolated result state")
                    listOf(SuiSignal(label, "uid=$uid; ${reply.readString().orEmpty()}", state))
                } finally {
                    data.recycle()
                    reply.recycle()
                }
            }
        } catch (failure: Exception) {
            unavailable(com.eltavine.duckdetector.core.platform.PlatformFailureName.of(failure))
        }
        return retained.close() + result
    }

    private fun unavailable(label: String, reason: String) = listOf(SuiSignal(label, reason, SuiSignalState.UNAVAILABLE))
}

/** Non-exported; package absence is checked by the ordinary parent before binding. */
class SuiIsolatedService : Service() {
    override fun onBind(intent: Intent?): IBinder? {
        if (!Process.isIsolated() || Process.myUid() % 100000 !in 99000..99999) return null
        return object : Binder() {
            override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
                if (code !in SuiIsolatedProbe.DIRECT..SuiIsolatedProbe.FRAMEWORK || reply == null) return super.onTransact(code, data, reply, flags)
                data.enforceInterface(SuiIsolatedProbe.DESCRIPTOR)
                val canRequest = data.readInt() == 1
                val passive = code == SuiIsolatedProbe.PASSIVE
                val sink = if (passive) data.readStrongBinder() ?: return false else null
                val identity = Binder.clearCallingIdentity()
                val signals = try {
                    val context = this@SuiIsolatedService
                    when (code) {
                        SuiIsolatedProbe.DIRECT -> listOf(SuiProbes.isolatedDirect())
                        SuiIsolatedProbe.FRAMEWORK -> listOf(
                            if (canRequest) SuiProbes.legacy(context, { false }, parentVerifiedTargetAbsent = true)
                                .copy(label = "Isolated legacy Shizuku broadcast")
                            else SuiSignal("Isolated legacy Shizuku broadcast", "Target absence not verified", SuiSignalState.UNSUPPORTED),
                        )
                        SuiIsolatedProbe.RAW -> listOf(
                            if (canRequest) OriginalLegacyRequestProbe.describe(
                                OriginalLegacyRequestProbe.collect(context, requireIsolated = true),
                            ) else SuiSignal("Isolated legacy raw Binder", "Target absence not verified", SuiSignalState.UNSUPPORTED),
                        )
                        else -> SuiArtifactProbes.collect(context) { row ->
                            publishRow(requireNotNull(sink), row)
                        }
                    }
                } finally {
                    Binder.restoreCallingIdentity(identity)
                }
                reply.writeNoException()
                reply.writeInt(Process.myUid())
                reply.writeInt(signals.size)
                if (!passive) signals.forEach {
                    reply.writeString(it.label)
                    reply.writeInt(it.state.ordinal)
                    reply.writeString(it.detail)
                }
                return true
            }
        }
    }

    private fun publishRow(sink: IBinder, row: SuiSignal) {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeInterfaceToken(SuiIsolatedProbe.ROW_DESCRIPTOR)
            data.writeString("Isolated: ${row.label}")
            data.writeInt(row.state.ordinal)
            data.writeInt(row.group.ordinal)
            data.writeString(row.detail.take(16000))
            check(sink.transact(IBinder.FIRST_CALL_TRANSACTION, data, reply, 0))
            reply.readException()
            check(reply.readInt() == 1) { "Passive evidence receiver closed" }
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

}
