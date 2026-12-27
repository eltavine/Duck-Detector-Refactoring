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
import com.eltavine.duckdetector.features.sui.domain.SuiDetailArg
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.Mutex

/** Independent observations from a real ordinary isolated UID. */
internal object SuiIsolatedProbe {
    const val DESCRIPTOR = "com.eltavine.duckdetector.sui.isolated"
    const val ROW_DESCRIPTOR = "com.eltavine.duckdetector.sui.isolated.row"
    private enum class Phase(val code: Int, val fixed: SuiFixedLabel, val timeout: Long) {
        DIRECT(IBinder.FIRST_CALL_TRANSACTION, SuiFixedLabel.ISOLATED_SUI_BINDER, 3000),
        RAW(IBinder.FIRST_CALL_TRANSACTION + 1, SuiFixedLabel.ISOLATED_LEGACY_RAW_BINDER, 3000),
        FRAMEWORK(IBinder.FIRST_CALL_TRANSACTION + 3, SuiFixedLabel.ISOLATED_LEGACY_SHIZUKU_BROADCAST, 3000),
        PASSIVE(IBinder.FIRST_CALL_TRANSACTION + 2, SuiFixedLabel.ISOLATED_PASSIVE_COVERAGE, 10000);

        val semantics: SuiSignalLabel get() = fixedLabel(fixed)
        val label: String get() = semantics.canonical()
    }

    internal const val DIRECT = IBinder.FIRST_CALL_TRANSACTION
    internal const val FRAMEWORK = IBinder.FIRST_CALL_TRANSACTION + 3
    internal const val RAW = IBinder.FIRST_CALL_TRANSACTION + 1
    internal const val PASSIVE = IBinder.FIRST_CALL_TRANSACTION + 2

    private val workers = Phase.entries.associateWith { phase ->
        BoundedBinderCall({ reason -> unavailable(phase.semantics, reason) }, timeoutMillis = phase.timeout)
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
                phase.semantics to suspend {
                    val rows = collectIndependent(phase.semantics to { collectPhase(binder, phase, canRequest) })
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
        val label = phase.semantics
        if (phase == Phase.RAW && VerifiedLegacyBroadcastCarrier.supportedCodes() == null) {
            return listOf(typedSignal(label, messageDetail(SuiDetailKind.UNSUPPORTED_AIDL_LAYOUT), SuiSignalState.UNSUPPORTED))
        }
        if ((phase == Phase.RAW || phase == Phase.FRAMEWORK) && !canRequest) {
            return listOf(
                typedSignal(
                    label,
                    messageDetail(SuiDetailKind.TARGET_ABSENCE_UNVERIFIED_SKIPPED),
                    SuiSignalState.UNSUPPORTED,
                ),
            )
        }
        fun unavailable(detail: SuiSignalDetail) = listOf(typedSignal(label, detail, SuiSignalState.UNAVAILABLE))
        if (binder == null || !binder.isBinderAlive) {
            return unavailable(messageDetail(SuiDetailKind.ISOLATED_SERVICE_UNAVAILABLE))
        }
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
                val detail = data.readString().orEmpty()
                val semantics = data.readSignalLabel() ?: return false
                val detailSemantics = data.readSignalDetail() ?: return false
                val accepted = retained.add(
                    uid,
                    SuiSignal(label, detail, state, group, semantics, detailSemantics),
                )
                reply.writeNoException()
                reply.writeInt(if (accepted) 1 else 0)
                return true
            }
        } else null
        val result = try {
            workers.getValue(phase).run { expired ->
                if (expired()) return@run unavailable(messageDetail(SuiDetailKind.DEADLINE_EXCEEDED))
                val data = Parcel.obtain()
                val reply = Parcel.obtain()
                try {
                    data.writeInterfaceToken(DESCRIPTOR)
                    data.writeInt(if (canRequest) 1 else 0)
                    if (passive) data.writeStrongBinder(sink)
                    if (!binder.transact(phase.code, data, reply, 0)) {
                        return@run unavailable(messageDetail(SuiDetailKind.ISOLATED_TRANSACTION_REJECTED))
                    }
                    reply.readException()
                    val uid = reply.readInt()
                    if (uid == Process.myUid() || uid % 100000 !in 99000..99999) {
                        return@run unavailable(
                            messageDetail(SuiDetailKind.UNEXPECTED_ISOLATED_UID, SuiDetailArg.Raw(uid.toString())),
                        )
                    }
                    val count = reply.readInt()
                    if (passive) {
                        if (!retained.matchesCompletion(uid, count)) {
                            return@run unavailable(messageDetail(SuiDetailKind.INCOMPLETE_PASSIVE_STREAM))
                        }
                        return@run emptyList()
                    }
                    if (count != 1) {
                        return@run unavailable(
                            messageDetail(
                                SuiDetailKind.INVALID_ISOLATED_RESULT_COUNT,
                                SuiDetailArg.Count(count.toLong()),
                            ),
                        )
                    }
                    val rawLabel = reply.readString() ?: error("Missing isolated label")
                    if (rawLabel != phase.label) {
                        return@run unavailable(messageDetail(SuiDetailKind.UNEXPECTED_ISOLATED_RESULT_LABEL))
                    }
                    val state = SuiSignalState.entries.getOrNull(reply.readInt())
                        ?: error("Unexpected isolated result state")
                    val rawDetail = reply.readString().orEmpty()
                    val semantics = reply.readSignalLabel() ?: error("Missing isolated label semantics")
                    val innerDetail = reply.readSignalDetail() ?: error("Missing isolated detail semantics")
                    check(semantics.canonical() == rawLabel) { "Isolated label semantics mismatch" }
                    check(innerDetail.canonical() == rawDetail) { "Isolated detail semantics mismatch" }
                    val detail = SuiSignalDetail.IsolatedUid(uid, innerDetail)
                    listOf(typedSignal(semantics, detail, state))
                } finally {
                    data.recycle()
                    reply.recycle()
                }
            }
        } catch (failure: Exception) {
            unavailable(rawDetail(com.eltavine.duckdetector.core.platform.PlatformFailureName.of(failure)))
        }
        return retained.close() + result
    }

    private fun unavailable(label: SuiSignalLabel, reason: String) =
        listOf(typedSignal(label, rawDetail(reason), SuiSignalState.UNAVAILABLE))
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
                        SuiIsolatedProbe.FRAMEWORK -> listOf(frameWorkResult(context, canRequest))
                        SuiIsolatedProbe.RAW -> listOf(
                            if (canRequest) OriginalLegacyRequestProbe.describe(
                                OriginalLegacyRequestProbe.collect(context, requireIsolated = true),
                            ) else typedSignal(
                                fixedLabel(SuiFixedLabel.ISOLATED_LEGACY_RAW_BINDER),
                                messageDetail(SuiDetailKind.TARGET_ABSENCE_UNVERIFIED),
                                SuiSignalState.UNSUPPORTED,
                            ),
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
                    reply.writeSignalLabel(it.labelSemantics ?: SuiSignalLabel.Raw(it.label))
                    reply.writeSignalDetail(it.detailSemantics ?: SuiSignalDetail.Raw(it.detail))
                }
                return true
            }
        }
    }

    private fun frameWorkResult(context: Context, canRequest: Boolean): SuiSignal {
        val label = fixedLabel(SuiFixedLabel.ISOLATED_LEGACY_SHIZUKU_BROADCAST)
        return if (canRequest) {
            SuiProbes.legacy(context, { false }, parentVerifiedTargetAbsent = true)
                .copy(label = label.canonical(), labelSemantics = label)
        } else {
            typedSignal(
                label,
                messageDetail(SuiDetailKind.TARGET_ABSENCE_UNVERIFIED),
                SuiSignalState.UNSUPPORTED,
            )
        }
    }

    private fun publishRow(sink: IBinder, row: SuiSignal) {
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            val label = SuiSignalLabel.Isolated(row.labelSemantics ?: SuiSignalLabel.Raw(row.label))
            val detailText = row.detail.take(16000)
            val detail = if (detailText == row.detail) {
                row.detailSemantics ?: SuiSignalDetail.Raw(row.detail)
            } else {
                SuiSignalDetail.Raw(detailText)
            }
            data.writeInterfaceToken(SuiIsolatedProbe.ROW_DESCRIPTOR)
            data.writeString(label.canonical())
            data.writeInt(row.state.ordinal)
            data.writeInt(row.group.ordinal)
            data.writeString(detailText)
            data.writeSignalLabel(label)
            data.writeSignalDetail(detail)
            check(sink.transact(IBinder.FIRST_CALL_TRANSACTION, data, reply, 0))
            reply.readException()
            check(reply.readInt() == 1) { "Passive evidence receiver closed" }
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

}
