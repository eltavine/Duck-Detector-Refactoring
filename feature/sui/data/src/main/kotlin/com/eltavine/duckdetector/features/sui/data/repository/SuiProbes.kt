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

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.Parcel
import com.eltavine.duckdetector.core.scan.ScanExecutionGate
import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.core.platform.HiddenServiceManager
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

internal object SuiProbes {
    private val DIRECT = fixedLabel(SuiFixedLabel.DIRECT_BINDER)
    internal const val LEGACY = "Legacy Shizuku broadcast"
    private val LEGACY_LABEL = fixedLabel(SuiFixedLabel.LEGACY_BROADCAST)
    private val RAW_LABEL = fixedLabel(SuiFixedLabel.LEGACY_RAW_BINDER)
    internal const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    private const val SERVER_DESCRIPTOR = "moe.shizuku.server.IShizukuService"

    private data class DirectObservation(val signal: SuiSignal, val binder: IBinder? = null)
    private val directWorker = BoundedBinderCall({ reason -> DirectObservation(unavailable(DIRECT, rawDetail(reason))) })
    private val descriptorWorker = BoundedBinderCall({ reason -> rawDetail(reason) })

    private val rawWorker = BoundedBinderCall({ reason -> unavailable(RAW_LABEL, rawDetail(reason)) }, timeoutMillis = 3000)
    private val legacyWorker = BoundedBinderCall({ reason -> unavailable(LEGACY_LABEL, rawDetail(reason)) }, timeoutMillis = 3000)

    suspend fun collect(
        context: Context,
        nativeMount: suspend (Context) -> SuiSignal = SuiNativeMountProbe::collect,
    ): List<SuiSignal> = buildList {
        addAll(collectGrouped(SuiSignalGroup.BINDER, DIRECT) { listOf(collectDirect()) })
        addAll(collectGrouped(SuiSignalGroup.BINDER, LEGACY_LABEL) { listOf(legacyWorker.run { expired -> legacy(context, expired) }) })
        addAll(collectGrouped(SuiSignalGroup.MOUNTS, fixedLabel(SuiFixedLabel.NATIVE_ISOLATED_MOUNTS)) { listOf(nativeMount(context)) })
        addAll(collectGrouped(SuiSignalGroup.BINDER, RAW_LABEL) {
            listOf(rawWorker.run { OriginalLegacyRequestProbe.describe(OriginalLegacyRequestProbe.collect(context, requireIsolated = false)) })
        })
        addAll(collectIndependent(fixedLabel(SuiFixedLabel.ISOLATED_COVERAGE) to { SuiIsolatedProbe.collect(context) }))
        addAll(collectIndependent(fixedLabel(SuiFixedLabel.PASSIVE_COVERAGE) to { SuiArtifactProbes.collect(context) }))
        addAll(collectGrouped(SuiSignalGroup.TIMING, fixedLabel(SuiFixedLabel.ORIGINAL_BINDER_TIMING)) {
            listOf(ScanExecutionGate.exclusivePhase { SuiBinderTimingProbe.run() })
        })
        addAll(collectGrouped(SuiSignalGroup.TIMING, fixedLabel(SuiFixedLabel.PAIRED_KERNEL_TIMING)) {
            listOf(ScanExecutionGate.exclusivePhase { OriginalSuiTimingProbe.collect() })
        }.map { row ->
            if (row.state == SuiSignalState.UNAVAILABLE)
                row.copy(state = SuiSignalState.DIAGNOSTIC_UNAVAILABLE)
            else row
        })
    }

    private suspend fun collectGrouped(
        group: SuiSignalGroup,
        label: SuiSignalLabel,
        probe: suspend () -> List<SuiSignal>,
    ): List<SuiSignal> = collectIndependent(label to probe).map { it.copy(group = group) }

    private fun collectDirect(): SuiSignal {
        val observation = directWorker.run(::direct)
        val binder = observation.binder ?: return observation.signal
        // The original observation is already positive. The optional remote
        // descriptor lookup has a separate worker and cannot revoke it.
        return withDescriptorEvidence(observation.signal) {
            descriptorWorker.run { expired ->
                if (expired()) messageDetail(SuiDetailKind.DESCRIPTOR_DEADLINE_EXCEEDED)
                else messageDetail(SuiDetailKind.SERVICE_DESCRIPTOR, rawArg(binder.interfaceDescriptor ?: "null"))
            }
        }
    }

    internal fun withDescriptorEvidence(observation: SuiSignal, lookup: () -> SuiSignalDetail): SuiSignal {
        val descriptor = try {
            lookup()
        } catch (failure: Exception) {
            rawDetail(PlatformFailureName.of(failure))
        } catch (failure: LinkageError) {
            rawDetail(PlatformFailureName.of(failure))
        }
        val base = observation.detailSemantics ?: rawDetail(observation.detail)
        val combined = SuiSignalDetail.AppendDescriptor(base, descriptor)
        return observation.copy(detail = combined.canonical(), detailSemantics = combined)
    }

    internal fun directResult(transacted: Boolean, returnedBinder: Boolean): SuiSignal {
        val finding = SuiRules.classifyBinder(transacted, returnedBinder, null)
        return signal(DIRECT, when (finding.verdict) {
            Verdict.CONFIRMED -> SuiSignalState.DETECTED
            Verdict.NOT_OBSERVED -> SuiSignalState.NOT_OBSERVED
            else -> SuiSignalState.UNAVAILABLE
        }, rawDetail(finding.evidence))
    }

    // Same original non-null return rule, observed in the child UID. Do not
    // send the remote Binder to the parent or invoke any service method.
    internal fun isolatedDirect(): SuiSignal {
        val label = fixedLabel(SuiFixedLabel.ISOLATED_SUI_BINDER)
        return direct { false }.signal.copy(label = label.canonical(), labelSemantics = label)
    }

    private fun direct(expired: () -> Boolean): DirectObservation {
        val activity = HiddenServiceManager.getService("activity").getOrThrow()
            ?: return DirectObservation(unavailable(DIRECT, messageDetail(SuiDetailKind.ACTIVITY_MANAGER_UNAVAILABLE)))
        if (expired()) return DirectObservation(unavailable(DIRECT, messageDetail(SuiDetailKind.DEADLINE_EXCEEDED)))
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        try {
            data.writeInterfaceToken("android.app.IActivityManager")
            data.writeInt(2)
            val handled = activity.transact(0x5f535549, data, reply, 0)
            if (!handled) return DirectObservation(directResult(false, false))
            reply.readException()
            val binder = reply.readStrongBinder()
            return DirectObservation(directResult(true, binder != null), binder)
        } finally {
            reply.recycle()
            data.recycle()
        }
    }

    internal fun legacy(context: Context, expired: () -> Boolean, parentVerifiedTargetAbsent: Boolean = false): SuiSignal {
        // The manifest query makes the target visible on Android 11+.
        // Never request a Binder from an actually installed Shizuku application.
        if (!parentVerifiedTargetAbsent && shizukuInstalled(context)) {
            return signal(LEGACY_LABEL, SuiSignalState.UNSUPPORTED, messageDetail(SuiDetailKind.SHIZUKU_TARGET_INSTALLED))
        }
        if (expired()) return unavailable(LEGACY_LABEL, messageDetail(SuiDetailKind.DEADLINE_EXCEEDED))
        val response = AtomicReference<IBinder?>()
        val latch = CountDownLatch(1)
        val callback = object : Binder() {
            override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
                if (code != IBinder.FIRST_CALL_TRANSACTION || Binder.getCallingUid() != 1000) {
                    return super.onTransact(code, data, reply, flags)
                }
                try {
                    data.readStrongBinder()?.let { response.compareAndSet(null, it) }
                } catch (_: RuntimeException) {
                    // A malformed callback must not become evidence.
                } finally {
                    latch.countDown()
                }
                return true
            }
        }
        val extras = Bundle().apply { putBinder("binder", callback) }
        // Use framework AIDL marshaling, not guessed OEM transaction IDs.
        try {
            context.sendBroadcast(Intent("rikka.shizuku.intent.action.REQUEST_BINDER").apply {
                setPackage(SHIZUKU_PACKAGE)
                putExtra("data", extras)
            })
        } catch (failure: SecurityException) {
            return unavailable(LEGACY_LABEL, messageDetail(SuiDetailKind.BROADCAST_REJECTED, rawArg(PlatformFailureName.of(failure))))
        }
        if (expired()) return unavailable(LEGACY_LABEL, messageDetail(SuiDetailKind.DEADLINE_EXCEEDED))
        if (!latch.await(1200, TimeUnit.MILLISECONDS)) {
            return signal(LEGACY_LABEL, SuiSignalState.NOT_OBSERVED, messageDetail(SuiDetailKind.NO_SERVER_CALLBACK))
        }
        val binder = response.get() ?: return unavailable(LEGACY_LABEL, messageDetail(SuiDetailKind.CALLBACK_WITHOUT_BINDER))
        if (expired()) return unavailable(LEGACY_LABEL, messageDetail(SuiDetailKind.DEADLINE_EXCEEDED))
        return descriptorResult(LEGACY_LABEL, binder.interfaceDescriptor)
    }

    internal fun shizukuInstalled(context: Context): Boolean =
        try {
            context.packageManager.getPackageInfo(SHIZUKU_PACKAGE, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }

    internal fun descriptorResult(label: SuiSignalLabel, descriptor: String?): SuiSignal =
        if (descriptor == SERVER_DESCRIPTOR) {
            signal(label, SuiSignalState.DETECTED, messageDetail(SuiDetailKind.SERVICE_DESCRIPTOR, rawArg(descriptor)))
        } else {
            unavailable(label, messageDetail(SuiDetailKind.UNEXPECTED_SERVICE_DESCRIPTOR, rawArg(descriptor ?: "null")))
        }

    internal fun mount(): SuiSignal {
        val label = fixedLabel(SuiFixedLabel.SUI_MOUNT_ARTIFACTS)
        val hits = mutableListOf<String>()
        return try {
            var hasRoot = false
            File("/proc/self/mountinfo").useLines { lines ->
                lines.forEach { line ->
                    val fields = mountFields(line)
                    if (fields?.get(4) == "/") hasRoot = true
                    if (isSuiMount(line) && hits.size < 8) hits.add(line)
                }
            }
            if (hits.isEmpty() && !hasRoot) {
                unavailable(label, messageDetail(SuiDetailKind.NO_ROOT_MOUNT_RECORD))
            } else if (hits.isEmpty()) {
                signal(label, SuiSignalState.NOT_OBSERVED, messageDetail(SuiDetailKind.NO_SUI_MOUNT_MARKER))
            } else {
                signal(label, SuiSignalState.ARTIFACT, rawDetail(hits.joinToString("\n")))
            }
        } catch (_: Exception) {
            if (hits.isNotEmpty()) signal(label, SuiSignalState.ARTIFACT, rawDetail(hits.joinToString("\n")))
            else unavailable(label, messageDetail(SuiDetailKind.MOUNTINFO_UNAVAILABLE))
        }
    }

    internal fun isSuiMount(line: String): Boolean {
        mountFields(line) ?: return false
        return SuiRules.isSpecificMount(line)
    }

    private fun mountFields(line: String): List<String>? {
        val separator = line.indexOf(" - ")
        if (separator < 0) return null
        val fields = line.substring(0, separator).split(' ')
        if (fields.size < 6 || fields[0].toIntOrNull() == null || fields[1].toIntOrNull() == null) return null
        return fields
    }

    private fun unavailable(label: SuiSignalLabel, detail: SuiSignalDetail) =
        signal(label, SuiSignalState.UNAVAILABLE, detail)

    private fun signal(label: SuiSignalLabel, state: SuiSignalState, detail: SuiSignalDetail) =
        typedSignal(label = label, detail = detail, state = state)
}
