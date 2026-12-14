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
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

internal object SuiProbes {
    private const val DIRECT = "Sui Binder"
    internal const val LEGACY = "Legacy Shizuku broadcast"
    internal const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    private const val SERVER_DESCRIPTOR = "moe.shizuku.server.IShizukuService"

    private data class DirectObservation(val signal: SuiSignal, val binder: IBinder? = null)
    private val directWorker = BoundedBinderCall({ reason -> DirectObservation(unavailable(DIRECT, reason)) })
    private val descriptorWorker = BoundedBinderCall({ reason -> reason })

    private val rawWorker = BoundedBinderCall({ reason -> unavailable("Legacy raw Binder", reason) }, timeoutMillis = 3000)
    private val legacyWorker = BoundedBinderCall({ reason -> unavailable(LEGACY, reason) }, timeoutMillis = 3000)

    suspend fun collect(
        context: Context,
        nativeMount: suspend (Context) -> SuiSignal = SuiNativeMountProbe::collect,
    ): List<SuiSignal> = buildList {
        addAll(collectGrouped(SuiSignalGroup.BINDER, DIRECT) { listOf(collectDirect()) })
        addAll(collectGrouped(SuiSignalGroup.BINDER, LEGACY) { listOf(legacyWorker.run { expired -> legacy(context, expired) }) })
        addAll(collectGrouped(SuiSignalGroup.MOUNTS, "Native isolated Sui mounts") { listOf(nativeMount(context)) })
        addAll(collectGrouped(SuiSignalGroup.BINDER, "Legacy raw Binder") {
            listOf(rawWorker.run { OriginalLegacyRequestProbe.describe(OriginalLegacyRequestProbe.collect(context, requireIsolated = false)) })
        })
        addAll(collectIndependent("Isolated coverage" to { SuiIsolatedProbe.collect(context) }))
        addAll(collectIndependent("Passive coverage" to { SuiArtifactProbes.collect(context) }))
        addAll(collectGrouped(SuiSignalGroup.TIMING, "Sui original Binder timing") {
            listOf(ScanExecutionGate.exclusivePhase { SuiBinderTimingProbe.run() })
        })
        addAll(collectGrouped(SuiSignalGroup.TIMING, OriginalSuiTimingProbe.LABEL) {
            listOf(ScanExecutionGate.exclusivePhase { OriginalSuiTimingProbe.collect() })
        }.map { row ->
            if (row.state == SuiSignalState.UNAVAILABLE)
                row.copy(state = SuiSignalState.DIAGNOSTIC_UNAVAILABLE)
            else row
        })
    }

    private suspend fun collectGrouped(
        group: SuiSignalGroup,
        label: String,
        probe: suspend () -> List<SuiSignal>,
    ): List<SuiSignal> = collectIndependent(label to probe).map { it.copy(group = group) }

    private fun collectDirect(): SuiSignal {
        val observation = directWorker.run(::direct)
        val binder = observation.binder ?: return observation.signal
        // The original observation is already positive. The optional remote
        // descriptor lookup has a separate worker and cannot revoke it.
        return withDescriptorEvidence(observation.signal) {
            descriptorWorker.run { expired ->
                if (expired()) "Descriptor deadline exceeded"
                else "Service descriptor: " + (binder.interfaceDescriptor ?: "null")
            }
        }
    }

    internal fun withDescriptorEvidence(observation: SuiSignal, lookup: () -> String): SuiSignal {
        val detail = try {
            lookup()
        } catch (failure: Exception) {
            PlatformFailureName.of(failure)
        } catch (failure: LinkageError) {
            PlatformFailureName.of(failure)
        }
        return observation.copy(detail = observation.detail + "; " + detail)
    }

    internal fun directResult(transacted: Boolean, returnedBinder: Boolean): SuiSignal {
        val finding = SuiRules.classifyBinder(transacted, returnedBinder, null)
        return signal(DIRECT, when (finding.verdict) {
            Verdict.CONFIRMED -> SuiSignalState.DETECTED
            Verdict.NOT_OBSERVED -> SuiSignalState.NOT_OBSERVED
            else -> SuiSignalState.UNAVAILABLE
        }, finding.evidence)
    }

    // Same original non-null return rule, observed in the child UID. Do not
    // send the remote Binder to the parent or invoke any service method.
    internal fun isolatedDirect(): SuiSignal =
        direct { false }.signal.copy(label = "Isolated Sui Binder")

    private fun direct(expired: () -> Boolean): DirectObservation {
        val activity = HiddenServiceManager.getService("activity").getOrThrow()
            ?: return DirectObservation(unavailable(DIRECT, "ActivityManager Binder unavailable"))
        if (expired()) return DirectObservation(unavailable(DIRECT, "Deadline exceeded"))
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
            return signal(LEGACY, SuiSignalState.UNSUPPORTED, "Shizuku target installed; request skipped")
        }
        if (expired()) return unavailable(LEGACY, "Deadline exceeded")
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
            return unavailable(LEGACY, "Framework rejected broadcast: " + PlatformFailureName.of(failure))
        }
        if (expired()) return unavailable(LEGACY, "Deadline exceeded")
        if (!latch.await(1200, TimeUnit.MILLISECONDS)) {
            return signal(LEGACY, SuiSignalState.NOT_OBSERVED, "No system-server callback within 1200 ms")
        }
        val binder = response.get() ?: return unavailable(LEGACY, "Callback did not contain a Binder")
        if (expired()) return unavailable(LEGACY, "Deadline exceeded")
        return descriptorResult(LEGACY, binder.interfaceDescriptor)
    }

    internal fun shizukuInstalled(context: Context): Boolean =
        try {
            context.packageManager.getPackageInfo(SHIZUKU_PACKAGE, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }

    internal fun descriptorResult(label: String, descriptor: String?): SuiSignal =
        if (descriptor == SERVER_DESCRIPTOR) {
            signal(label, SuiSignalState.DETECTED, "Service descriptor: $descriptor")
        } else {
            unavailable(label, "Unexpected service descriptor: ${descriptor ?: "null"}")
        }

    internal fun mount(): SuiSignal {
        val label = "Sui mount artifacts"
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
                unavailable(label, "No root mount record in current process mountinfo")
            } else if (hits.isEmpty()) {
                signal(label, SuiSignalState.NOT_OBSERVED, "No exact Sui mount marker in the current process")
            } else {
                signal(label, SuiSignalState.ARTIFACT, hits.joinToString("\n"))
            }
        } catch (_: Exception) {
            if (hits.isNotEmpty()) signal(label, SuiSignalState.ARTIFACT, hits.joinToString("\n"))
            else unavailable(label, "Current process mountinfo unavailable")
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

    private fun unavailable(label: String, reason: String) =
        signal(label, SuiSignalState.UNAVAILABLE, reason)

    private fun signal(label: String, state: SuiSignalState, detail: String) =
        SuiSignal(label = label, state = state, detail = detail)
}
