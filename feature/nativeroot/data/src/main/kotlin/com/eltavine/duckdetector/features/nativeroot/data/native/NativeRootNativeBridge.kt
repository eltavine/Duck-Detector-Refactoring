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

package com.eltavine.duckdetector.features.nativeroot.data.native

import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector
import com.eltavine.duckdetector.core.scan.ScanExecutionGate
import com.eltavine.duckdetector.core.platform.TimingWorkerGate
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy

class NativeRootNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    // The repository schedules the phases separately; standalone callers use the same gate.
    suspend fun collectSnapshot(): NativeRootNativeSnapshot = ScanExecutionGate.shared {
        val base = collectBaseSnapshot()
        base.copy(findings = base.findings + collectSulistFinding())
    }

    internal fun collectBaseSnapshot(): NativeRootNativeSnapshot = collector.collect(
        readPayload = ::nativeCollectSnapshot,
        parse = ::parse,
        unavailable = { status -> NativeRootNativeSnapshot(collection = status) },
    )

    internal suspend fun collectSulistFinding(): NativeRootNativeFinding = ScanExecutionGate.exclusivePhase {
        TimingWorkerGate.Default.run(
            onBusy = {
                NativeRootNativeFinding(
                    "SYSCALL", "INFO", SULIST_LABEL, "Unavailable",
                    "Previous timing worker is still running",
                )
            },
            block = ::collectSulistFindingInternal,
        )
    }

    private fun collectSulistFindingInternal(): NativeRootNativeFinding = collector.collect(
        readPayload = ::nativeCollectSulist,
        parse = ::parseSulistFinding,
        unavailable = { status ->
            NativeRootNativeFinding(
                "SYSCALL", "INFO", SULIST_LABEL, "Unavailable",
                status.explain("Procfs child atime collection failed"),
            )
        },
    )

    internal fun parseSulistFinding(raw: String): NativeRootNativeFinding {
        val snapshot = parse(raw)
        require(snapshot.available && snapshot.findings.size == 1)
        return snapshot.findings.single().also {
            require(it.group == "SYSCALL" && it.label == SULIST_LABEL)
            require(when (it.value) {
                "Elevated difference" -> it.severity == "DANGER"
                "Below threshold", "Unavailable" -> it.severity == "INFO"
                else -> false
            })
        }
    }

    internal fun parse(raw: String): NativeRootNativeSnapshot {
        if (raw.isBlank()) {
            return NativeRootNativeSnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var snapshot = NativeRootNativeSnapshot()
        val findings = mutableListOf<NativeRootNativeFinding>()
        val findingCopyWires = mutableMapOf<Int, List<String>>()

        raw.lineSequence()
            .map { it.trimEnd('\r') }
            .filter { it.isNotBlank() }
            .forEach { line ->
                when {
                    line.startsWith("FINDING=") -> {
                        val parts = line.removePrefix("FINDING=").split('\t', limit = 5)
                        if (parts.size == 5) {
                            findings += NativeRootNativeFinding(
                                group = parts[0],
                                severity = parts[1],
                                label = parts[2].decodeValue(),
                                value = parts[3].decodeValue(),
                                detail = parts[4].decodeValue(),
                            )
                        }
                    }

                    line.startsWith("FINDING_COPY=") -> {
                        val parts = line.removePrefix("FINDING_COPY=").split('\t', limit = 4)
                        val index = parts.firstOrNull()?.toIntOrNull()
                        if (parts.size == 4 && index != null && index >= 0) {
                            findingCopyWires[index] = parts.drop(1)
                        }
                    }

                    line.contains('=') -> {
                        val key = line.substringBefore('=')
                        val value = line.substringAfter('=')
                        snapshot = snapshot.applyEntry(key, value)
                    }
                }
            }

        val typedFindings = findings.mapIndexed { index, finding ->
            finding.withWireCopy(findingCopyWires[index]) ?: finding
        }
        return snapshot.copy(findings = typedFindings)
    }

    /**
     * Attaches typed copy only when the label wire parses; value and detail fall back to raw
     * independently so a partially usable record never hides evidence.
     */
    private fun NativeRootNativeFinding.withWireCopy(wires: List<String>?): NativeRootNativeFinding? {
        if (wires == null) return null
        val label = NativeRootNativeCopyWire.parse(wires[0].decodeValue()) ?: return null
        val value = wires[1].decodeValue().takeIf { it.isNotEmpty() }
            ?.let(NativeRootNativeCopyWire::parse)
        val detail = wires[2].decodeValue().takeIf { it.isNotEmpty() }
            ?.let(NativeRootNativeCopyWire::parse)
        return copy(copy = NativeRootFindingCopy(label = label, value = value, detail = detail))
    }

    private fun NativeRootNativeSnapshot.applyEntry(
        key: String,
        value: String,
    ): NativeRootNativeSnapshot {
        return when (key) {
            "AVAILABLE" -> copy(available = value.asBool())
            "ROOT_FOUND" -> copy(rootDetected = value.asBool())
            "KERNELSU" -> copy(kernelSuDetected = value.asBool())
            "APATCH" -> copy(aPatchDetected = value.asBool())
            "MAGISK" -> copy(magiskDetected = value.asBool())
            "SUSFS" -> copy(susfsDetected = value.asBool())
            "KSU_VERSION" -> copy(kernelSuVersion = value.toLongOrNull() ?: kernelSuVersion)
            "PRCTL_HIT" -> copy(prctlProbeHit = value.asBool())
            "KERNELPATCH_SIDE_CHANNEL_ATTACK" -> copy(kernelPatchSideChannel = value.asBool())
            "KERNELPATCH_SIDE_CHANNEL_AVAILABLE" -> copy(kernelPatchSideChannelAvailable = value.asBool())
            "KERNELPATCH_SIDE_CHANNEL_DETAIL" -> copy(kernelPatchSideChannelDetail = value.decodeValue())
            "KERNELPATCH_SIDE_CHANNEL_DETAIL_COPY" -> copy(
                kernelPatchSideChannelDetailCopy = NativeRootNativeCopyWire.parse(value.decodeValue())
            )
            "KERNELPATCH_SUPERKEY" -> copy(kernelPatchSuperkey = value.asBool())
            "KERNELPATCH_SUPERKEY_AVAILABLE" -> copy(kernelPatchSuperkeyAvailable = value.asBool())
            "KERNELPATCH_SUPERKEY_CHECKED" -> copy(
                kernelPatchSuperkeyCheckedCount = value.toIntOrNull() ?: kernelPatchSuperkeyCheckedCount
            )

            "KERNELPATCH_SUPERKEY_HITS" -> copy(
                kernelPatchSuperkeyHitCount = value.toIntOrNull() ?: kernelPatchSuperkeyHitCount
            )

            "KERNELPATCH_SUPERKEY_DETAIL" -> copy(kernelPatchSuperkeyDetail = value.decodeValue())
            "KERNELPATCH_SUPERKEY_DETAIL_COPY" -> copy(
                kernelPatchSuperkeyDetailCopy = NativeRootNativeCopyWire.parse(value.decodeValue())
            )
            "DEVPTS_ABNORMAL_PERMISSION_FOUND" -> copy(devptsAbnormalPermission = value.asBool())
            "DEVPTS_ABNORMAL_PERMISSION_AVAILABLE" -> copy(devptsAbnormalPermissionAvailable = value.asBool())
            "DEVPTS_ABNORMAL_PERMISSION_CHECKED" -> copy(
                devptsAbnormalPermissionCheckedCount = value.toIntOrNull()
                    ?: devptsAbnormalPermissionCheckedCount
            )

            "DEVPTS_ABNORMAL_PERMISSION_DENIED" -> copy(
                devptsAbnormalPermissionDeniedCount = value.toIntOrNull()
                    ?: devptsAbnormalPermissionDeniedCount
            )

            "DEVPTS_ABNORMAL_PERMISSION_DETAIL" -> copy(devptsAbnormalPermissionDetail = value.decodeValue())
            "DEVPTS_ABNORMAL_PERMISSION_DETAIL_COPY" -> copy(
                devptsAbnormalPermissionDetailCopy = NativeRootNativeCopyWire.parse(value.decodeValue())
            )
            "PERMISSION_BOUNDARY_FOUND" -> copy(permissionBoundaryDetected = value.asBool())
            "PERMISSION_BOUNDARY_AVAILABLE" -> copy(permissionBoundaryAvailable = value.asBool())
            "PERMISSION_BOUNDARY_DETAIL" -> copy(permissionBoundaryDetail = value.decodeValue())
            "PERMISSION_BOUNDARY_DETAIL_COPY" -> copy(
                permissionBoundaryDetailCopy = NativeRootNativeCopyWire.parse(value.decodeValue())
            )
            "KSU_SUPERCALL_ATTEMPTED" -> copy(ksuSupercallAttempted = value.asBool())
            "KSU_SUPERCALL_HIT" -> copy(ksuSupercallProbeHit = value.asBool())
            "KSU_SUPERCALL_BLOCKED" -> copy(ksuSupercallBlocked = value.asBool())
            "KSU_SUPERCALL_SAFE_MODE" -> copy(ksuSupercallSafeMode = value.asBool())
            "KSU_SUPERCALL_LKM" -> copy(ksuSupercallLkm = value.asBool())
            "KSU_SUPERCALL_LATE_LOAD" -> copy(ksuSupercallLateLoad = value.asBool())
            "KSU_SUPERCALL_PR_BUILD" -> copy(ksuSupercallPrBuild = value.asBool())
            "KSU_SUPERCALL_MANAGER" -> copy(ksuSupercallManager = value.asBool())
            "SUSFS_HIT" -> copy(susfsProbeHit = value.asBool())
            "SUSFS_OUTCOME" -> copy(susfsProbeOutcome = SusfsProbeOutcome.fromCode(value.toLongOrNull()))
            "SUSFS_DETAIL" -> copy(susfsProbeDetail = value.decodeValue())
            "SUSFS_DETAIL_COPY" -> copy(
                susfsProbeDetailCopy = NativeRootNativeCopyWire.parse(value.decodeValue())
            )
            "SELF_SU_DOMAIN" -> copy(selfSuDomain = value.asBool())
            "SELF_CONTEXT" -> copy(selfContext = value.decodeValue())
            "SELF_KSU_DRIVER_FDS" -> copy(
                selfKsuDriverFdCount = value.toIntOrNull() ?: selfKsuDriverFdCount
            )

            "SELF_KSU_FDWRAPPER_FDS" -> copy(
                selfKsuFdwrapperFdCount = value.toIntOrNull() ?: selfKsuFdwrapperFdCount
            )

            "PATH_HITS" -> copy(pathHitCount = value.toIntOrNull() ?: pathHitCount)
            "PATH_CHECKS" -> copy(pathCheckCount = value.toIntOrNull() ?: pathCheckCount)
            "PATH_DENIED" -> copy(pathDeniedCount = value.toIntOrNull() ?: pathDeniedCount)
            "PROCESS_HITS" -> copy(processHitCount = value.toIntOrNull() ?: processHitCount)
            "PROCESS_CHECKED" -> copy(
                processCheckedCount = value.toIntOrNull() ?: processCheckedCount
            )

            "PROCESS_DENIED" -> copy(processDeniedCount = value.toIntOrNull() ?: processDeniedCount)
            "KERNEL_HITS" -> copy(kernelHitCount = value.toIntOrNull() ?: kernelHitCount)
            "KERNEL_SOURCES" -> copy(kernelSourceCount = value.toIntOrNull() ?: kernelSourceCount)
            "PROPERTY_HITS" -> copy(propertyHitCount = value.toIntOrNull() ?: propertyHitCount)
            "PROPERTY_CHECKS" -> copy(
                propertyCheckCount = value.toIntOrNull() ?: propertyCheckCount
            )

            else -> this
        }
    }

    private fun String.asBool(): Boolean = NativePayloadCodec.decodeFlag(this)

    private fun String.decodeValue(): String = NativePayloadCodec.decodeValue(this)

    internal fun threadUids(): LongArray? = collector.collect(
        readPayload = ::nativeThreadUids,
        parse = { it },
        unavailable = { null },
    )

    internal fun pageResidency(): IntArray? = collector.collect(
        readPayload = ::nativePageResidency,
        parse = { it },
        unavailable = { null },
    )

    private external fun nativeThreadUids(): LongArray
    private external fun nativePageResidency(): IntArray
    private external fun nativeCollectSnapshot(): String
    private external fun nativeCollectSulist(): String

    private companion object {
        const val SULIST_LABEL = "Procfs child atime observation"
    }
}
