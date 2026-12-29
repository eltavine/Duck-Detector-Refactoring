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

package com.eltavine.duckdetector.features.nativeroot.data.repository

import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeSnapshot
import com.eltavine.duckdetector.features.nativeroot.data.probes.CgroupProcessLeakProbeResult
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuManagerFingerprintProbeResult
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuThroneHuntProbeResult
import com.eltavine.duckdetector.features.nativeroot.data.probes.MountNamespaceDriftProbeResult
import com.eltavine.duckdetector.features.nativeroot.data.probes.TempRootArtifactProbeResult
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootGroup
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.UiText

internal fun buildMethods(
    snapshot: NativeRootNativeSnapshot,
    findings: List<NativeRootFinding>,
    shellTmpDetail: String,
    rootProcessDetail: String,
    shellTmpDetailCopy: UiText? = null,
    rootProcessDetailCopy: UiText? = null,
    cgroupResult: CgroupProcessLeakProbeResult,
    mountNamespaceResult: MountNamespaceDriftProbeResult,
    managerFingerprintResult: KernelSuManagerFingerprintProbeResult,
    tempRootArtifactResult: TempRootArtifactProbeResult,
    throneHuntResult: KernelSuThroneHuntProbeResult,
): List<NativeRootMethodResult> {
    val typedFindings = findings.map { it.withTypedSemantics() }
    val directFindings =
        typedFindings.filter { it.group == NativeRootGroup.SYSCALL || it.group == NativeRootGroup.SIDE_CHANNEL }
    val runtimeFindings =
        typedFindings.filter {
            it.group == NativeRootGroup.PATH ||
                    it.group == NativeRootGroup.PROCESS ||
                    it.group == NativeRootGroup.PACKAGE
        }
    val kernelFindings = typedFindings.filter { it.group == NativeRootGroup.KERNEL }
    val propertyFindings = typedFindings.filter { it.group == NativeRootGroup.PROPERTY }

    val evidence = NativeRootMethodEvidence(
        snapshot,
        typedFindings,
        shellTmpDetail,
        rootProcessDetail,
        shellTmpDetailCopy,
        rootProcessDetailCopy,
        cgroupResult,
        mountNamespaceResult,
        managerFingerprintResult,
        tempRootArtifactResult,
        throneHuntResult,
        directFindings,
        runtimeFindings,
        kernelFindings,
        propertyFindings,
    )
    fun label(result: NativeRootMethodResult): NativeRootMethodResult {
        val current = result.copy ?: return result
        return result.copy(copy = current.copy(label = result.method.displayLabel()))
    }
    return evidence.kernelInterfaceMethods().map(::label) +
        evidence.namespaceAndArtifactMethods().map { label(it.withArtifactCopy(evidence)) }
}

/** What every Native Root method row reads: the scan's evidence and its findings by group. */
internal class NativeRootMethodEvidence(
    val snapshot: NativeRootNativeSnapshot,
    val findings: List<NativeRootFinding>,
    val shellTmpDetail: String,
    val rootProcessDetail: String,
    val shellTmpDetailCopy: UiText?,
    val rootProcessDetailCopy: UiText?,
    val cgroupResult: CgroupProcessLeakProbeResult,
    val mountNamespaceResult: MountNamespaceDriftProbeResult,
    val managerFingerprintResult: KernelSuManagerFingerprintProbeResult,
    val tempRootArtifactResult: TempRootArtifactProbeResult,
    val throneHuntResult: KernelSuThroneHuntProbeResult,
    val directFindings: List<NativeRootFinding>,
    val runtimeFindings: List<NativeRootFinding>,
    val kernelFindings: List<NativeRootFinding>,
    val propertyFindings: List<NativeRootFinding>,
)
