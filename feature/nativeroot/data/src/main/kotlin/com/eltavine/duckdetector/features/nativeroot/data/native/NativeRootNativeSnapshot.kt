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

import com.eltavine.duckdetector.core.native.NativeCollectionStatus
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy
import com.eltavine.duckdetector.features.nativeroot.domain.UiText

data class NativeRootNativeFinding(
    val group: String,
    val severity: String,
    val label: String,
    val value: String,
    val detail: String,
    /** Typed copy emitted alongside the raw finding by the native probe; null on legacy wires. */
    val copy: NativeRootFindingCopy? = null,
)

data class NativeRootNativeSnapshot(
    val available: Boolean = false,
    val rootDetected: Boolean = false,
    val kernelSuDetected: Boolean = false,
    val aPatchDetected: Boolean = false,
    val magiskDetected: Boolean = false,
    val susfsDetected: Boolean = false,
    val kernelSuVersion: Long = 0L,
    val prctlProbeHit: Boolean = false,
    val kernelPatchSideChannel: Boolean = false,
    val kernelPatchSideChannelAvailable: Boolean = false,
    val kernelPatchSideChannelDetail: String = "",
    val kernelPatchSuperkey: Boolean = false,
    val kernelPatchSuperkeyAvailable: Boolean = false,
    val kernelPatchSuperkeyCheckedCount: Int = 0,
    val kernelPatchSuperkeyHitCount: Int = 0,
    val kernelPatchSuperkeyDetail: String = "",
    val devptsAbnormalPermission: Boolean = false,
    val devptsAbnormalPermissionAvailable: Boolean = false,
    val devptsAbnormalPermissionCheckedCount: Int = 0,
    val devptsAbnormalPermissionDeniedCount: Int = 0,
    val devptsAbnormalPermissionDetail: String = "",
    val permissionBoundaryDetected: Boolean = false,
    val permissionBoundaryAvailable: Boolean = false,
    val permissionBoundaryDetail: String = "",
    val ksuSupercallAttempted: Boolean = false,
    val ksuSupercallProbeHit: Boolean = false,
    val ksuSupercallBlocked: Boolean = false,
    val ksuSupercallSafeMode: Boolean = false,
    val ksuSupercallLkm: Boolean = false,
    val ksuSupercallLateLoad: Boolean = false,
    val ksuSupercallPrBuild: Boolean = false,
    val ksuSupercallManager: Boolean = false,
    val susfsProbeHit: Boolean = false,
    val susfsProbeOutcome: SusfsProbeOutcome = SusfsProbeOutcome.NOT_OBSERVED,
    val susfsProbeDetail: String = "",
    val selfSuDomain: Boolean = false,
    val selfContext: String = "",
    val selfKsuDriverFdCount: Int = 0,
    val selfKsuFdwrapperFdCount: Int = 0,
    val pathHitCount: Int = 0,
    val pathCheckCount: Int = 0,
    val pathDeniedCount: Int = 0,
    val processHitCount: Int = 0,
    val processCheckedCount: Int = 0,
    val processDeniedCount: Int = 0,
    val kernelHitCount: Int = 0,
    val kernelSourceCount: Int = 0,
    val propertyHitCount: Int = 0,
    val propertyCheckCount: Int = 0,
    val findings: List<NativeRootNativeFinding> = emptyList(),
    /**
     * Why this snapshot is or is not usable. [available] alone cannot distinguish "the probe ran and
     * found nothing" from "the probe never ran", so the reason is carried here.
     */
    val collection: NativeCollectionStatus = NativeCollectionStatus.Collected,
    /** Typed copy for the raw detail fields; null when native did not emit or the wire was unusable. */
    val kernelPatchSideChannelDetailCopy: UiText? = null,
    val kernelPatchSuperkeyDetailCopy: UiText? = null,
    val devptsAbnormalPermissionDetailCopy: UiText? = null,
    val permissionBoundaryDetailCopy: UiText? = null,
    val susfsProbeDetailCopy: UiText? = null,
)

/** How the kernel answered the SUSFS probe's setresuid; the codes match native SusfsOutcome. */
enum class SusfsProbeOutcome(private val code: Long) {
    NOT_OBSERVED(0),
    DENIED(1),
    KILLED(2),
    CHANGED_UID(3),
    ;

    companion object {
        fun fromCode(code: Long?): SusfsProbeOutcome = entries.firstOrNull { it.code == code } ?: NOT_OBSERVED
    }
}
