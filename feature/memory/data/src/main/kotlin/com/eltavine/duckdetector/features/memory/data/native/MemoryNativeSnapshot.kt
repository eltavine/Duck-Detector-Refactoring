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

package com.eltavine.duckdetector.features.memory.data.native

import com.eltavine.duckdetector.core.native.NativeCollectionStatus
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingCopy

enum class MemoryFindingCoverage { UNSPECIFIED, INCOMPLETE, NOT_APPLICABLE }

data class MemoryNativeFinding(
    val section: String,
    val category: String,
    val label: String,
    val severity: String,
    val detail: String,
    val coverage: MemoryFindingCoverage = MemoryFindingCoverage.UNSPECIFIED,
    val copy: MemoryFindingCopy? = null,
)

data class MemoryNativeSnapshot(
    val available: Boolean = false,
    val hookChecksRan: Boolean = false,
    val entryChecksSupported: Boolean = false,
    val gotPltHook: Boolean = false,
    val inlineHook: Boolean = false,
    val prologueModified: Boolean = false,
    val trampoline: Boolean = false,
    val suspiciousJump: Boolean = false,
    val elfTextModified: Boolean = false,
    val externalViewAvailable: Boolean = false,
    val externalViewModified: Boolean = false,
    val jumpScanSupported: Boolean = false,
    val jumpScanAvailable: Boolean = false,
    val crossSegmentJump: Boolean = false,
    val modifiedFunctionCount: Int = 0,
    val elfTextCheckedCount: Int = 0,
    val elfTextUnverifiedCount: Int = 0,
    val crossSegmentJumpCount: Int = 0,
    val writableExec: Boolean = false,
    val anonymousExec: Boolean = false,
    val systemAnonymousExec: Boolean = false,
    val systemCopyModified: Boolean = false,
    val systemCopyUnverified: Boolean = false,
    val swappedExec: Boolean = false,
    val sharedDirtyExec: Boolean = false,
    val deletedSo: Boolean = false,
    val suspiciousMemfd: Boolean = false,
    val execAshmem: Boolean = false,
    val devZeroExec: Boolean = false,
    val signalHandler: Boolean = false,
    val fridaSignal: Boolean = false,
    val anonymousSignal: Boolean = false,
    val vdsoChecksRan: Boolean = false,
    val vdsoRemapped: Boolean = false,
    val vdsoUnusualBase: Boolean = false,
    val deletedLibrary: Boolean = false,
    val hiddenModule: Boolean = false,
    val mapsOnlyModule: Boolean = false,
    val criticalCount: Int = 0,
    val highCount: Int = 0,
    val mediumCount: Int = 0,
    val lowCount: Int = 0,
    val findings: List<MemoryNativeFinding> = emptyList(),
    /**
     * Why this snapshot is or is not usable. [available] alone cannot distinguish "the probe ran and
     * found nothing" from "the probe never ran", so the reason is carried here.
     */
    val collection: NativeCollectionStatus = NativeCollectionStatus.Collected,
)
