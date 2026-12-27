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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityAudit
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage

internal object MemoryCopyFixtures {
    val NOT_AVAILABLE = msg(MemoryCopyKey.VALUE_NOT_AVAILABLE)

    fun ready(
        nativeAvailable: Boolean = true,
        findings: List<MemoryFinding> = emptyList(),
        audit: MemoryIntegrityAudit = MemoryIntegrityAudit(),
        elfTextCheckedCount: Int = 0,
        elfTextUnverifiedCount: Int = 0,
        externalViewAvailable: Boolean = false,
        externalViewModified: Boolean = false,
        elfTextModified: Boolean = false,
        jumpScanSupported: Boolean = true,
        jumpScanAvailable: Boolean = true,
        crossSegmentJump: Boolean = false,
        crossSegmentJumpCount: Int = 0,
        modifiedFunctionCount: Int = 0,
    ): MemoryReport = MemoryReport.loading().copy(
        stage = MemoryStage.READY,
        nativeAvailable = nativeAvailable,
        findings = findings,
        methods = emptyList(),
        modifiedFunctionCount = modifiedFunctionCount,
        integrityAudit = audit,
        elfTextCheckedCount = elfTextCheckedCount,
        elfTextUnverifiedCount = elfTextUnverifiedCount,
        externalViewAvailable = externalViewAvailable,
        externalViewModified = externalViewModified,
        elfTextModified = elfTextModified,
        jumpScanSupported = jumpScanSupported,
        jumpScanAvailable = jumpScanAvailable,
        crossSegmentJump = crossSegmentJump,
        crossSegmentJumpCount = crossSegmentJumpCount,
    )

    fun finding(severity: MemoryFindingSeverity) = MemoryFinding(
        id = "id-${severity.name}",
        section = MemoryFindingSection.HOOK,
        category = "CATEGORY",
        label = "raw ${severity.name} label",
        detail = "raw detail",
        severity = severity,
        detailMonospace = false,
    )

    fun countText(value: Int) = msg(MemoryCopyKey.VALUE_COUNT, count(value))

    fun msg(key: MemoryCopyKey, vararg args: TextArg) = UiText.Message(key, args.toList())

    fun plural(key: MemoryCopyKey, count: Int, vararg args: TextArg) =
        UiText.Plural(key, count.toLong(), args.toList())

    fun count(value: Int) = TextArg.Count(value.toLong())
}
