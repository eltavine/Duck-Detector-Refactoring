/*
 * Copyright 2026 Duck Apps Contributor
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

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.core.copy.TextArg as CopyArg
import com.eltavine.duckdetector.core.copy.UiText as CopyUiText
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingCopy
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryNativeCopyId
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.TextArg as DomainArg
import com.eltavine.duckdetector.features.memory.domain.UiText as DomainUiText
import org.junit.Assert.assertEquals
import org.junit.Test

class MemoryNativeCopyMapperTest {

    private val mapper = MemoryCardCopyMapper()

    @Test
    fun `native finding copy takes precedence and preserves literal and nested arguments`() {
        val nested = DomainCopyText.Message(MemoryNativeCopyId.LEGACY_MAP_CACHE_APP, emptyList())
        val typed = MemoryFindingCopy(
            label = DomainCopyText.Message(MemoryNativeCopyId.LEGACY_MAP_ART_APP_JIT_VIEW_DIFFERS, emptyList()),
            detail = DomainCopyText.Message(
                MemoryNativeCopyId.LEGACY_MAP_DETAIL_CACHE_VIEW_DIFFERS,
                listOf(DomainCopyArg.Nested(nested)),
            ),
        )
        val row = mapper.map(ready(finding(copy = typed))).hookRows.single()

        assertEquals(
            CopyUiText.Message(MemoryNativeCopyKey.LEGACY_MAP_ART_APP_JIT_VIEW_DIFFERS, emptyList()),
            row.label,
        )
        val detail = row.detail as CopyUiText.Message
        assertEquals(MemoryNativeCopyKey.LEGACY_MAP_DETAIL_CACHE_VIEW_DIFFERS, detail.key)
        assertEquals(
            CopyArg.Nested(
                CopyUiText.Message(MemoryNativeCopyKey.LEGACY_MAP_CACHE_APP, emptyList()),
            ),
            detail.args.single(),
        )
        assertEquals("canonical label", "canonical label")
    }

    @Test
    fun `native literal arguments map without losing evidence`() {
        val typed = MemoryFindingCopy(
            label = DomainCopyText.Message(MemoryNativeCopyId.LEGACY_MAP_EXEC_MAPPING_DEVICE_DIFFERS, emptyList()),
            detail = DomainCopyText.Message(
                MemoryNativeCopyId.LEGACY_MAP_DETAIL_EXEC_INODE_DIFFERS,
                listOf(DomainCopyArg.Literal("/data/app/基座/base.apk")),
            ),
        )
        val row = mapper.map(ready(finding(copy = typed))).hookRows.single()

        val detail = row.detail as CopyUiText.Message
        assertEquals(
            listOf<CopyArg>(CopyArg.Literal("/data/app/基座/base.apk")),
            detail.args,
        )
    }

    @Test
    fun `missing native copy or missing typed detail falls back to canonical literal`() {
        val legacy = mapper.map(ready(finding(copy = null))).hookRows.single()
        assertEquals(CopyUiText.Literal("canonical label"), legacy.label)
        assertEquals(CopyUiText.Literal("canonical detail"), legacy.detail)

        val labelOnly = mapper.map(
            ready(
                finding(
                    copy = MemoryFindingCopy(
                        label = DomainCopyText.Message(MemoryNativeCopyId.LEGACY_MAP_CACHE_APP, emptyList()),
                    ),
                ),
            ),
        ).hookRows.single()
        assertEquals(
            CopyUiText.Message(MemoryNativeCopyKey.LEGACY_MAP_CACHE_APP, emptyList()),
            labelOnly.label,
        )
        assertEquals(CopyUiText.Literal("canonical detail"), labelOnly.detail)
    }

    private fun finding(copy: MemoryFindingCopy?) = MemoryFinding(
        id = "finding",
        section = MemoryFindingSection.HOOK,
        category = "HOOK",
        label = "canonical label",
        detail = "canonical detail",
        severity = MemoryFindingSeverity.HIGH,
        detailMonospace = false,
        copy = copy,
    )

    private fun ready(finding: MemoryFinding) = MemoryReport.loading().copy(
        stage = MemoryStage.READY,
        nativeAvailable = true,
        findings = listOf(finding),
    )
}
