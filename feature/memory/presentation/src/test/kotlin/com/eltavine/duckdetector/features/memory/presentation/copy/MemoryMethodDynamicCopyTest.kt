/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodDetail
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryNativeCopyId
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import org.junit.Assert.assertEquals
import org.junit.Test

class MemoryMethodDynamicCopyTest {
    @Test fun `producer typed JNI detail reaches the row ahead of fixed and literal fallbacks`() {
        val dynamic = DomainCopyText.Message(MemoryNativeCopyId.JNI_TABLES_DETAIL_CAVEAT)
        val method = MemoryMethodResult(
            method = MemoryMethod.JNI_TABLES,
            summary = "Observed",
            outcome = MemoryMethodOutcome.CLEAN,
            detail = "canonical detail",
            detailCopy = MemoryMethodDetail.MAPS_SMAPS,
            detailText = dynamic,
        )
        val report = MemoryReport.loading().copy(
            stage = MemoryStage.READY,
            methods = listOf(method),
        )
        val rows = MemoryCardCopyMapper().map(report).methodRows
        val jni = rows.single { it.label == UiText.Message(MemoryCopyKey.METHOD_JNI_TABLES) }
        assertEquals(UiText.Message(MemoryNativeCopyKey.JNI_TABLES_DETAIL_CAVEAT), jni.detail)
    }
}
