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
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFailureKind
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import org.junit.Assert.assertEquals
import org.junit.Test

class MemoryFailureCopyTest {
    private val mapper = MemoryCardCopyMapper()

    @Test
    fun `scan failure uses fixed summary and impact copy regardless of the canonical message`() {
        for (message in listOf("Memory scan failed.", null)) {
            val copy = mapper.map(MemoryReport.failed(message, MemoryFailureKind.SCAN_FAILED))

            assertEquals(msg(MemoryCopyKey.SUMMARY_FAILED_FALLBACK), copy.summary)
            assertEquals(msg(MemoryCopyKey.IMPACT_FAILED_FALLBACK), copy.impactItems.single().text)
            assertEquals(DetectorStatus.info(InfoKind.ERROR), copy.impactItems.single().status)
            assertEquals(msg(MemoryCopyKey.SUBTITLE_FAILED), copy.subtitle)
            assertEquals(msg(MemoryCopyKey.VERDICT_FAILED), copy.verdict)
        }
    }

    @Test
    fun `native snapshot failure without detail uses fixed summary and impact copy`() {
        val copy = mapper.map(
            MemoryReport.failed(
                "Native memory snapshot was unavailable.",
                MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE,
            ),
        )

        assertEquals(msg(MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT), copy.summary)
        assertEquals(msg(MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT), copy.impactItems.single().text)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), copy.impactItems.single().status)
    }

    @Test
    fun `native snapshot failure keeps collector detail literal inside parameterized copy`() {
        val detail = "collector timeout: /proc/self/maps %1\$s 'quoted' — 原始"
        val copy = mapper.map(
            MemoryReport.failed(
                message = "canonical diagnostic",
                failureKind = MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE,
                failureDetail = detail,
            ),
        )

        val arg = TextArg.Literal(detail)
        assertEquals(msg(MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT_DETAIL, arg), copy.summary)
        assertEquals(
            msg(MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT_DETAIL, arg),
            copy.impactItems.single().text,
        )
        assertEquals(DetectorStatus.info(InfoKind.ERROR), copy.impactItems.single().status)
    }

    @Test
    fun `blank collector detail falls back to the fixed native snapshot copy`() {
        for (detail in listOf(null, "", "   ")) {
            val copy = mapper.map(
                MemoryReport.failed(
                    "ignored",
                    MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE,
                    detail,
                ),
            )

            assertEquals(msg(MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT), copy.summary)
            assertEquals(msg(MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT), copy.impactItems.single().text)
        }
    }

    @Test
    fun `unclassified failure keeps the canonical message literal in both places`() {
        val raw = "native bridge failed: /data/app/%1\$s's libmemory.so"
        val copy = mapper.map(MemoryReport.failed(raw))

        assertEquals(UiText.Literal(raw), copy.summary)
        assertEquals(UiText.Literal(raw), copy.impactItems.single().text)
    }

    private fun msg(key: MemoryCopyKey, vararg args: TextArg) = UiText.Message(key, args.toList())
}
