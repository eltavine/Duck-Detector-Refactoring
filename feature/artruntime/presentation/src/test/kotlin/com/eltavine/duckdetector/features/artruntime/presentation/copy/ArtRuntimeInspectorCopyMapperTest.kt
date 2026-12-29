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

package com.eltavine.duckdetector.features.artruntime.presentation.copy

import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadCategory
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ArtRuntimeInspectorCopyMapperTest {
    private val mapper = ArtRuntimeInspectorCopyMapper()

    @Test
    fun `empty inspector still localizes chrome and counts totals`() {
        val copy = mapper.map(cleanReport().copy(totalTaskCount = 17, artDaemonThreadCount = 4))

        assertMessage(copy.title, ArtRuntimeCopyKey.INSPECTOR_TITLE)
        assertMessage(copy.summary, ArtRuntimeCopyKey.INSPECTOR_SUMMARY)
        assertMessage(copy.closeLabel, ArtRuntimeCopyKey.INSPECTOR_CLOSE)
        assertMessage(copy.overviewTitle, ArtRuntimeCopyKey.INSPECTOR_OVERVIEW)
        assertMessage(copy.totalTasksLabel, ArtRuntimeCopyKey.INSPECTOR_TOTAL_THREADS)
        assertMessage(copy.totalTasksValue, ArtRuntimeCopyKey.VALUE_COUNT, counted(17))
        assertMessage(copy.daemonsLabel, ArtRuntimeCopyKey.METRIC_ART_DAEMONS)
        assertMessage(copy.daemonsValue, ArtRuntimeCopyKey.VALUE_COUNT, counted(4))
        assertMessage(copy.emptyTitle, ArtRuntimeCopyKey.INSPECTOR_EMPTY_TITLE)
        assertMessage(copy.emptySummary, ArtRuntimeCopyKey.INSPECTOR_EMPTY_SUMMARY)
        assertTrue(copy.groups.isEmpty())
    }

    @Test
    fun `thread groups use typed category labels while thread names and summaries stay raw`() {
        val entries = listOf(
            ArtRuntimeThreadEntry(ArtRuntimeThreadCategory.APP_AND_NATIVE, "main", "tid=1 raw %s"),
            ArtRuntimeThreadEntry(ArtRuntimeThreadCategory.ART_DAEMON, "Daemon", "tid=2"),
            ArtRuntimeThreadEntry(ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT, "worker-1", "tid=3"),
            ArtRuntimeThreadEntry(ArtRuntimeThreadCategory.APP_AND_NATIVE, "RenderThread", "tid=4"),
            ArtRuntimeThreadEntry(ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT, "worker-2", "tid=5"),
        )
        val copy = mapper.map(cleanReport().copy(threadEntries = entries))

        assertEquals(
            listOf(
                ArtRuntimeThreadCategory.APP_AND_NATIVE,
                ArtRuntimeThreadCategory.ART_DAEMON,
                ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT,
            ),
            copy.groups.map { it.category },
        )
        val expected = mapOf(
            ArtRuntimeThreadCategory.APP_AND_NATIVE to ArtRuntimeCopyKey.THREAD_GROUP_APP_NATIVE,
            ArtRuntimeThreadCategory.ART_DAEMON to ArtRuntimeCopyKey.THREAD_GROUP_ART_DAEMONS,
            ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT to ArtRuntimeCopyKey.THREAD_GROUP_INSTRUMENTATION,
        )
        for (group in copy.groups) {
            assertMessage(group.label, expected.getValue(group.category))
            assertEquals(group.category, group.rows.first().category)
        }

        val appRows = copy.groups.first { it.category == ArtRuntimeThreadCategory.APP_AND_NATIVE }.rows
        assertEquals(2, appRows.size)
        assertLiteral(appRows[0].threadName, "main")
        assertLiteral(appRows[0].summary, "tid=1 raw %s")
        assertLiteral(appRows[1].threadName, "RenderThread")
        assertLiteral(appRows[1].summary, "tid=4")

        val instrumentation = copy.groups.first {
            it.category == ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT
        }.rows
        assertEquals(listOf("worker-1", "worker-2"), instrumentation.map { (it.threadName as com.eltavine.duckdetector.core.copy.UiText.Literal).value })
        assertLiteral(instrumentation[0].summary, "tid=3")
        assertEquals("worker-2", (instrumentation[1].threadName as com.eltavine.duckdetector.core.copy.UiText.Literal).value)
    }
}
