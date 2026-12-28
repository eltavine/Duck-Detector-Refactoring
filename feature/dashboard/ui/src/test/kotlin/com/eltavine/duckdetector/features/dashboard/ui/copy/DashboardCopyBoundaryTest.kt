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

package com.eltavine.duckdetector.features.dashboard.ui.copy

import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardCopyBoundaryTest {

    private val uiRoot: File = DashboardCopyTestResources.repositoryFile(UI_PACKAGE_PATH)
    private val sources: Map<String, String> = uiRoot.walkTopDown()
        .filter { it.isFile && it.extension == "kt" }
        .associate { file ->
            file.relativeTo(uiRoot).invariantSeparatorsPath to file.readText()
        }

    @Test
    fun `dashboard sources use the legacy detector lookup only in the single detector-source adapter`() {
        val calls = sources.mapValues { (_, source) -> LEGACY_CALL.findAll(source).count() }
        assertEquals(1, calls.values.sum())
        assertEquals(1, calls[LEGACY_ADAPTER])
        for ((path, count) in calls) {
            if (path != LEGACY_ADAPTER) {
                assertEquals("$path must not invoke localizeDetectorCopy", 0, count)
            }
        }
        val adapter = sources.getValue(LEGACY_ADAPTER)
        assertTrue(adapter.contains("LocalDetectorCopyScope provides DetectorCopyScope.Legacy"))
        assertTrue(adapter.contains("= localizeDetectorCopy(text)"))
    }

    @Test
    fun `resolved dashboard scope is provided only by the owned copy boundary`() {
        val scope = sources.getValue("copy/DashboardCopyScope.kt")
        assertTrue(scope.contains("LocalDetectorCopyScope provides DetectorCopyScope.Resolved"))
        assertTrue(scope.contains("LocalCopyResolver provides resolver"))
        for ((path, source) in sources) {
            if (path != "copy/DashboardCopyScope.kt") {
                assertFalse("$path must not declare its own resolved scope", source.contains("DetectorCopyScope.Resolved"))
            }
        }
    }

    @Test
    fun `migrated dashboard UI consumes typed copy without legacy or hardcoded dashboard resources`() {
        for ((path, source) in sources) {
            if (path.startsWith("copy/")) continue
            val oldResourceRefs = RESOURCE_REF.findAll(source)
                .map { it.groupValues[1] }
                .filterNot { it.startsWith("dashboard_copy_") }
                .toList()
            assertTrue("$path references legacy resources: $oldResourceRefs", oldResourceRefs.isEmpty())
            assertFalse("$path must not read dashboard copy resources directly", source.contains("R.string.dashboard_copy_"))
            if (path != "DashboardBrandHeader.kt") {
                assertFalse("$path must resolve typed copy rather than stringResource", source.contains("stringResource("))
            }
        }
    }

    @Test
    fun `catalog binds every key to its own copy resource and never legacy resources`() {
        val catalog = sources.getValue("copy/DashboardCopyCatalog.kt")
        val names = RESOURCE_REF.findAll(catalog).map { it.groupValues[1] }.toList()
        assertEquals(41, names.size)
        assertEquals(41, names.toSet().size)
        val expected = DashboardCopyKey.entries.map { DashboardCopyTestResources.resourceName(it) }.toSet()
        assertEquals(expected, names.toSet())
    }

    @Test
    fun `findings card isolates legacy lookup to detector-sourced content`() {
        val findings = sources.getValue("DashboardFindingsCard.kt")
        assertTrue(findings.contains("is DashboardFindingContentCopy.DetectorSourced -> DetectorSourceLegacyScope"))
        assertTrue(findings.contains("is DashboardFindingContentCopy.DashboardOwned -> DashboardOwnedCopy"))
        assertFalse(findings.contains("R.string."))
        for ((path, source) in sources) {
            if (path != "DashboardFindingsCard.kt" && path != LEGACY_ADAPTER) {
                assertFalse("$path must not open a detector-source legacy scope", source.contains("DetectorSourceLegacyScope"))
            }
        }
    }

    @Test
    fun `dashboard screen does not put detector cards or device profile cards in dashboard owned scope`() {
        val screen = sources.getValue("DashboardScreen.kt")
        assertEquals(2, SCOPED_WRAPPER.findAll(screen).count())
        assertTrue(screen.contains("LocalDetectorCardExpansionSignal provides expansionSignal"))
        assertTrue(screen.contains("deviceProfile.Card()"))
        assertTrue(screen.contains("DashboardOverviewCard("))
        assertTrue(screen.contains("DashboardFindingsCard("))
    }

    private companion object {
        const val UI_PACKAGE_PATH =
            "feature/dashboard/ui/src/main/kotlin/com/eltavine/duckdetector/features/dashboard/ui"
        const val LEGACY_ADAPTER = "copy/LegacyDetectorSourceCopy.kt"
        val LEGACY_CALL = Regex("localizeDetectorCopy\\s*\\(")
        val RESOURCE_REF = Regex("R\\.string\\.(dashboard_[a-zA-Z0-9_]+)")
        val SCOPED_WRAPPER = Regex("DashboardOwnedCopy\\s*\\{")
    }
}
