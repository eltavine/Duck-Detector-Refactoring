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
    fun `dashboard sources no longer depend on the legacy detector lookup`() {
        assertFalse("the legacy adapter must stay deleted", sources.containsKey(LEGACY_ADAPTER))
        for ((path, source) in sources) {
            assertFalse("$path must not reference legacy detector copy", LEGACY_SYMBOL.containsMatchIn(source))
        }
        val mainSources = DashboardCopyTestResources.repositoryFile("feature/dashboard")
            .walkTopDown()
            .filter { it.isFile && it.extension == "kt" && "/src/main/" in it.invariantSeparatorsPath }
        for (file in mainSources) {
            assertFalse(
                "${file.invariantSeparatorsPath} must not reference legacy detector copy",
                LEGACY_SYMBOL.containsMatchIn(file.readText()),
            )
        }
        val appSources = DashboardCopyTestResources.repositoryFile("app/src/main")
            .walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
        for (file in appSources) {
            assertFalse(
                "${file.invariantSeparatorsPath} must not reference legacy detector copy",
                LEGACY_SYMBOL.containsMatchIn(file.readText()),
            )
        }
    }

    @Test
    fun `dashboard copy boundary preserves the shared resolver without a detector copy scope`() {
        val scope = sources.getValue("copy/DashboardCopyScope.kt")
        assertFalse(scope.contains("DetectorCopyScope"))
        assertTrue(scope.contains("LocalCopyResolver provides resolver"))
        assertFalse(scope.contains("AndroidCopyResolver"))
        assertFalse(scope.contains("DashboardCopyCatalog"))
        for ((path, source) in sources) {
            if (path != "copy/DashboardCopyScope.kt") {
                assertFalse("$path must not use a detector copy scope", source.contains("DetectorCopyScope"))
            }
        }
    }

    @Test
    fun `application wires notifications through the composed copy catalog`() {
        val appRoot = DashboardCopyTestResources.repositoryFile("app/src/main/java/com/eltavine/duckdetector/ui")
        val declared = appRoot.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .associate { it.name to it.readText() }
        val features = declared.getValue("DetectorFeatures.kt")
        assertTrue(features.contains("DashboardCopyCatalog"))
        val ready = declared.getValue("AppReadyShell.kt")
        assertFalse(ready.contains("AndroidCopyResolver"))
        assertFalse(ready.contains("DashboardCopyCatalog"))
        assertTrue(ready.contains("val copyResolver = LocalCopyResolver.current"))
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
    fun `findings card resolves detector copy globally and isolates only dashboard owned nodes`() {
        val findings = sources.getValue("DashboardFindingsCard.kt")
        assertTrue(findings.contains("is DashboardFindingContentCopy.DetectorSourced -> GlasmioFindingRowContent("))
        assertTrue(findings.contains("is DashboardFindingContentCopy.DetectorSourced -> FindingContent("))
        assertTrue(findings.contains("is DashboardFindingContentCopy.DashboardOwned -> DashboardOwnedCopy {"))
        assertEquals(2, findings.split("is DashboardFindingContentCopy.DashboardOwned -> DashboardOwnedCopy {").size - 1)
        val glasmioDetectorBranch = findings
            .substringAfter("is DashboardFindingContentCopy.DetectorSourced -> GlasmioFindingRowContent(")
            .substringBefore("is DashboardFindingContentCopy.DashboardOwned ->")
        assertTrue(glasmioDetectorBranch.contains("title = content.title"))
        assertTrue(glasmioDetectorBranch.contains("headline = content.headline"))
        assertTrue(glasmioDetectorBranch.contains("detail = content.detail"))
        assertFalse("detector-sourced rows must not select the dashboard-only resolver", glasmioDetectorBranch.contains("DashboardOwnedCopy"))
        val materialDetectorBranch = findings
            .substringAfter("is DashboardFindingContentCopy.DetectorSourced -> FindingContent(")
            .substringBefore("is DashboardFindingContentCopy.DashboardOwned ->")
        assertTrue(materialDetectorBranch.contains("title = content.title"))
        assertTrue(materialDetectorBranch.contains("headline = content.headline"))
        assertTrue(materialDetectorBranch.contains("detail = content.detail"))
        assertFalse("detector-sourced rows must not select the dashboard-only resolver", materialDetectorBranch.contains("DashboardOwnedCopy"))
        assertFalse("detector-sourced rows must not use a detector copy scope", glasmioDetectorBranch.contains("DetectorCopyScope"))
        assertFalse("detector-sourced rows must not use a detector copy scope", materialDetectorBranch.contains("DetectorCopyScope"))
        val scopedBlocks = DASHBOARD_SCOPED.findAll(findings).map { it.value }.toList()
        assertEquals(4, scopedBlocks.size)
        assertEquals(
            2,
            scopedBlocks.count { it.contains("DashboardFindingSeverityTag(") && !it.contains("title") && !it.contains("headline") && !it.contains("detail") },
        )
        assertTrue(scopedBlocks.any { it.contains("GlasmioFindingRowContent(") })
        assertTrue(scopedBlocks.any { it.contains("FindingContent(") })
        assertFalse(findings.contains("R.string."))
        for ((path, source) in sources) {
            assertFalse("$path must not reference legacy detector copy", LEGACY_SYMBOL.containsMatchIn(source))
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
        val LEGACY_SYMBOL = Regex("LegacyDetectorSource|DetectorSourceLegacyScope|legacyDetectorSourceText|localizeDetectorCopy|DetectorCopyScope")
        val RESOURCE_REF = Regex("R\\.string\\.(dashboard_[a-zA-Z0-9_]+)")
        val SCOPED_WRAPPER = Regex("DashboardOwnedCopy\\s*\\{")
        val DASHBOARD_SCOPED = Regex("DashboardOwnedCopy\\s*\\{[^{}]*\\}")
    }
}
