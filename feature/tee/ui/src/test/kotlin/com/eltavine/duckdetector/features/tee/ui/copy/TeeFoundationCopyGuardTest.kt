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

package com.eltavine.duckdetector.features.tee.ui.copy

import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TeeFoundationCopyGuardTest {

    private val root: File = generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) {
        it.parentFile
    }.first { File(it, "settings.gradle.kts").isFile }

    private val uiPackage = "feature/tee/ui/src/main/kotlin/com/eltavine/duckdetector/features/tee/ui"
    private val presentationPackage =
        "feature/tee/presentation/src/main/kotlin/com/eltavine/duckdetector/features/tee/presentation"

    private val migratedUiFiles = listOf(
        "$uiPackage/TeeDetectorFeature.kt",
        "$uiPackage/TeeDetailsDialog.kt",
        "$uiPackage/TeeCertificatesDialog.kt",
        "$uiPackage/TeeCertificateNode.kt",
        "$uiPackage/TeeDialogFrame.kt",
        "$uiPackage/card/TeeDetectorCard.kt",
        "$uiPackage/card/FluentTeeFactViews.kt",
        "$uiPackage/card/TeeFactViews.kt",
        "$uiPackage/card/TeeCardCopyText.kt",
    )

    private val migratedPresentationFiles = listOf(
        "$presentationPackage/TeeCardModelMapper.kt",
        "$presentationPackage/TeeCardModelCopyMapping.kt",
        "$presentationPackage/copy/TeeUiCopyKey.kt",
    )

    @Test
    fun migratedMainCardAndMapperSourcesHaveNoLegacyLookup() {
        (migratedUiFiles + migratedPresentationFiles).forEach { relative ->
            val text = File(root, relative).readText()
            assertFalse("$relative must not call localizeDetectorCopy", text.contains("localizeDetectorCopy"))
            assertFalse("$relative must not call legacyLocalizeDetectorCopy", text.contains("legacyLocalizeDetectorCopy"))
            assertFalse("$relative must not read Android resources directly", text.contains("getString("))
            val resourceReads = Regex("""stringResource\s*\(\s*([^)\n]+?)\s*\)""")
                .findAll(text)
                .map { it.groupValues[1] }
                .toList()
            if (relative.endsWith("/card/TeeFactViews.kt")) {
                // Clipboard interaction microcopy stays on the platform path, matching rootmanagers.
                assertEquals(
                    listOf(
                        "R.string.tee_diagnostic_clipboard_label",
                        "CoreUiR.string.tee_diagnostic_copied_toast",
                    ),
                    resourceReads,
                )
            } else {
                assertTrue("$relative must resolve visible copy without stringResource: $resourceReads", resourceReads.isEmpty())
            }
        }
    }

    @Test
    fun migratedVisibleCopyPathsResolveTypedText() {
        val card = File(root, "$uiPackage/card/TeeDetectorCard.kt").readText()
        assertTrue(card.contains(".resolve()"))
        assertTrue(card.contains("visibleCopy()"))
        listOf("FluentTeeFactViews.kt", "TeeFactViews.kt").forEach { name ->
            val source = File(root, "$uiPackage/card/$name").readText()
            assertTrue("$name must resolve visible copy", source.contains(".resolve()"))
        }
    }

    @Test
    fun featureExportsTeeCopyCatalogAndCardInstallsResolvedScope() {
        val feature = File(root, "$uiPackage/TeeDetectorFeature.kt").readText()
        assertTrue(feature.contains("import com.eltavine.duckdetector.features.tee.ui.copy.TeeCopyCatalog"))
        assertTrue(feature.contains("override val copyCatalog = TeeCopyCatalog"))
        val card = File(root, "$uiPackage/card/TeeDetectorCard.kt").readText()
        assertTrue(
            card.contains("LocalDetectorCopyScope provides DetectorCopyScope.Resolved"),
        )
        assertFalse(card.contains("DetectorCopyScope.Unresolved"))
    }

    @Test
    fun typedCopyContractStaysInPureJvmDomainAndPresentationLayers() {
        val domainBuild = File(root, "feature/tee/domain/build.gradle.kts").readText()
        assertFalse(domainBuild.contains(":core:copy"))
        val presentationBuild = File(root, "feature/tee/presentation/build.gradle.kts").readText()
        assertTrue(presentationBuild.contains("api(project(\":core:copy\"))"))
        val contractDir = File(
            root,
            "feature/tee/domain/src/main/kotlin/com/eltavine/duckdetector/features/tee/domain/copy",
        )
        val contractFiles = contractDir.listFiles().orEmpty().filter { it.extension == "kt" }
        assertTrue(contractFiles.isNotEmpty())
        contractFiles.forEach { file ->
            val text = file.readText()
            val imports = Regex("""(?m)^\s*import\s+\S+""").findAll(text).map { it.value }.toList()
            assertFalse("${file.name} must stay pure JVM", imports.any { it.contains("android.") })
            assertFalse("${file.name} must not use Compose", imports.any { it.contains("androidx.compose") })
            assertFalse("${file.name} must not use core:copy", imports.any { it.contains("core.copy") })
        }
    }
}
