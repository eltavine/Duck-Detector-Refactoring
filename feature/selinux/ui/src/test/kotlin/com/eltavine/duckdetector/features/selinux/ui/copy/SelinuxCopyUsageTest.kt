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

package com.eltavine.duckdetector.features.selinux.ui.copy

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Source-audit guard for the SELinux card's typed-copy root scope and removal of legacy calls. */
class SelinuxCopyUsageTest {

    private val featureRoot: File by lazy { resolveFeatureRoot() }
    private val uiMain: File by lazy { File(featureRoot, "ui/src/main/kotlin") }
    private val card: String by lazy { readRelative("ui/src/main/kotlin/com/eltavine/duckdetector/features/selinux/ui/card/SelinuxDetectorCard.kt") }
    private val feature: String by lazy { readRelative("ui/src/main/kotlin/com/eltavine/duckdetector/features/selinux/ui/SelinuxDetectorFeature.kt") }

    @Test fun featureExportsTheFeatureOwnedCatalogAndCardRootScopeResolvesIt() {
        assertTrue(feature.contains("copyCatalog = SelinuxCopyCatalog"))
        assertTrue(feature.contains("SelinuxDetectorCard(model = model)"))
        assertTrue(card.contains("requireNotNull(model.copy)"))
        assertTrue(card.contains("CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved)"))
        assertTrue(card.contains("SelinuxSectionCopyKey.SECURITY_STATE"))
        assertTrue(card.contains("SelinuxSectionCopyKey.REFERENCE"))
    }

    @Test fun cardNeverFormatsLegacyCanonicalFieldsOrReadsLegacyResources() {
        listOf(
            "model.title", "model.subtitle", "model.verdict", "model.summary", "model.headerFacts",
            "model.stateRows", "model.impactItems", "model.methodRows", "model.policyRows", "model.policyNotes",
            "model.auditRows", "model.auditNotes", "model.deviceRows", "model.references",
        ).forEach { legacy ->
            assertFalse("card still reads legacy canonical field $legacy", card.contains(legacy))
        }
        assertFalse("card reads a resource directly instead of the catalog", card.contains("R.string."))
        assertFalse("card reads a plural resource directly", card.contains("R.plurals."))
        assertFalse("card calls a canonical legacy builder", Regex("""\bbuild(Subtitle|Verdict|Summary|HeaderFacts|StateRows|ImpactItems|MethodRows|PolicyRows|AuditRows|DeviceRows|References)\(""").containsMatchIn(card))
        assertFalse("card uses legacy detector copy resolver", card.contains("core.ui.detector.copy") || card.contains("detector_copy_"))
    }

    @Test fun noFeatureSourceReferencesLegacySectionResourcesOrCopyDictionaries() {
        val sources = File(featureRoot, "ui/src/main/kotlin").walkTopDown()
            .filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue("expected SELinux UI sources", sources.isNotEmpty())
        sources.forEach { source ->
            val text = source.readText()
            assertFalse("legacy section resource in ${source.name}: selinux_section_", text.contains("selinux_section_"))
            assertFalse("legacy translation dictionary in ${source.name}", text.contains("detector_copy_"))
            assertFalse("legacy shared copy label in ${source.name}", text.contains("text_resource") && text.contains("DetectorCopy"))
        }
        val cardCopyImports = card.lines().filter { it.trim().startsWith("import ") && it.contains("copy") }
        assertTrue(cardCopyImports.any { it.contains("SelinuxUiCopyKey") })
        assertTrue(cardCopyImports.any { it.contains("SelinuxSectionCopyKey") })
    }

    @Test fun mainCardPresentsEveryResolvedSectionFromTypedCopyOnly() {
        val copy = readRelative("ui/src/main/kotlin/com/eltavine/duckdetector/features/selinux/ui/card/SelinuxDetectorCard.kt")
        listOf(
            "title = title", "verdict = verdict", "summary = summary", "headerFacts = { SelinuxCollapsedOverview(copy) }",
            "SelinuxDetailSection(", "SelinuxImpactSection(", "SelinuxPolicySection(",
            "title = stateTitle", "title = impactTitle", "title = methodsTitle", "title = policyTitle",
            "title = auditTitle", "title = deviceTitle", "title = referenceTitle",
        ).forEach { marker -> assertTrue("missing typed card wiring: $marker", copy.contains(marker)) }
        assertTrue(copy.contains("copy.headerFacts.firstOrNull"))
        assertTrue(copy.contains("row.label.resolve()"))
        assertTrue(copy.contains("item.text.resolve()"))
        assertTrue(copy.contains("reference.resolve()"))
    }

    @Test fun typedBuilderLayerHasNoEnglishCopyBranches() {
        val typedDir = File(featureRoot, "presentation/src/main/kotlin/com/eltavine/duckdetector/features/selinux/presentation/typed")
        val offenders = typedDir.listFiles { f -> f.isFile && f.extension == "kt" }.orEmpty().flatMap { file ->
            file.readLines().mapIndexedNotNull { index, line ->
                val code = line.substringBefore("//")
                val literal = Regex(""""([^"\\]|\\.)*"""").findAll(code).map { it.value }.toList()
                val suspect = literal.filter { token ->
                    token.length > 3 && token.drop(1).dropLast(1).any { it in 'A'..'Z' || it in 'a'..'z' } &&
                        token !in setOf("""".3f"""", """"%.3f"""", """"null"""", """" ns"""", """"N/A"""", """"%1${'$'}s"""") &&
                        !line.trimStart().startsWith("import ") && !line.trimStart().startsWith("*") &&
                        !line.trimStart().startsWith("/*")
                }
                if (suspect.isEmpty()) null else "${file.name}:${index + 1}: $suspect"
            }
        }
        assertTrue("typed builders must not carry hard-coded visible English: $offenders", offenders.isEmpty())
    }

    private fun readRelative(path: String): String = File(featureRoot, path).readText()

    private fun resolveFeatureRoot(): File {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            val candidate = File(dir, "feature/selinux")
            if (File(candidate, "presentation/src/main/kotlin").isDirectory) return candidate
            dir = dir.parentFile
        }
        error("Cannot locate feature/selinux from ${System.getProperty("user.dir")}")
    }
}
