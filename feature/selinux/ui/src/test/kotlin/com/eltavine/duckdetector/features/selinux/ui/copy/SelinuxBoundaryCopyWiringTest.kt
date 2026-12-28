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

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** Reachability and resource parity for every copy key introduced by the boundary probe cards. */
class SelinuxBoundaryCopyWiringTest {

    private val domainCopy = "domain/src/main/kotlin/com/eltavine/duckdetector/features/selinux/domain/copy/"
    private val presentationTyped = "presentation/src/main/kotlin/com/eltavine/duckdetector/features/selinux/presentation/typed/"
    private val dataProbes = "data/src/main/kotlin/com/eltavine/duckdetector/features/selinux/data/probes/"
    private val enumCopy = presentationTyped + "SelinuxEnumCopy.kt"
    private val verdictCopy = domainCopy + "SelinuxBoundaryVerdictCopyKey.kt"
    private val headerCopy = presentationTyped + "SelinuxHeaderCopy.kt"
    private val summaryCopy = presentationTyped + "SelinuxSummaryCopy.kt"
    private val impactCopy = presentationTyped + "SelinuxImpactCopy.kt"
    private val boundaryTyped = dataProbes + "SelinuxBoundaryTypedCopy.kt"
    private val tiocstiProbe = dataProbes + "SelinuxTiocstiBoundaryProbe.kt"
    private val isolatedProbe = dataProbes + "SelinuxIsolatedBoundaryProbe.kt"

    private val commonKeys = listOf(
        SelinuxCommonCopyKey.ORACLE_TIOCSTI_BOUNDARY,
        SelinuxCommonCopyKey.ORACLE_ISOLATED_APP_DATA_BOUNDARY,
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED,
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED,
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING,
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE,
    )
    private val headlineKeys = listOf(
        SelinuxHeadlineCopyKey.VERDICT_ENFORCING_TIOCSTI_BOUNDARY,
        SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ISOLATED_BOUNDARY,
        SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_TIOCSTI_BOUNDARY,
        SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ISOLATED_BOUNDARY,
        SelinuxHeadlineCopyKey.SUMMARY_EXTRA_TIOCSTI_BOUNDARY,
        SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ISOLATED_BOUNDARY,
        SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_TIOCSTI_BOUNDARY,
        SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ISOLATED_BOUNDARY,
    )
    private val impactKeys = listOf(
        SelinuxImpactCopyKey.TIOCSTI_BOUNDARY,
        SelinuxImpactCopyKey.ISOLATED_BOUNDARY,
    )
    private val diagnosticKeys = listOf(
        SelinuxDiagnosticCopyKey.STATUS_BOUNDARY_VERDICT_WITH_MODE,
        SelinuxDiagnosticCopyKey.DETAIL_BOUNDARY_REASON,
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE,
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NO_OBSERVATION,
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_CONTEXT_NOT_ORDINARY,
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_DENIED_EACCES,
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NOT_DENIED_STRONG,
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NOT_DENIED_MODE,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_BOUNDARY_EVIDENCE,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_NO_OBSERVATION,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_UID_RANGE,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_CONTEXT_MISMATCH,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_DENIED_EACCES,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_PATH_UNRESOLVED,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ALLOWED_ENFORCING,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ALLOWED_PERMISSIVE,
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ENFORCE_UNRESOLVED,
    )
    private val boundaryKeys: List<SelinuxCopyKey> = commonKeys + headlineKeys + impactKeys + diagnosticKeys

    private val owners: List<Pair<String, List<SelinuxCopyKey>>> = listOf(
        enumCopy to listOf(
            SelinuxCommonCopyKey.ORACLE_TIOCSTI_BOUNDARY,
            SelinuxCommonCopyKey.ORACLE_ISOLATED_APP_DATA_BOUNDARY,
        ),
        verdictCopy to listOf(
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES,
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED,
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED,
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING,
            SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE,
        ),
        headerCopy to listOf(
            SelinuxHeadlineCopyKey.VERDICT_ENFORCING_TIOCSTI_BOUNDARY,
            SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ISOLATED_BOUNDARY,
            SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_TIOCSTI_BOUNDARY,
            SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ISOLATED_BOUNDARY,
        ),
        summaryCopy to listOf(
            SelinuxHeadlineCopyKey.SUMMARY_EXTRA_TIOCSTI_BOUNDARY,
            SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ISOLATED_BOUNDARY,
            SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_TIOCSTI_BOUNDARY,
            SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ISOLATED_BOUNDARY,
        ),
        impactCopy to listOf(
            SelinuxImpactCopyKey.TIOCSTI_BOUNDARY,
            SelinuxImpactCopyKey.ISOLATED_BOUNDARY,
        ),
        boundaryTyped to listOf(
            SelinuxDiagnosticCopyKey.STATUS_BOUNDARY_VERDICT_WITH_MODE,
            SelinuxDiagnosticCopyKey.DETAIL_BOUNDARY_REASON,
            SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_BOUNDARY_EVIDENCE,
        ),
        tiocstiProbe to listOf(
            SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NO_OBSERVATION,
            SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_CONTEXT_NOT_ORDINARY,
            SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_DENIED_EACCES,
            SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NOT_DENIED_STRONG,
            SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NOT_DENIED_MODE,
        ),
        isolatedProbe to listOf(
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_NO_OBSERVATION,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_UID_RANGE,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_CONTEXT_MISMATCH,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_DENIED_EACCES,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_PATH_UNRESOLVED,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ALLOWED_ENFORCING,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ALLOWED_PERMISSIVE,
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ENFORCE_UNRESOLVED,
        ),
    )

    @Test
    fun `all thirty four boundary keys bind distinct typed text resources`() {
        assertEquals(34, boundaryKeys.size)
        assertEquals(34, boundaryKeys.toSet().size)
        val resourceIds = boundaryKeys.map { key ->
            val entry = SelinuxCopyCatalog[SelinuxUiCopyKey(key)]
            assertTrue("$key must bind a text entry", entry is CopyEntry.Text)
            val id = (entry as CopyEntry.Text).resourceId
            assertEquals("$key resource id", expectedResourceId(key), id)
            id
        }
        assertEquals("each boundary key owns its resource", 34, resourceIds.toSet().size)
    }

    @Test
    fun `boundary resources exist in both locales with matching placeholders`() {
        val english = readStrings("values")
        val chinese = readStrings("values-zh-rCN")
        boundaryKeys.forEach { key ->
            val name = "selinux_copy_${keyName(key).lowercase()}"
            val en = english[name] ?: error("missing English boundary resource $name")
            val zh = chinese[name] ?: error("missing zh-rCN boundary resource $name")
            assertTrue("blank English resource $name", en.isNotBlank())
            assertTrue("blank zh-rCN resource $name", zh.isNotBlank())
            assertEquals("$name placeholder locale parity", signature(en), signature(zh))
        }
        listOf(
            SelinuxDiagnosticCopyKey.STATUS_BOUNDARY_VERDICT_WITH_MODE to listOf("1:s", "2:s"),
            SelinuxDiagnosticCopyKey.DETAIL_BOUNDARY_REASON to listOf("1:s"),
            SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE to (1..11).map { "$it:s" },
            SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_BOUNDARY_EVIDENCE to (1..9).map { "$it:s" },
        ).forEach { (key, expected) ->
            val name = "selinux_copy_${keyName(key).lowercase()}"
            assertEquals("$name signature", expected, signature(english.getValue(name)))
        }
    }

    @Test
    fun `each boundary key is retained by its typed production copy owner`() {
        val covered = owners.flatMap { it.second }
        assertEquals(boundaryKeys.toSet(), covered.toSet())
        owners.forEach { (relativePath, keys) ->
            val source = source(relativePath)
            keys.forEach { key ->
                val name = keyName(key)
                assertTrue("$name must be wired in $relativePath", source.contains(name))
            }
        }
        assertTrue(
            "boundary probes must route status through typed copy",
            source(tiocstiProbe).contains("statusCopy =") && source(isolatedProbe).contains("statusCopy ="),
        )
        assertTrue(
            "boundary probes must route details through typed copy",
            source(tiocstiProbe).contains("detailCopy =") && source(isolatedProbe).contains("detailCopy ="),
        )
    }

    private fun expectedResourceId(key: SelinuxCopyKey): Int = when (key) {
        SelinuxCommonCopyKey.ORACLE_TIOCSTI_BOUNDARY -> R.string.selinux_copy_oracle_tiocsti_boundary
        SelinuxCommonCopyKey.ORACLE_ISOLATED_APP_DATA_BOUNDARY -> R.string.selinux_copy_oracle_isolated_app_data_boundary
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES -> R.string.selinux_copy_boundary_verdict_denied_eacces
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED -> R.string.selinux_copy_boundary_verdict_not_denied
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED -> R.string.selinux_copy_boundary_verdict_tiocsti_succeeded
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING -> R.string.selinux_copy_boundary_verdict_allowed_enforcing
        SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE -> R.string.selinux_copy_boundary_verdict_allowed_permissive
        SelinuxHeadlineCopyKey.VERDICT_ENFORCING_TIOCSTI_BOUNDARY -> R.string.selinux_copy_verdict_enforcing_tiocsti_boundary
        SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ISOLATED_BOUNDARY -> R.string.selinux_copy_verdict_enforcing_isolated_boundary
        SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_TIOCSTI_BOUNDARY -> R.string.selinux_copy_verdict_unknown_tiocsti_boundary
        SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ISOLATED_BOUNDARY -> R.string.selinux_copy_verdict_unknown_isolated_boundary
        SelinuxHeadlineCopyKey.SUMMARY_EXTRA_TIOCSTI_BOUNDARY -> R.string.selinux_copy_summary_extra_tiocsti_boundary
        SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ISOLATED_BOUNDARY -> R.string.selinux_copy_summary_extra_isolated_boundary
        SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_TIOCSTI_BOUNDARY -> R.string.selinux_copy_summary_unknown_tiocsti_boundary
        SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ISOLATED_BOUNDARY -> R.string.selinux_copy_summary_unknown_isolated_boundary
        SelinuxImpactCopyKey.TIOCSTI_BOUNDARY -> R.string.selinux_copy_tiocsti_boundary
        SelinuxImpactCopyKey.ISOLATED_BOUNDARY -> R.string.selinux_copy_isolated_boundary
        SelinuxDiagnosticCopyKey.STATUS_BOUNDARY_VERDICT_WITH_MODE -> R.string.selinux_copy_status_boundary_verdict_with_mode
        SelinuxDiagnosticCopyKey.DETAIL_BOUNDARY_REASON -> R.string.selinux_copy_detail_boundary_reason
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_BOUNDARY_EVIDENCE -> R.string.selinux_copy_detail_tiocsti_boundary_evidence
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NO_OBSERVATION -> R.string.selinux_copy_detail_tiocsti_no_observation
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_CONTEXT_NOT_ORDINARY -> R.string.selinux_copy_detail_tiocsti_context_not_ordinary
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_DENIED_EACCES -> R.string.selinux_copy_detail_tiocsti_denied_eacces
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NOT_DENIED_STRONG -> R.string.selinux_copy_detail_tiocsti_not_denied_strong
        SelinuxDiagnosticCopyKey.DETAIL_TIOCSTI_NOT_DENIED_MODE -> R.string.selinux_copy_detail_tiocsti_not_denied_mode
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_BOUNDARY_EVIDENCE -> R.string.selinux_copy_detail_isolated_boundary_evidence
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_NO_OBSERVATION -> R.string.selinux_copy_detail_isolated_no_observation
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_UID_RANGE -> R.string.selinux_copy_detail_isolated_uid_range
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_CONTEXT_MISMATCH -> R.string.selinux_copy_detail_isolated_context_mismatch
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_DENIED_EACCES -> R.string.selinux_copy_detail_isolated_denied_eacces
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_PATH_UNRESOLVED -> R.string.selinux_copy_detail_isolated_path_unresolved
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ALLOWED_ENFORCING -> R.string.selinux_copy_detail_isolated_allowed_enforcing
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ALLOWED_PERMISSIVE -> R.string.selinux_copy_detail_isolated_allowed_permissive
        SelinuxDiagnosticCopyKey.DETAIL_ISOLATED_ENFORCE_UNRESOLVED -> R.string.selinux_copy_detail_isolated_enforce_unresolved
        else -> error("unexpected boundary key $key")
    }

    private fun keyName(key: SelinuxCopyKey): String = when (key) {
        is SelinuxCommonCopyKey -> key.name
        is SelinuxHeadlineCopyKey -> key.name
        is SelinuxImpactCopyKey -> key.name
        is SelinuxDiagnosticCopyKey -> key.name
        else -> error("unexpected boundary key $key")
    }

    private fun readStrings(directory: String): Map<String, String> {
        val dir = File(featureRoot(), "ui/src/main/res/$directory")
        assertTrue("missing resource directory $dir", dir.isDirectory)
        val strings = linkedMapOf<String, String>()
        dir.listFiles { file -> file.isFile && file.name.startsWith("selinux_copy_") && file.name.endsWith(".xml") }
            ?.forEach { file ->
                val document = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = false }
                    .newDocumentBuilder().parse(file)
                val children = document.documentElement.childNodes
                for (index in 0 until children.length) {
                    val element = children.item(index) as? Element ?: continue
                    if (element.tagName == "string") {
                        val name = element.getAttribute("name")
                        assertTrue("duplicate string $name", strings.put(name, element.textContent.orEmpty()) == null)
                    }
                }
            }
        return strings
    }

    private fun signature(text: String): List<String> =
        Regex("""%(\d+)\$([sd])""").findAll(text)
            .map { "${it.groupValues[1]}:${it.groupValues[2]}" }
            .toList()
            .sortedBy { it.substringBefore(':').toInt() }

    private fun source(relativePath: String): String {
        val file = File(featureRoot(), relativePath)
        assertTrue("missing production source $file", file.isFile)
        return file.readText()
    }

    private fun featureRoot(): File {
        var dir: File? = File(System.getProperty("user.dir").orEmpty()).absoluteFile
        while (dir != null) {
            val candidate = File(dir, "feature/selinux")
            if (File(candidate, "domain/src/main").isDirectory) return candidate
            dir = dir.parentFile
        }
        error("Cannot locate feature/selinux from ${System.getProperty("user.dir")}")
    }
}
