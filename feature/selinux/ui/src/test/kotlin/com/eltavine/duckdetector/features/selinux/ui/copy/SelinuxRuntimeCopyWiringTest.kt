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
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Focused catalog, resource and source-wiring guard for SELinux runtime policy/audit copy. */
class SelinuxRuntimeCopyWiringTest {

    private val featureRoot: File by lazy { resolveFeatureRoot() }

    private val policyKeys = listOf(
        SelinuxRowsCopyKey.POLICY_NOTE_VERSION_MEETS_MINIMUM,
        SelinuxRowsCopyKey.POLICY_NOTE_VERSION_BELOW_MINIMUM,
        SelinuxRowsCopyKey.POLICY_NOTE_VERSION_UNREADABLE,
        SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_COMPLETE,
        SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_MISSING,
        SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_UNREADABLE,
        SelinuxRowsCopyKey.POLICY_NOTE_DANGEROUS_CONTEXT_TYPES,
        SelinuxRowsCopyKey.POLICY_NOTE_CONTEXT_TYPE_NORMAL,
        SelinuxRowsCopyKey.POLICY_NOTE_PERMISSIVE_DOMAINS_FOUND,
        SelinuxRowsCopyKey.POLICY_NOTE_NO_PERMISSIVE_DOMAINS,
    )
    private val auditNoteKeys = listOf(
        SelinuxRowsCopyKey.AUDIT_NOTE_PROBES_EXPOSED_TAMPERING,
        SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_DIRECT,
        SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_LOGS,
        SelinuxRowsCopyKey.AUDIT_NOTE_DIRECT_PROBE_NOT_LEAKED,
        SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_BUFFER_CLEAN,
        SelinuxRowsCopyKey.AUDIT_NOTE_EVENTS_NOT_GUARANTEED,
        SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_LOGS_UNAVAILABLE,
        SelinuxRowsCopyKey.AUDIT_NOTE_SU_ACTOR_REFERENCED,
        SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_FOUND,
        SelinuxRowsCopyKey.AUDIT_NOTE_NO_RESIDUE,
        SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_UNCHECKED,
        SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF,
    )
    private val evidenceKeys = listOf(
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW_DETAIL,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_LOG_TAG,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_NATIVE_HOOK,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_FAKE_TCONTEXT,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_TCONTEXT_MISMATCH,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_EXPECTED_TCONTEXT,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_PRIV_APP_ALIAS,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_AVC_DENIAL_LEAK,
        SelinuxRowsCopyKey.AUDIT_EVIDENCE_SU_RELATED_AVC,
    )
    private val residueLabelKeys = listOf(
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_DIRECTORY,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_PENDING_MODULE_UPDATE,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_METADATA,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ZN_TARGET_LIST,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SERVICE_SCRIPT,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SEPOLICY_PATCH,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ARM64_NATIVE_HOOK,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_X64_NATIVE_HOOK,
    )
    private val residueDetailKeys = listOf(
        SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_DIRECTORY,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_PENDING_MODULE_UPDATE,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_METADATA,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_ZN_TARGET_LIST,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SERVICE_SCRIPT,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SEPOLICY_PATCH,
        SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_NATIVE_HOOK,
    )
    private val residueTemplateKey = SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE
    private val logcatKeys = listOf(
        SelinuxRowsCopyKey.AUDIT_LOGCAT_TIMEOUT,
        SelinuxRowsCopyKey.AUDIT_LOGCAT_NOT_READABLE,
        SelinuxRowsCopyKey.AUDIT_LOGCAT_FAILED,
    )
    private val failureKeys = listOf(SelinuxRowsCopyKey.AUDIT_FAILURE_DIRECT_PROBE_STILL_WORKED)
    private val runtimeKeys =
        policyKeys + auditNoteKeys + evidenceKeys + residueLabelKeys + residueDetailKeys +
            residueTemplateKey + logcatKeys + failureKeys

    @Test
    fun `all runtime groups are explicitly covered and bound to their own text resources`() {
        assertEquals(52, runtimeKeys.size)
        assertEquals(52, runtimeKeys.toSet().size)
        assertEquals(policyKeys.size, policyKeys.toSet().size)
        assertEquals(auditNoteKeys.size, auditNoteKeys.toSet().size)
        assertEquals(evidenceKeys.size, evidenceKeys.toSet().size)
        assertEquals(residueLabelKeys.size, residueLabelKeys.toSet().size)
        assertEquals(residueDetailKeys.size, residueDetailKeys.toSet().size)

        val enumNames = SelinuxRowsCopyKey.entries.map { it.name }.toSet()
        listOf(
            "POLICY_NOTE_" to policyKeys,
            "AUDIT_NOTE_" to auditNoteKeys,
            "AUDIT_EVIDENCE_" to evidenceKeys,
            "AUDIT_RESIDUE_LABEL_" to residueLabelKeys,
            "AUDIT_RESIDUE_DETAIL_" to residueDetailKeys,
            "AUDIT_LOGCAT_" to logcatKeys,
            "AUDIT_FAILURE_" to failureKeys,
        ).forEach { (prefix, keys) ->
            assertEquals(prefix, keys.map { it.name }.toSet(), enumNames.filter { it.startsWith(prefix) }.toSet())
        }
        assertTrue(residueTemplateKey.name in enumNames)

        runtimeKeys.forEach { key ->
            val entry = SelinuxCopyCatalog[SelinuxUiCopyKey(key)]
            assertTrue("$key must bind a text entry", entry is CopyEntry.Text)
            assertEquals("$key resource id", expectedResourceId(key), (entry as CopyEntry.Text).resourceId)
        }
    }

    @Test
    fun `runtime resources exist in both locales with the expected placeholder signature`() {
        val english = readStrings("values")
        val chinese = readStrings("values-zh-rCN")
        runtimeKeys.forEach { key ->
            val name = "selinux_copy_${key.name.lowercase()}"
            val englishText = english[name] ?: error("missing English resource $name")
            val chineseText = chinese[name] ?: error("missing zh-rCN resource $name")
            assertTrue("blank English resource $name", englishText.isNotBlank())
            assertTrue("blank zh-rCN resource $name", chineseText.isNotBlank())
            assertEquals("$name placeholder locale parity", signature(englishText), signature(chineseText))
            assertEquals("$name placeholder signature", expectedSignature(key), signature(englishText))
        }
    }

    @Test
    fun `typed note evidence and failure keys remain reachable from the production builders`() {
        val policyAnalysis = source("data/src/main/kotlin/com/eltavine/duckdetector/features/selinux/data/repository/SelinuxPolicyAnalysis.kt")
        val auditNotes = source("data/src/main/kotlin/com/eltavine/duckdetector/features/selinux/data/repository/SelinuxAuditNotes.kt")
        val residueRules = source("data/src/main/kotlin/com/eltavine/duckdetector/features/selinux/data/repository/SelinuxAuditResidueRules.kt")
        val runtimeProbe = source("data/src/main/kotlin/com/eltavine/duckdetector/features/selinux/data/probes/SelinuxAuditRuntimeProbe.kt")
        val sideChannelProbe = source("data/src/main/kotlin/com/eltavine/duckdetector/features/selinux/data/probes/AuditAvcSideChannelProbe.kt")
        val logcatReader = source("data/src/main/kotlin/com/eltavine/duckdetector/features/selinux/data/probes/SelinuxAuditLogcatReader.kt")

        policyKeys.forEach { key -> assertTrue("$key not produced by analysis", policyAnalysis.contains("SelinuxRowsCopyKey.${key.name}")) }
        auditNoteKeys.forEach { key -> assertTrue("$key not produced by audit notes", auditNotes.contains("SelinuxRowsCopyKey.${key.name}")) }
        (residueLabelKeys + residueDetailKeys + residueTemplateKey).forEach { key ->
            assertTrue("$key not produced by residue rules", residueRules.contains("SelinuxRowsCopyKey.${key.name}"))
        }
        listOf(
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW_DETAIL,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_LOG_TAG,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_NATIVE_HOOK,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_FAKE_TCONTEXT,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_TCONTEXT_MISMATCH,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_EXPECTED_TCONTEXT,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_PRIV_APP_ALIAS,
            SelinuxRowsCopyKey.AUDIT_FAILURE_DIRECT_PROBE_STILL_WORKED,
        ).forEach { key -> assertTrue("$key not produced by runtime probe", runtimeProbe.contains("SelinuxRowsCopyKey.${key.name}")) }
        listOf(
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_AVC_DENIAL_LEAK,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_SU_RELATED_AVC,
        ).forEach { key -> assertTrue("$key not produced by side-channel probe", sideChannelProbe.contains("SelinuxRowsCopyKey.${key.name}")) }
        logcatKeys.forEach { key ->
            assertTrue("$key not produced by logcat reader", logcatReader.contains("SelinuxRowsCopyKey.${key.name}"))
        }
        assertTrue(runtimeProbe.contains("logcatRead.failureReasonCopy?.let(::argNested)"))
        assertTrue(auditNotes.contains("runtimeProbe.failureReasonCopy"))
        assertTrue(auditNotes.contains("failureReason?.let(::uiRaw)"))
    }

    @Test
    fun `card copy mapper and presentation map typed runtime fields before raw fallback`() {
        val mapper = source("presentation/src/main/kotlin/com/eltavine/duckdetector/features/selinux/presentation/typed/SelinuxCardCopyMapper.kt")
        listOf(
            "policyNotes = buildPolicyNotesCopy(report.policyAnalysis)",
            "auditRows = buildAuditRowsCopy(report.auditIntegrity)",
            "auditNotes = buildAuditNotesCopy(report.auditIntegrity)",
        ).forEach { marker -> assertTrue("missing card wiring: $marker", mapper.contains(marker)) }

        val policyRows = source("presentation/src/main/kotlin/com/eltavine/duckdetector/features/selinux/presentation/typed/SelinuxStatePolicyRowCopy.kt")
        val auditCopy = source("presentation/src/main/kotlin/com/eltavine/duckdetector/features/selinux/presentation/typed/SelinuxAuditDeviceCopy.kt")
        assertTrue(policyRows.contains("note.textCopy?.toUiText() ?: selRaw(note.text)"))
        listOf(
            "note.textCopy?.toUiText() ?: selRaw(note.text)",
            "hit.labelCopy?.toUiText() ?: selRaw(hit.label)",
            "hit.valueCopy?.toUiText()",
            "hit.detailCopy?.toUiText()?.let(::listOf)",
        ).forEach { marker -> assertTrue("missing typed audit mapping: $marker", auditCopy.contains(marker)) }
    }

    private fun signature(text: String): List<Pair<Int, String>> =
        Regex("""%(\d+)\$([sd])""").findAll(text).map { it.groupValues[1].toInt() to it.groupValues[2] }.toList()

    private fun expectedSignature(key: SelinuxRowsCopyKey): List<Pair<Int, String>> {
        val indexes = when (key) {
            SelinuxRowsCopyKey.POLICY_NOTE_VERSION_MEETS_MINIMUM,
            SelinuxRowsCopyKey.POLICY_NOTE_VERSION_BELOW_MINIMUM,
            SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE,
            -> listOf(1, 2)
            SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_COMPLETE,
            SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_MISSING,
            SelinuxRowsCopyKey.POLICY_NOTE_DANGEROUS_CONTEXT_TYPES,
            SelinuxRowsCopyKey.POLICY_NOTE_CONTEXT_TYPE_NORMAL,
            SelinuxRowsCopyKey.POLICY_NOTE_PERMISSIVE_DOMAINS_FOUND,
            SelinuxRowsCopyKey.AUDIT_EVIDENCE_EXPECTED_TCONTEXT,
            SelinuxRowsCopyKey.AUDIT_FAILURE_DIRECT_PROBE_STILL_WORKED,
            -> listOf(1)
            else -> emptyList()
        }
        return indexes.map { it to "s" }
    }

    private fun readStrings(locale: String): Map<String, String> {
        val file = File(featureRoot, "ui/src/main/res/$locale/selinux_copy_rows.xml")
        assertTrue("missing resource file ${file.path}", file.isFile)
        return Regex("""<string name="([^"]+)">(.*?)</string>""").findAll(file.readText())
            .associate { it.groupValues[1] to it.groupValues[2] }
    }

    private fun source(path: String): String = File(featureRoot, path).readText()

    private fun resolveFeatureRoot(): File {
        val workingDir = System.getProperty("user.dir") ?: error("Working directory is unavailable")
        var dir: File? = File(workingDir).absoluteFile
        while (dir != null) {
            val candidate = File(dir, "feature/selinux")
            if (File(candidate, "presentation/src/main/kotlin").isDirectory) return candidate
            dir = dir.parentFile
        }
        error("Cannot locate feature/selinux from $workingDir")
    }
}
