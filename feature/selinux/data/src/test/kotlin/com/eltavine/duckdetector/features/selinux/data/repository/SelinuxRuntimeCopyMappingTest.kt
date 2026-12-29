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

package com.eltavine.duckdetector.features.selinux.data.repository

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxAuditRuntimeProbeResult
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditEvidence
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditNote
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditNoteKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNote
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyWeakness
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTextArg
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SelinuxRuntimeCopyMappingTest {

    private fun DomainCopyText<SelinuxCopyKey>.key(): SelinuxCopyKey = when (this) {
        is DomainCopyText.Message<SelinuxCopyKey> -> key
        is DomainCopyText.Plural<SelinuxCopyKey> -> key
        is DomainCopyText.Literal -> error("expected keyed text, got literal: $value")
        is DomainCopyText.Join -> error("SELinux copy does not produce joined descriptors")
    }

    private fun probe(
        hits: List<SelinuxAuditEvidence> = emptyList(),
        sideChannelHits: List<SelinuxAuditEvidence> = emptyList(),
        suspiciousActorHits: List<SelinuxAuditEvidence> = emptyList(),
        logcatChecked: Boolean = false,
        failureReason: String? = null,
        directProbeUsed: Boolean = false,
        failureReasonCopy: SelinuxText? = null,
    ) = SelinuxAuditRuntimeProbeResult(
        logcatChecked = logcatChecked,
        hits = hits,
        sideChannelHits = sideChannelHits,
        suspiciousActorHits = suspiciousActorHits,
        failureReason = failureReason,
        directProbeUsed = directProbeUsed,
        failureReasonCopy = failureReasonCopy,
    )

    private fun rawEvidence() = SelinuxAuditEvidence(label = "raw label", value = "raw value")

    @Test
    fun `policy analysis keeps canonical notes while attaching every typed key and argument`() {
        val clean = analyzePolicy(
            processContext = "u:r:untrusted_app:s0:c1,c2",
            policyVersionReader = { 31 },
            securityClassCounter = { 6 to listOf("file", "dir", "process", "capability", "socket", "binder") },
            permissiveDomainChecker = { emptyList() },
        )
        assertEquals(SelinuxPolicyWeakness.NONE, clean.weakness)
        assertEquals(
            listOf(
                "Policy version 31 meets minimum 28",
                "Security classes look complete (6)",
                "Context type 'untrusted_app' looks normal",
                "No permissive domains detected",
            ),
            clean.notes.map(SelinuxPolicyNote::text),
        )
        assertEquals(
            listOf(
                DomainCopyText.Message<SelinuxCopyKey>(
                    SelinuxRowsCopyKey.POLICY_NOTE_VERSION_MEETS_MINIMUM,
                    listOf(DomainCopyArg.Literal("31"), DomainCopyArg.Literal("28")),
                ),
                DomainCopyText.Message<SelinuxCopyKey>(
                    SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_COMPLETE,
                    listOf(DomainCopyArg.Literal("6")),
                ),
                DomainCopyText.Message<SelinuxCopyKey>(
                    SelinuxRowsCopyKey.POLICY_NOTE_CONTEXT_TYPE_NORMAL,
                    listOf(DomainCopyArg.Literal("untrusted_app")),
                ),
                DomainCopyText.Message<SelinuxCopyKey>(SelinuxRowsCopyKey.POLICY_NOTE_NO_PERMISSIVE_DOMAINS),
            ),
            clean.notes.map(SelinuxPolicyNote::textCopy),
        )
    }

    @Test
    fun `weak policy keeps canonical notes and typed diagnostics for missing classes and permissive domains`() {
        val weak = analyzePolicy(
            processContext = "u:r:su:s0",
            policyVersionReader = { 27 },
            securityClassCounter = { 2 to listOf("file", "dir") },
            permissiveDomainChecker = { listOf("su") },
        )
        val missing = "process, capability, socket, binder"
        assertEquals(SelinuxPolicyWeakness.SEVERE, weak.weakness)
        assertEquals(listOf("process", "capability", "socket", "binder"), weak.missingClasses)
        assertEquals(
            listOf(
                "Policy version 27 is below minimum 28",
                "Security classes missing: $missing",
                "Dangerous context types: su",
                "Permissive domains found: su",
            ),
            weak.notes.map(SelinuxPolicyNote::text),
        )
        assertEquals(
            listOf(SelinuxPolicyNoteKind.VERSION_BELOW_MINIMUM, SelinuxPolicyNoteKind.CLASSES_MISSING,
                SelinuxPolicyNoteKind.DANGEROUS_CONTEXT_TYPES, SelinuxPolicyNoteKind.PERMISSIVE_DOMAINS_FOUND),
            weak.notes.map(SelinuxPolicyNote::kind),
        )
        assertEquals(
            listOf(
                DomainCopyText.Message<SelinuxCopyKey>(
                    SelinuxRowsCopyKey.POLICY_NOTE_VERSION_BELOW_MINIMUM,
                    listOf(DomainCopyArg.Literal("27"), DomainCopyArg.Literal("28")),
                ),
                DomainCopyText.Message<SelinuxCopyKey>(
                    SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_MISSING,
                    listOf(DomainCopyArg.Literal(missing)),
                ),
                DomainCopyText.Message<SelinuxCopyKey>(
                    SelinuxRowsCopyKey.POLICY_NOTE_DANGEROUS_CONTEXT_TYPES,
                    listOf(DomainCopyArg.Literal("su")),
                ),
                DomainCopyText.Message<SelinuxCopyKey>(
                    SelinuxRowsCopyKey.POLICY_NOTE_PERMISSIVE_DOMAINS_FOUND,
                    listOf(DomainCopyArg.Literal("su")),
                ),
            ),
            weak.notes.map(SelinuxPolicyNote::textCopy),
        )
    }

    @Test
    fun `unreadable policy uses typed support notes without changing absence of evidence`() {
        val unreadable = analyzePolicy(
            processContext = null,
            policyVersionReader = { null },
            securityClassCounter = { 0 to emptyList() },
            permissiveDomainChecker = { emptyList() },
        )
        assertEquals(
            listOf(
                "Policy version unreadable",
                "Security classes unreadable",
                "No permissive domains detected",
            ),
            unreadable.notes.map(SelinuxPolicyNote::text),
        )
        assertEquals(
            listOf(
                DomainCopyText.Message<SelinuxCopyKey>(SelinuxRowsCopyKey.POLICY_NOTE_VERSION_UNREADABLE),
                DomainCopyText.Message<SelinuxCopyKey>(SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_UNREADABLE),
                DomainCopyText.Message<SelinuxCopyKey>(SelinuxRowsCopyKey.POLICY_NOTE_NO_PERMISSIVE_DOMAINS),
            ),
            unreadable.notes.map(SelinuxPolicyNote::textCopy),
        )
    }

    @Test
    fun `audit notes attach typed keys for exposure side-channel clean and residue branches`() {
        val evidence = rawEvidence()
        val exposed = buildAuditNotes(
            probe(
                hits = listOf(evidence),
                sideChannelHits = listOf(evidence),
                suspiciousActorHits = listOf(evidence),
            ),
            residueHitsFound = true,
            residueObservable = true,
        )
        assertEquals(
            listOf(
                SelinuxAuditNoteKind.PROBES_EXPOSED_TAMPERING,
                SelinuxAuditNoteKind.SU_ACTOR_REFERENCED,
                SelinuxAuditNoteKind.RESIDUE_FOUND,
                SelinuxAuditNoteKind.ABSENCE_NOT_PROOF,
            ),
            exposed.map(SelinuxAuditNote::kind),
        )
        assertEquals(
            listOf(
                SelinuxRowsCopyKey.AUDIT_NOTE_PROBES_EXPOSED_TAMPERING,
                SelinuxRowsCopyKey.AUDIT_NOTE_SU_ACTOR_REFERENCED,
                SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_FOUND,
                SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF,
            ),
            exposed.map { it.textCopy!!.key() },
        )

        val directLeak = buildAuditNotes(
            probe(sideChannelHits = listOf(evidence), directProbeUsed = true),
            residueHitsFound = false,
            residueObservable = true,
        )
        assertEquals(
            listOf(SelinuxAuditNoteKind.SIDE_CHANNEL_LEAK, SelinuxAuditNoteKind.NO_RESIDUE, SelinuxAuditNoteKind.ABSENCE_NOT_PROOF),
            directLeak.map(SelinuxAuditNote::kind),
        )
        assertEquals(
            listOf(
                SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_DIRECT,
                SelinuxRowsCopyKey.AUDIT_NOTE_NO_RESIDUE,
                SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF,
            ),
            directLeak.map { it.textCopy!!.key() },
        )

        val logLeak = buildAuditNotes(
            probe(sideChannelHits = listOf(evidence)),
            residueHitsFound = false,
            residueObservable = false,
        )
        assertEquals(
            listOf(
                SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_LOGS,
                SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_UNCHECKED,
                SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF,
            ),
            logLeak.map { it.textCopy!!.key() },
        )

        val directClean = buildAuditNotes(
            probe(logcatChecked = true, directProbeUsed = true),
            residueHitsFound = false,
            residueObservable = true,
        )
        assertEquals(
            listOf(
                SelinuxAuditNoteKind.DIRECT_PROBE_NOT_LEAKED,
                SelinuxAuditNoteKind.EVENTS_NOT_GUARANTEED,
                SelinuxAuditNoteKind.NO_RESIDUE,
                SelinuxAuditNoteKind.ABSENCE_NOT_PROOF,
            ),
            directClean.map(SelinuxAuditNote::kind),
        )
        assertEquals(
            listOf(
                SelinuxRowsCopyKey.AUDIT_NOTE_DIRECT_PROBE_NOT_LEAKED,
                SelinuxRowsCopyKey.AUDIT_NOTE_EVENTS_NOT_GUARANTEED,
                SelinuxRowsCopyKey.AUDIT_NOTE_NO_RESIDUE,
                SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF,
            ),
            directClean.map { it.textCopy!!.key() },
        )

        val logClean = buildAuditNotes(
            probe(logcatChecked = true),
            residueHitsFound = false,
            residueObservable = true,
        )
        assertEquals(
            listOf(
                SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_BUFFER_CLEAN,
                SelinuxRowsCopyKey.AUDIT_NOTE_EVENTS_NOT_GUARANTEED,
                SelinuxRowsCopyKey.AUDIT_NOTE_NO_RESIDUE,
                SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF,
            ),
            logClean.map { it.textCopy!!.key() },
        )
    }

    @Test
    fun `unavailable audit logs prefer typed failure copy and keep external raw reasons literal`() {
        val defaultCopy = buildAuditNotes(probe(), residueHitsFound = false, residueObservable = true).first()
        assertEquals(SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_LOGS_UNAVAILABLE, defaultCopy.textCopy!!.key())
        assertEquals("Recent auditd event logs were unavailable from the current app context.", defaultCopy.text)

        val typedFailure = buildAuditNotes(
            probe(
                failureReason = "Recent auditd event logs timed out.",
                failureReasonCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_LOGCAT_TIMEOUT),
            ),
            residueHitsFound = false,
            residueObservable = true,
        ).first()
        assertEquals("Recent auditd event logs timed out.", typedFailure.text)
        assertEquals(DomainCopyText.Message<SelinuxCopyKey>(SelinuxRowsCopyKey.AUDIT_LOGCAT_TIMEOUT), typedFailure.textCopy)

        val rawFailure = buildAuditNotes(
            probe(failureReason = "native snapshot failed: status=42"),
            residueHitsFound = false,
            residueObservable = true,
        ).first()
        assertEquals("native snapshot failed: status=42", rawFailure.text)
        assertEquals(DomainCopyText.Literal("native snapshot failed: status=42"), rawFailure.textCopy)
    }

    @Test
    fun `residue evidence maps typed labels and path details while raw audit fields stay canonical`() {
        val keys = mutableSetOf<SelinuxCopyKey>()
        assertEquals(8, AUDITPATCH_RESIDUE_RULES.size)
        AUDITPATCH_RESIDUE_RULES.forEach { rule ->
            val pathDetail = DomainCopyText.Message<SelinuxCopyKey>(
                SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE,
                listOf(
                    DomainCopyArg.Literal(rule.path),
                    DomainCopyArg.Nested(DomainCopyText.Message<SelinuxCopyKey>(rule.detailKey)),
                ),
            )
            keys += listOf(rule.labelKey, rule.detailKey)
            val default = residueEvidence(rule, contentSummary = null)
            assertEquals(rule.label, default.label)
            assertEquals(rule.path, default.value)
            assertEquals(rule.detail, default.detail)
            assertEquals(rule.strongSignal, default.strongSignal)
            assertNull(default.valueCopy)
            assertEquals(DomainCopyText.Message<SelinuxCopyKey>(rule.labelKey), default.labelCopy)
            assertEquals(pathDetail, default.detailCopy)

            val observed = residueEvidence(rule, contentSummary = "module content summary")
            assertEquals(rule.label, observed.label)
            assertEquals(rule.path, observed.value)
            assertEquals("module content summary", observed.detail)
            assertEquals(rule.strongSignal, observed.strongSignal)
            assertEquals(DomainCopyText.Message<SelinuxCopyKey>(rule.labelKey), observed.labelCopy)
            assertNull(observed.detailCopy)
        }
        keys += SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE
        assertEquals(16, keys.size)
        assertEquals(
            setOf(
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_DIRECTORY,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_PENDING_MODULE_UPDATE,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_METADATA,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ZN_TARGET_LIST,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SERVICE_SCRIPT,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SEPOLICY_PATCH,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ARM64_NATIVE_HOOK,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_X64_NATIVE_HOOK,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_DIRECTORY,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_PENDING_MODULE_UPDATE,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_METADATA,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_ZN_TARGET_LIST,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SERVICE_SCRIPT,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SEPOLICY_PATCH,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_NATIVE_HOOK,
                SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE,
            ),
            keys,
        )
    }

    @Test
    fun `residue rules keep canonical fields unchanged`() {
        val rule = AUDITPATCH_RESIDUE_RULES.first()
        assertEquals("/data/adb/modules/auditpatch", rule.path)
        assertEquals("Module directory", rule.label)
        assertEquals("Common Magisk or Zygisk module path for ZN-AuditPatch.", rule.detail)
        assertEquals(true, rule.strongSignal)
        assertEquals("Service script", AUDITPATCH_RESIDUE_RULES[4].label)
        assertEquals(false, AUDITPATCH_RESIDUE_RULES[4].strongSignal)
    }
}
