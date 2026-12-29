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

package com.eltavine.duckdetector.features.selinux.presentation.typed

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditEvidence
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditNote
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditNoteKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNote
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyWeakness
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTextArg
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SelinuxRuntimeCopyMapperTest {

    private fun UiText.key(): SelinuxCopyKey {
        val raw = when (this) {
            is UiText.Message -> key
            is UiText.Plural -> key
            is UiText.Literal -> error("expected keyed text, got literal: $value")
        }
        return (raw as SelinuxUiCopyKey).key
    }

    private fun msg(key: SelinuxCopyKey, vararg args: SelinuxTextArg): SelinuxText =
        DomainCopyText.Message<SelinuxCopyKey>(key, args.toList())

    private fun rawCopy(value: String): SelinuxTextArg = DomainCopyArg.Literal(value)

    private fun policy(notes: List<SelinuxPolicyNote>) = SelinuxPolicyAnalysis(
        policyVersion = 27,
        policyVersionOk = false,
        classCount = 2,
        classCountOk = false,
        foundClasses = listOf("file", "dir"),
        missingClasses = listOf("process"),
        dangerousTypesFound = listOf("su"),
        permissiveDomains = emptyList(),
        processContext = "u:r:su:s0",
        contextType = "su",
        weakness = SelinuxPolicyWeakness.SEVERE,
        notes = notes,
    )

    private fun analysis(
        residueHits: List<SelinuxAuditEvidence> = emptyList(),
        runtimeHits: List<SelinuxAuditEvidence> = emptyList(),
        sideChannelHits: List<SelinuxAuditEvidence> = emptyList(),
        suspiciousActorHits: List<SelinuxAuditEvidence> = emptyList(),
        notes: List<SelinuxAuditNote> = emptyList(),
    ) = SelinuxAuditIntegrityAnalysis(
        state = SelinuxAuditIntegrityState.RESIDUE,
        residueHits = residueHits,
        runtimeHits = runtimeHits,
        sideChannelHits = sideChannelHits,
        suspiciousActorHits = suspiciousActorHits,
        logcatChecked = true,
        notes = notes,
    )

    @Test
    fun `policy notes map typed descriptors to keyed UiText and keep legacy literal fallback`() {
        val notes = buildPolicyNotesCopy(
            policy(
                listOf(
                    SelinuxPolicyNote(
                        SelinuxPolicyNoteKind.VERSION_BELOW_MINIMUM,
                        "Policy version 27 is below minimum 28",
                        textCopy = msg(
                            SelinuxRowsCopyKey.POLICY_NOTE_VERSION_BELOW_MINIMUM,
                            rawCopy("27"),
                            rawCopy("28"),
                        ),
                    ),
                    SelinuxPolicyNote(
                        SelinuxPolicyNoteKind.VERSION_UNREADABLE,
                        "Policy note without typed copy",
                    ),
                    SelinuxPolicyNote(
                        SelinuxPolicyNoteKind.DANGEROUS_CONTEXT_TYPES,
                        "Dangerous context types: su",
                        textCopy = msg(
                            SelinuxRowsCopyKey.POLICY_NOTE_DANGEROUS_CONTEXT_TYPES,
                            rawCopy("su"),
                        ),
                    ),
                    SelinuxPolicyNote(
                        SelinuxPolicyNoteKind.NO_PERMISSIVE_DOMAINS,
                        "No permissive domains detected",
                        textCopy = msg(SelinuxRowsCopyKey.POLICY_NOTE_NO_PERMISSIVE_DOMAINS),
                    ),
                ),
            ),
        )
        assertEquals(4, notes.size)
        assertEquals(
            UiText.Message(
                SelinuxUiCopyKey(SelinuxRowsCopyKey.POLICY_NOTE_VERSION_BELOW_MINIMUM),
                listOf(TextArg.Literal("27"), TextArg.Literal("28")),
            ),
            notes[0].text,
        )
        assertEquals(DetectorStatus.warning(), notes[0].status)
        assertEquals(UiText.Literal("Policy note without typed copy"), notes[1].text)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), notes[1].status)
        assertEquals(SelinuxRowsCopyKey.POLICY_NOTE_DANGEROUS_CONTEXT_TYPES, notes[2].text.key())
        assertEquals(DetectorStatus.danger(), notes[2].status)
        assertEquals(SelinuxRowsCopyKey.POLICY_NOTE_NO_PERMISSIVE_DOMAINS, notes[3].text.key())
        assertEquals(DetectorStatus.warning(), notes[3].status)
        assertTrue(buildPolicyNotesCopy(null).isEmpty())
    }

    @Test
    fun `audit notes map typed descriptors and keep raw external failure literal`() {
        val notes = buildAuditNotesCopy(
            analysis(
                notes = listOf(
                    SelinuxAuditNote(
                        SelinuxAuditNoteKind.SIDE_CHANNEL_LEAK,
                        "legacy side channel text",
                        textCopy = msg(SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_DIRECT),
                    ),
                    SelinuxAuditNote(
                        SelinuxAuditNoteKind.EVENT_LOGS_UNAVAILABLE,
                        "native snapshot failed: status=42",
                    ),
                    SelinuxAuditNote(
                        SelinuxAuditNoteKind.DIRECT_PROBE_NOT_LEAKED,
                        "legacy direct clean text",
                        textCopy = msg(SelinuxRowsCopyKey.AUDIT_NOTE_DIRECT_PROBE_NOT_LEAKED),
                    ),
                    SelinuxAuditNote(
                        SelinuxAuditNoteKind.EVENTS_NOT_GUARANTEED,
                        "legacy AOSP caveat",
                        textCopy = msg(SelinuxRowsCopyKey.AUDIT_NOTE_EVENTS_NOT_GUARANTEED),
                    ),
                ),
            ),
        )
        assertEquals(4, notes.size)
        assertEquals(
            UiText.Message(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_DIRECT)),
            notes[0].text,
        )
        assertEquals(DetectorStatus.warning(), notes[0].status)
        assertEquals(UiText.Literal("native snapshot failed: status=42"), notes[1].text)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), notes[1].status)
        assertEquals(SelinuxRowsCopyKey.AUDIT_NOTE_DIRECT_PROBE_NOT_LEAKED, notes[2].text.key())
        assertEquals(DetectorStatus.allClear(), notes[2].status)
        assertEquals(SelinuxRowsCopyKey.AUDIT_NOTE_EVENTS_NOT_GUARANTEED, notes[3].text.key())
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), notes[3].status)
        assertTrue(buildAuditNotesCopy(null).isEmpty())
    }

    @Test
    fun `audit rows present typed evidence labels values and nested details`() {
        val expectedContext = "u:object_r:shell:s0"
        val runtimeHit = SelinuxAuditEvidence(
            label = "AVC denial leak",
            value = "comm=su",
            detail = "raw evidence detail",
            labelCopy = msg(SelinuxRowsCopyKey.AUDIT_EVIDENCE_AVC_DENIAL_LEAK),
            valueCopy = msg(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE),
            detailCopy = msg(
                SelinuxRowsCopyKey.AUDIT_EVIDENCE_EXPECTED_TCONTEXT,
                rawCopy(expectedContext),
            ),
        )
        val residuePath = "/data/adb/modules/auditpatch"
        val residueHit = SelinuxAuditEvidence(
            label = "Module directory",
            value = residuePath,
            detail = "$residuePath | Common Magisk or Zygisk module path for ZN-AuditPatch.",
            strongSignal = true,
            labelCopy = msg(SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_DIRECTORY),
            detailCopy = msg(
                SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE,
                rawCopy(residuePath),
                DomainCopyArg.Nested(msg(SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_DIRECTORY)),
            ),
        )
        val rows = buildAuditRowsCopy(analysis(residueHits = listOf(residueHit), runtimeHits = listOf(runtimeHit)))
        assertEquals(7, rows.size)

        val evidenceRow = rows[5]
        assertEquals(SelinuxRowsCopyKey.AUDIT_EVIDENCE_AVC_DENIAL_LEAK, evidenceRow.label.key())
        assertEquals(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE, evidenceRow.value.key())
        assertEquals(
            listOf(
                UiText.Message(
                    SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_EVIDENCE_EXPECTED_TCONTEXT),
                    listOf(TextArg.Literal(expectedContext)),
                ),
            ),
            evidenceRow.detail,
        )
        assertEquals(DetectorStatus.warning(), evidenceRow.status)

        val residueRow = rows[6]
        assertEquals(
            UiText.Message(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_DIRECTORY)),
            residueRow.label,
        )
        assertEquals(
            UiText.Message(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE)),
            residueRow.value,
        )
        assertEquals(
            listOf(
                UiText.Message(
                    SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE),
                    listOf(
                        TextArg.Literal(residuePath),
                        TextArg.Nested(
                            UiText.Message(
                                SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_DIRECTORY),
                            ),
                        ),
                    ),
                ),
            ),
            residueRow.detail,
        )
        assertEquals(DetectorStatus.warning(), residueRow.status)
    }

    @Test
    fun `audit rows keep untyped evidence raw and combine observed residue summary with typed label`() {
        val rawHit = SelinuxAuditEvidence(label = "raw label", value = "raw value", detail = "raw detail")
        val residuePath = "/data/adb/modules/auditpatch/module.prop"
        val observedResidue = SelinuxAuditEvidence(
            label = "Module metadata",
            value = residuePath,
            detail = "raw module content summary",
            strongSignal = false,
            labelCopy = msg(SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_METADATA),
        )
        val rows = buildAuditRowsCopy(
            analysis(sideChannelHits = listOf(rawHit), residueHits = listOf(observedResidue)),
        )
        assertEquals(7, rows.size)
        val rawRow = rows[5]
        assertEquals(UiText.Literal("raw label"), rawRow.label)
        assertEquals(UiText.Literal("raw value"), rawRow.value)
        assertEquals(listOf(UiText.Literal("raw detail")), rawRow.detail)
        assertEquals(DetectorStatus.warning(), rawRow.status)

        val observedRow = rows[6]
        assertEquals(
            UiText.Message(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_METADATA)),
            observedRow.label,
        )
        assertEquals(
            UiText.Message(SelinuxUiCopyKey(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE)),
            observedRow.value,
        )
        assertEquals(listOf(UiText.Literal("$residuePath | raw module content summary")), observedRow.detail)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), observedRow.status)
    }
}
