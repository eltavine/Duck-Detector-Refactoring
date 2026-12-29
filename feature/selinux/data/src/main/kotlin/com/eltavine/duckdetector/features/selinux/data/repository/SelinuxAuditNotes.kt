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

import com.eltavine.duckdetector.features.selinux.data.probes.SelinuxAuditRuntimeProbeResult
import com.eltavine.duckdetector.features.selinux.data.text.uiMsg
import com.eltavine.duckdetector.features.selinux.data.text.uiRaw
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditNote
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditNoteKind
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey

internal fun buildAuditNotes(
    runtimeProbe: SelinuxAuditRuntimeProbeResult,
    residueHitsFound: Boolean,
    residueObservable: Boolean,
): List<SelinuxAuditNote> {
    val notes = mutableListOf<SelinuxAuditNote>()

    when {
        runtimeProbe.hits.isNotEmpty() -> {
            notes += SelinuxAuditNote(
                SelinuxAuditNoteKind.PROBES_EXPOSED_TAMPERING,
                "Controlled SELinux audit probes exposed policy or log-surface behavior that should not occur on a stock app path.",
                textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_PROBES_EXPOSED_TAMPERING),
            )
        }

        runtimeProbe.sideChannelHits.isNotEmpty() -> {
            if (runtimeProbe.directProbeUsed) {
                notes += SelinuxAuditNote(
                    SelinuxAuditNoteKind.SIDE_CHANNEL_LEAK,
                    "A direct libselinux callback probe and app-visible auditd event logs both observed the same nonce-tagged AVC denial. Treat this as audit side-channel leakage, not direct root-process proof.",
                    textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_DIRECT),
                )
            } else {
                notes += SelinuxAuditNote(
                    SelinuxAuditNoteKind.SIDE_CHANNEL_LEAK,
                    "Readable auditd event logs exposed the controlled AVC denial probe. Treat this as audit side-channel leakage, not direct root-process proof.",
                    textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_LOGS),
                )
            }
        }

        runtimeProbe.logcatChecked -> {
            if (runtimeProbe.directProbeUsed) {
                notes += SelinuxAuditNote(
                    SelinuxAuditNoteKind.DIRECT_PROBE_NOT_LEAKED,
                    "A direct libselinux callback probe ran in-process, but readable auditd event logs did not expose the same nonce-tagged AVC denial or rewrite marker.",
                    textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_DIRECT_PROBE_NOT_LEAKED),
                )
            } else {
                notes += SelinuxAuditNote(
                    SelinuxAuditNoteKind.EVENT_BUFFER_CLEAN,
                    "The auditd event buffer was readable, but no canonical audit rewrite marker or AVC leak surfaced.",
                    textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_BUFFER_CLEAN),
                )
            }
            notes += SelinuxAuditNote(
                SelinuxAuditNoteKind.EVENTS_NOT_GUARANTEED,
                "AOSP does not guarantee that every device emits or exposes matching audit events to app-visible log readers, so this remains non-proving.",
                textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_EVENTS_NOT_GUARANTEED),
            )
        }

        else -> {
            val failureReason = runtimeProbe.failureReason
            notes += SelinuxAuditNote(
                SelinuxAuditNoteKind.EVENT_LOGS_UNAVAILABLE,
                failureReason ?: "Recent auditd event logs were unavailable from the current app context.",
                textCopy = runtimeProbe.failureReasonCopy
                    ?: failureReason?.let(::uiRaw)
                    ?: uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_LOGS_UNAVAILABLE),
            )
        }
    }

    if (runtimeProbe.suspiciousActorHits.isNotEmpty()) {
        notes += SelinuxAuditNote(
            SelinuxAuditNoteKind.SU_ACTOR_REFERENCED,
            "Readable AVC denials referenced a root-related process name or executable. Treat this as supporting evidence, not direct proof of a live root daemon.",
            textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_SU_ACTOR_REFERENCED),
        )
    }

    notes += when {
        residueHitsFound -> SelinuxAuditNote(
            SelinuxAuditNoteKind.RESIDUE_FOUND,
            "Readable auditpatch residue suggests logd audit output may be rewritten before apps inspect it.",
            textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_FOUND),
        )
        residueObservable -> SelinuxAuditNote(
            SelinuxAuditNoteKind.NO_RESIDUE,
            "No auditpatch residue exists under common module locations.",
            textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_NO_RESIDUE),
        )
        else -> SelinuxAuditNote(
            SelinuxAuditNoteKind.RESIDUE_UNCHECKED,
            "Common auditpatch module locations could not be checked from this app.",
            textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_UNCHECKED),
        )
    }
    notes += SelinuxAuditNote(
        SelinuxAuditNoteKind.ABSENCE_NOT_PROOF,
        "Absence of residue is not proof of absence because ordinary apps often cannot traverse /data/adb.",
        textCopy = uiMsg(SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF),
    )
    return notes
}
