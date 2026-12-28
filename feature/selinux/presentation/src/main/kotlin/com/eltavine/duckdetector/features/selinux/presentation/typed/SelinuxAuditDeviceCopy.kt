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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditEvidence
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditNoteKind
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.toUiText
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxImpactCopy
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxRowCopy
import com.eltavine.duckdetector.features.selinux.presentation.auditIntegrityStatus

internal fun buildAuditRowsCopy(analysis: SelinuxAuditIntegrityAnalysis?): List<SelinuxRowCopy> {
    if (analysis == null) return emptyList()
    val rows = mutableListOf<SelinuxRowCopy>()
    rows += SelinuxRowCopy(
        label = selMsg(SelinuxRowsCopyKey.AUDIT_SURFACE),
        value = auditIntegrityCopy(analysis),
        status = auditIntegrityStatus(analysis),
    )
    rows += evidenceCountRow(
        label = SelinuxRowsCopyKey.AUDIT_RUNTIME_MARKERS,
        hits = analysis.runtimeHits,
        checked = analysis.logcatChecked,
        hitStatus = DetectorStatus.danger(),
        detail = if (analysis.runtimeHits.isNotEmpty()) SelinuxRowsCopyKey.AUDIT_RUNTIME_HITS_DETAIL
        else if (analysis.logcatChecked) SelinuxRowsCopyKey.AUDIT_RUNTIME_CLEAN_DETAIL
        else SelinuxRowsCopyKey.AUDIT_LOGS_UNREADABLE_DETAIL,
    )
    rows += evidenceCountRow(
        label = SelinuxRowsCopyKey.AUDIT_AVC_SIDE_CHANNEL,
        hits = analysis.sideChannelHits,
        checked = analysis.logcatChecked,
        hitStatus = DetectorStatus.warning(),
        detail = when {
            analysis.sideChannelHits.isNotEmpty() -> SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_HITS_DETAIL
            analysis.directProbeUsed && analysis.logcatChecked ->
                SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_DIRECT_CLEAN_DETAIL
            analysis.logcatChecked -> SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_CLEAN_DETAIL
            else -> SelinuxRowsCopyKey.AUDIT_LOGS_UNREADABLE_DETAIL
        },
    )
    rows += evidenceCountRow(
        label = SelinuxRowsCopyKey.AUDIT_SU_RELATED_AVC,
        hits = analysis.suspiciousActorHits,
        checked = analysis.logcatChecked,
        hitStatus = DetectorStatus.warning(),
        detail = if (analysis.suspiciousActorHits.isNotEmpty()) SelinuxRowsCopyKey.AUDIT_SU_ACTOR_HITS_DETAIL
        else if (analysis.logcatChecked) SelinuxRowsCopyKey.AUDIT_SU_ACTOR_CLEAN_DETAIL
        else SelinuxRowsCopyKey.AUDIT_LOGS_UNREADABLE_DETAIL,
    )
    rows += SelinuxRowCopy(
        label = selMsg(SelinuxRowsCopyKey.AUDIT_RESIDUE_PATHS),
        value = when {
            analysis.residueHits.isNotEmpty() -> hitCountCopy(analysis.residueHits.size)
            analysis.residueObservable -> selMsg(SelinuxCommonCopyKey.VALUE_NONE)
            else -> selMsg(SelinuxCommonCopyKey.VALUE_NOT_OBSERVABLE)
        },
        status = when {
            analysis.residueHits.any { it.strongSignal } -> DetectorStatus.warning()
            analysis.residueHits.isNotEmpty() -> DetectorStatus.info(InfoKind.SUPPORT)
            analysis.residueObservable -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        },
        detail = listOf(
            selMsg(
                when {
                    analysis.residueHits.isNotEmpty() -> SelinuxRowsCopyKey.AUDIT_RESIDUE_HITS_DETAIL
                    analysis.residueObservable -> SelinuxRowsCopyKey.AUDIT_RESIDUE_NONE_DETAIL
                    else -> SelinuxRowsCopyKey.AUDIT_RESIDUE_HIDDEN_DETAIL
                },
            ),
        ),
    )
    analysis.runtimeHits.forEach { hit ->
        rows += evidenceRow(
            hit, selMsg(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE),
            if (hit.strongSignal) DetectorStatus.danger() else DetectorStatus.warning(),
        )
    }
    analysis.sideChannelHits.forEach { hit ->
        rows += evidenceRow(hit, selMsg(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE), DetectorStatus.warning())
    }
    analysis.suspiciousActorHits.forEach { hit ->
        rows += evidenceRow(hit, selMsg(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE), DetectorStatus.warning())
    }
    analysis.residueHits.forEach { hit ->
        val detail = hit.detailCopy?.toUiText()?.let(::listOf)
            ?: listOfNotNull(hit.value.takeIf { it.isNotBlank() }, hit.detail)
                .joinToString(" | ").takeIf { it.isNotBlank() }?.let { listOf(selRaw(it)) }
        rows += SelinuxRowCopy(
            label = hit.labelCopy?.toUiText() ?: selRaw(hit.label),
            value = selMsg(SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE),
            status = if (hit.strongSignal) DetectorStatus.warning()
            else DetectorStatus.info(InfoKind.SUPPORT),
            detail = detail.orEmpty(),
        )
    }
    return rows
}

private fun hitCountCopy(count: Int): UiText =
    selPlural(SelinuxRowsCopyKey.AUDIT_HIT_COUNT, count.toLong(), countArg(count))

private fun evidenceCountRow(
    label: SelinuxRowsCopyKey,
    hits: List<SelinuxAuditEvidence>,
    checked: Boolean,
    hitStatus: DetectorStatus,
    detail: SelinuxRowsCopyKey,
): SelinuxRowCopy = SelinuxRowCopy(
    label = selMsg(label),
    value = when {
        hits.isNotEmpty() -> hitCountCopy(hits.size)
        checked -> selMsg(SelinuxCommonCopyKey.VALUE_NOT_OBSERVED)
        else -> selMsg(SelinuxCommonCopyKey.VALUE_UNAVAILABLE)
    },
    status = when {
        hits.isNotEmpty() -> hitStatus
        else -> DetectorStatus.info(InfoKind.SUPPORT)
    },
    detail = listOf(selMsg(detail)),
)

private fun evidenceRow(hit: SelinuxAuditEvidence, defaultReadable: UiText, status: DetectorStatus): SelinuxRowCopy =
    SelinuxRowCopy(
        label = hit.labelCopy?.toUiText() ?: selRaw(hit.label),
        value = hit.valueCopy?.toUiText()
            ?: hit.value.takeIf { it.isNotBlank() }?.let(::selRaw)
            ?: defaultReadable,
        status = status,
        detail = hit.detailCopy?.toUiText()?.let(::listOf)
            ?: hit.detail?.let(::selRaw)?.let { listOf(it) }.orEmpty(),
    )

internal fun buildAuditNotesCopy(analysis: SelinuxAuditIntegrityAnalysis?): List<SelinuxImpactCopy> =
    analysis?.notes?.map { note ->
        SelinuxImpactCopy(note.textCopy?.toUiText() ?: selRaw(note.text), auditNoteStatus(note.kind))
    }.orEmpty()

private fun auditNoteStatus(kind: SelinuxAuditNoteKind): DetectorStatus = when (kind) {
    SelinuxAuditNoteKind.SIDE_CHANNEL_LEAK,
    SelinuxAuditNoteKind.SU_ACTOR_REFERENCED,
    SelinuxAuditNoteKind.RESIDUE_FOUND -> DetectorStatus.warning()
    SelinuxAuditNoteKind.DIRECT_PROBE_NOT_LEAKED -> DetectorStatus.allClear()
    SelinuxAuditNoteKind.PROBES_EXPOSED_TAMPERING -> DetectorStatus.info(InfoKind.SUPPORT)
    SelinuxAuditNoteKind.EVENT_BUFFER_CLEAN,
    SelinuxAuditNoteKind.EVENTS_NOT_GUARANTEED,
    SelinuxAuditNoteKind.EVENT_LOGS_UNAVAILABLE,
    SelinuxAuditNoteKind.NO_RESIDUE,
    SelinuxAuditNoteKind.RESIDUE_UNCHECKED,
    SelinuxAuditNoteKind.ABSENCE_NOT_PROOF -> DetectorStatus.info(InfoKind.SUPPORT)
}

internal fun buildDeviceRowsCopy(report: SelinuxReport): List<SelinuxRowCopy> {
    val info = DetectorStatus.info(InfoKind.SUPPORT)
    return listOf(
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.DEVICE_ANDROID),
            value = if (report.androidVersion.isNotBlank()) selRaw(report.androidVersion)
            else selMsg(SelinuxCommonCopyKey.VALUE_UNKNOWN),
            status = info,
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.DEVICE_API_LEVEL),
            value = if (report.apiLevel > 0) selRaw(report.apiLevel.toString())
            else selMsg(SelinuxCommonCopyKey.VALUE_UNKNOWN),
            status = info,
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.DEVICE_REQUIRED_SINCE),
            value = selMsg(SelinuxRowsCopyKey.DEVICE_REQUIRED_SINCE_VALUE),
            status = info,
        ),
    )
}

internal fun buildReferencesCopy(): List<UiText> = listOf(
    SelinuxRowsCopyKey.REFERENCE_PARADOX,
    SelinuxRowsCopyKey.REFERENCE_ENFORCING,
    SelinuxRowsCopyKey.REFERENCE_PRODUCTION,
    SelinuxRowsCopyKey.REFERENCE_APP_ZYGOTE_CONTEXT,
    SelinuxRowsCopyKey.REFERENCE_APP_ZYGOTE_CARRIER,
    SelinuxRowsCopyKey.REFERENCE_SEQNO,
    SelinuxRowsCopyKey.REFERENCE_AUDIT_REWRITE,
    SelinuxRowsCopyKey.REFERENCE_AVC_LEAK,
    SelinuxRowsCopyKey.REFERENCE_AVC_FIELDS,
).map(::selMsg)
