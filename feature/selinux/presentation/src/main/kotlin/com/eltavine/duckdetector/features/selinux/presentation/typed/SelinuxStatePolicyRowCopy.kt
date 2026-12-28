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
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxImpactCopy
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxRowCopy
import com.eltavine.duckdetector.features.selinux.presentation.copy.toUiText
import com.eltavine.duckdetector.features.selinux.presentation.modeStatus
import com.eltavine.duckdetector.features.selinux.presentation.policyWeaknessStatus

internal fun buildStateRowsCopy(report: SelinuxReport): List<SelinuxRowCopy> {
    val detectionPath = when {
        report.mode == SelinuxMode.UNKNOWN -> SelinuxCommonCopyKey.VALUE_NOT_RESOLVED
        report.paradoxDetected -> SelinuxCommonCopyKey.VALUE_PARADOX_LOGIC
        report.methods.any { it.readsEnforcing } -> SelinuxCommonCopyKey.VALUE_DIRECT_CONFIRMATION
        else -> SelinuxCommonCopyKey.VALUE_FALLBACK_INFERENCE
    }
    return listOf(
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.STATE_MODE),
            value = modeFactCopy(report),
            status = modeStatus(report.mode),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.STATE_POLICY_ENFORCED),
            value = selMsg(
                when (report.mode) {
                    SelinuxMode.ENFORCING -> SelinuxCommonCopyKey.VALUE_YES
                    SelinuxMode.PERMISSIVE, SelinuxMode.DISABLED -> SelinuxCommonCopyKey.VALUE_NO
                    SelinuxMode.UNKNOWN -> SelinuxCommonCopyKey.VALUE_UNKNOWN
                },
            ),
            status = modeStatus(report.mode),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.STATE_MAC_ACTIVE),
            value = selMsg(
                when (report.mode) {
                    SelinuxMode.ENFORCING -> SelinuxCommonCopyKey.VALUE_YES
                    SelinuxMode.PERMISSIVE -> SelinuxCommonCopyKey.VALUE_LOGGING_ONLY
                    SelinuxMode.DISABLED -> SelinuxCommonCopyKey.VALUE_NO
                    SelinuxMode.UNKNOWN -> SelinuxCommonCopyKey.VALUE_UNKNOWN
                },
            ),
            status = modeStatus(report.mode),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.STATE_FILESYSTEM),
            value = selMsg(
                if (report.filesystemMounted) SelinuxCommonCopyKey.VALUE_MOUNTED
                else SelinuxCommonCopyKey.VALUE_MISSING,
            ),
            status = if (report.filesystemMounted) DetectorStatus.allClear() else DetectorStatus.danger(),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.STATE_DETECTION_PATH),
            value = selMsg(detectionPath),
            status = DetectorStatus.allClear(),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.STATE_PROCESS_CONTEXT),
            value = report.contextType?.let(::selRaw) ?: selMsg(SelinuxCommonCopyKey.VALUE_UNKNOWN),
            status = if (report.processContext != null) DetectorStatus.allClear()
            else DetectorStatus.info(InfoKind.SUPPORT),
            detail = listOfNotNull(report.processContext?.let(::selRaw)),
        ),
    )
}

internal fun buildPolicyRowsCopy(policy: SelinuxPolicyAnalysis?): List<SelinuxRowCopy> {
    if (policy == null) return emptyList()
    return listOf(
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.POLICY_STRENGTH),
            value = policyWeaknessCopy(policy.weakness),
            status = policyWeaknessStatus(policy.weakness),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.POLICY_VERSION),
            value = policy.policyVersion?.let { selRaw(it.toString()) }
                ?: selMsg(SelinuxCommonCopyKey.VALUE_UNREADABLE),
            status = when {
                policy.policyVersion == null -> DetectorStatus.info(InfoKind.SUPPORT)
                policy.policyVersionOk -> DetectorStatus.allClear()
                else -> DetectorStatus.warning()
            },
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.POLICY_SECURITY_CLASSES),
            value = policyClassValueCopy(policy),
            status = policyClassStatusCopy(policy),
            detail = when {
                policy.classCount == 0 && policy.foundClasses.isEmpty() ->
                    listOf(selMsg(SelinuxRowsCopyKey.STATE_CLASSES_UNREADABLE_DETAIL))

                policy.missingClasses.isNotEmpty() -> listOf(
                    selMsg(
                        SelinuxRowsCopyKey.POLICY_MISSING_CLASSES_DETAIL,
                        rawArg(policy.missingClasses.joinToString()),
                    ),
                )

                else -> emptyList()
            },
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.POLICY_PROCESS_CONTEXT),
            value = policy.contextType?.let(::selRaw) ?: selMsg(SelinuxCommonCopyKey.VALUE_UNKNOWN),
            status = if (policy.dangerousTypesFound.isEmpty()) DetectorStatus.allClear()
            else DetectorStatus.danger(),
            detail = listOfNotNull(policy.processContext?.let(::selRaw)),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.POLICY_DANGEROUS_TYPES),
            value = if (policy.dangerousTypesFound.isEmpty()) selMsg(SelinuxCommonCopyKey.VALUE_NONE)
            else selRaw(policy.dangerousTypesFound.joinToString()),
            status = if (policy.dangerousTypesFound.isEmpty()) DetectorStatus.allClear()
            else DetectorStatus.danger(),
        ),
        SelinuxRowCopy(
            label = selMsg(SelinuxRowsCopyKey.POLICY_PERMISSIVE_DOMAINS),
            value = if (policy.permissiveDomains.isEmpty()) selMsg(SelinuxCommonCopyKey.VALUE_NONE)
            else selRaw(policy.permissiveDomains.joinToString()),
            status = if (policy.permissiveDomains.isEmpty()) DetectorStatus.allClear()
            else DetectorStatus.warning(),
        ),
    )
}

private fun policyClassValueCopy(policy: SelinuxPolicyAnalysis?): UiText = when {
    policy == null -> selRaw("—")
    policy.classCount == 0 && policy.foundClasses.isEmpty() ->
        selMsg(SelinuxCommonCopyKey.VALUE_UNREADABLE)

    else -> selRaw(policy.classCount.toString())
}

private fun policyClassStatusCopy(policy: SelinuxPolicyAnalysis?): DetectorStatus = when {
    policy == null -> DetectorStatus.info(InfoKind.SUPPORT)
    policy.classCount == 0 && policy.foundClasses.isEmpty() -> DetectorStatus.info(InfoKind.SUPPORT)
    policy.classCountOk -> DetectorStatus.allClear()
    else -> DetectorStatus.warning()
}

internal fun buildPolicyNotesCopy(policy: SelinuxPolicyAnalysis?): List<SelinuxImpactCopy> =
    policy?.notes?.map { note ->
        SelinuxImpactCopy(
            text = note.textCopy?.toUiText() ?: selRaw(note.text),
            status = policyNoteStatusCopy(note.kind),
        )
    }.orEmpty()

private fun policyNoteStatusCopy(kind: com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind): DetectorStatus =
    when (kind) {
        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.VERSION_MEETS_MINIMUM,
        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.CONTEXT_TYPE_NORMAL ->
            DetectorStatus.allClear()

        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.VERSION_BELOW_MINIMUM,
        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.CLASSES_MISSING,
        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.PERMISSIVE_DOMAINS_FOUND,
        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.NO_PERMISSIVE_DOMAINS ->
            DetectorStatus.warning()

        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.DANGEROUS_CONTEXT_TYPES ->
            DetectorStatus.danger()

        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.VERSION_UNREADABLE,
        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.CLASSES_COMPLETE,
        com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyNoteKind.CLASSES_UNREADABLE ->
            DetectorStatus.info(InfoKind.SUPPORT)
    }
