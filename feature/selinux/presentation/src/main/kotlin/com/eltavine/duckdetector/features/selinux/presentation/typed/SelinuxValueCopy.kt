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
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityAnalysis
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAuditIntegrityState
import com.eltavine.duckdetector.features.selinux.domain.SelinuxPolicyWeakness
import com.eltavine.duckdetector.features.selinux.domain.SelinuxStage
import com.eltavine.duckdetector.features.selinux.presentation.auditIntegrityStatus
import com.eltavine.duckdetector.features.selinux.presentation.policyWeaknessStatus
import com.eltavine.duckdetector.features.selinux.domain.SelinuxReport
import com.eltavine.duckdetector.features.selinux.domain.SelinuxMode
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey

internal fun policyWeaknessCopy(weakness: SelinuxPolicyWeakness?): UiText = selMsg(
    when (weakness) {
        SelinuxPolicyWeakness.NONE -> SelinuxCommonCopyKey.VALUE_STRONG
        SelinuxPolicyWeakness.MINOR -> SelinuxCommonCopyKey.VALUE_MINOR_DRIFT
        SelinuxPolicyWeakness.MODERATE -> SelinuxCommonCopyKey.VALUE_REVIEW
        SelinuxPolicyWeakness.SEVERE -> SelinuxCommonCopyKey.VALUE_WEAK
        null -> SelinuxCommonCopyKey.VALUE_SKIPPED
    },
)

internal fun auditIntegrityCopy(analysis: SelinuxAuditIntegrityAnalysis?): UiText = selMsg(
    when (analysis?.state) {
        SelinuxAuditIntegrityState.CLEAR -> SelinuxCommonCopyKey.VALUE_NO_SIGNAL
        SelinuxAuditIntegrityState.RESIDUE -> SelinuxCommonCopyKey.VALUE_RESIDUE
        SelinuxAuditIntegrityState.EXPOSED -> SelinuxCommonCopyKey.VALUE_EXPOSED
        SelinuxAuditIntegrityState.TAMPERED -> SelinuxCommonCopyKey.VALUE_TAMPERED
        SelinuxAuditIntegrityState.INCONCLUSIVE -> SelinuxCommonCopyKey.VALUE_INCONCLUSIVE
        null -> SelinuxCommonCopyKey.VALUE_SKIPPED
    },
)

internal fun modeFactCopy(report: SelinuxReport): UiText = when (report.stage) {
    SelinuxStage.LOADING -> selMsg(SelinuxCommonCopyKey.VALUE_SCANNING)
    SelinuxStage.FAILED -> selMsg(SelinuxCommonCopyKey.VALUE_FAILED)
    SelinuxStage.READY -> selMsg(
        when (report.mode) {
            SelinuxMode.ENFORCING ->
                if (report.paradoxDetected) SelinuxCommonCopyKey.VALUE_ENFORCING_PARADOX
                else SelinuxCommonCopyKey.VALUE_ENFORCING

            SelinuxMode.PERMISSIVE -> SelinuxCommonCopyKey.VALUE_PERMISSIVE
            SelinuxMode.DISABLED -> SelinuxCommonCopyKey.VALUE_DISABLED
            SelinuxMode.UNKNOWN -> SelinuxCommonCopyKey.VALUE_UNKNOWN
        },
    )
}
