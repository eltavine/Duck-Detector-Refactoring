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
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabCollectionDetails
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabRound
import com.eltavine.duckdetector.features.selinux.domain.SelinuxSidtabVerdict
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSidtabCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxRowCopy

internal fun sidtabExplanationCopy(reading: SelinuxSidtabReading): UiText = when (reading.verdict) {
    SelinuxSidtabVerdict.DISCREPANCY_OBSERVED -> selMsg(SelinuxSidtabCopyKey.EXPLANATION_DISCREPANCY)
    SelinuxSidtabVerdict.NOT_OBSERVED -> selMsg(SelinuxSidtabCopyKey.EXPLANATION_NOT_OBSERVED)
    SelinuxSidtabVerdict.INCONCLUSIVE -> selMsg(SelinuxSidtabCopyKey.EXPLANATION_INCONCLUSIVE)
    SelinuxSidtabVerdict.PERMISSION_LIMITED -> selMsg(SelinuxSidtabCopyKey.EXPLANATION_PERMISSION_LIMITED)
    SelinuxSidtabVerdict.UNSUPPORTED -> selMsg(SelinuxSidtabCopyKey.EXPLANATION_UNSUPPORTED)
    SelinuxSidtabVerdict.UNAVAILABLE -> selMsg(SelinuxSidtabCopyKey.EXPLANATION_UNAVAILABLE)
    SelinuxSidtabVerdict.NOT_COLLECTED -> selMsg(SelinuxSidtabCopyKey.EXPLANATION_NOT_COLLECTED)
}

internal fun buildSidtabExplanationCopy(reading: SelinuxSidtabReading): UiText = sidtabExplanationCopy(reading)

private fun rawOr(value: Any?): String = value?.toString() ?: "null"

internal fun buildSidtabRowCopy(result: SelinuxCheckResult): SelinuxRowCopy {
    val reading = requireNotNull(result.sidtab)
    return SelinuxRowCopy(
        label = result.typedMethod(),
        value = selMsg(sidtabVerdictKey(reading.verdict)),
        status = reading.status,
        detail = buildList {
            add(sidtabExplanationCopy(reading))
            add(sidtabCaptureCopy(reading))
            add(sidtabDetailsCopy(reading.collectionDetails))
    reading.collectionDetails.failureReason?.let { add(selRaw(it)) }
            reading.rounds.forEachIndexed { index, round ->
                add(sidtabRoundCopy(index + 1, round))
                add(selMsg(
                    SelinuxSidtabCopyKey.ROW_CONTROLS,
                    rawArg(rawOr(round.positiveErrno)),
                    rawArg(rawOr(round.negativeErrno)),
                    rawArg(rawOr(round.attrNegativeErrno)),
                ))
                round.transactions.forEach { transaction ->
                    add(selMsg(
                        SelinuxSidtabCopyKey.ROW_TRANSACTION,
                        rawArg(transaction.context),
                        rawArg(rawOr(transaction.contextErrno)),
                        rawArg(rawOr(transaction.attrErrno)),
                        rawArg(rawOr(transaction.repeatErrno)),
                    ))
                }
            }
        },
    )
}

private fun sidtabVerdictKey(verdict: SelinuxSidtabVerdict) = when (verdict) {
    SelinuxSidtabVerdict.NOT_OBSERVED -> com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey.SIDTAB_VERDICT_NOT_OBSERVED
    SelinuxSidtabVerdict.DISCREPANCY_OBSERVED -> com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey.SIDTAB_VERDICT_DISCREPANCY_OBSERVED
    SelinuxSidtabVerdict.NOT_COLLECTED -> com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey.SIDTAB_VERDICT_NOT_COLLECTED
    SelinuxSidtabVerdict.UNSUPPORTED -> com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey.SIDTAB_VERDICT_UNSUPPORTED
    SelinuxSidtabVerdict.PERMISSION_LIMITED -> com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey.SIDTAB_VERDICT_PERMISSION_LIMITED
    SelinuxSidtabVerdict.UNAVAILABLE -> com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey.SIDTAB_VERDICT_UNAVAILABLE
    SelinuxSidtabVerdict.INCONCLUSIVE -> com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey.SIDTAB_VERDICT_INCONCLUSIVE
}

private fun sidtabCaptureCopy(reading: SelinuxSidtabReading): UiText {
    val prefix = if (reading.attempted) selMsg(SelinuxSidtabCopyKey.ROW_CAPTURED)
        else selMsg(SelinuxSidtabCopyKey.ROW_COLLECTION_POINT)
    val uptime = reading.capturedUptimeMs
    return when {
        reading.attempted && uptime != null -> selMsg(
            SelinuxSidtabCopyKey.ROW_ATTEMPTED_UPTIME, nestedArg(prefix), countArg(uptime))
        reading.attempted -> selMsg(SelinuxSidtabCopyKey.ROW_ATTEMPTED, nestedArg(prefix))
        else -> selMsg(SelinuxSidtabCopyKey.ROW_NOT_ATTEMPTED, nestedArg(prefix))
    }
}

private fun sidtabDetailsCopy(details: SelinuxSidtabCollectionDetails): UiText = selMsg(
    SelinuxSidtabCopyKey.ROW_DETAILS,
    rawArg(details.phase),
    rawArg(rawOr(details.errno)),
    rawArg(rawOr(details.childEnd)),
    rawArg(rawOr(details.signal)),
    rawArg(rawOr(details.carrier)),
    rawArg(rawOr(details.uid)),
    rawArg(rawOr(details.pid)),
    rawArg(rawOr(details.kernelRelease)),
)

private fun sidtabRoundCopy(number: Int, round: SelinuxSidtabRound): UiText = selMsg(
    SelinuxSidtabCopyKey.ROW_ROUND,
    countArg(number),
    rawArg(rawOr(round.beforeControls)),
    rawArg(rawOr(round.before)),
    rawArg(rawOr(round.afterContext)),
    rawArg(rawOr(round.afterAttr)),
    rawArg(rawOr(round.afterRepeat)),
    rawArg(rawOr(round.idleEnd)),
)
