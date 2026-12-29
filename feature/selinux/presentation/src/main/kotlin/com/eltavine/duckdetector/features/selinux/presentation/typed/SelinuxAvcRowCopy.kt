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
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAppZygoteTimingVerdict
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupCollection
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupCollectionDetails
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupProfile
import com.eltavine.duckdetector.features.selinux.domain.SelinuxAvcLookupReading
import com.eltavine.duckdetector.features.selinux.domain.SelinuxCheckResult
import com.eltavine.duckdetector.features.selinux.domain.SelinuxParentTimingReading
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxAvcCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTimingCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.model.SelinuxRowCopy
import java.util.Locale

internal fun avcLookupExplanationCopy(reading: SelinuxAvcLookupReading): UiText = when (reading.profile) {
    SelinuxAvcLookupProfile.ONE_TWO -> selMsg(SelinuxAvcCopyKey.EXPLANATION_ONE_TWO)
    SelinuxAvcLookupProfile.TWO_TWO -> selMsg(SelinuxAvcCopyKey.EXPLANATION_TWO_TWO)
    SelinuxAvcLookupProfile.ONE_ONE -> selMsg(SelinuxAvcCopyKey.EXPLANATION_ONE_ONE)
    SelinuxAvcLookupProfile.UNCLASSIFIED -> selMsg(SelinuxAvcCopyKey.EXPLANATION_UNCLASSIFIED)
    null -> when (reading.collection) {
        SelinuxAvcLookupCollection.TIMING_ONLY -> selMsg(SelinuxAvcCopyKey.EXPLANATION_TIMING_ONLY)
        SelinuxAvcLookupCollection.PERMISSION_LIMITED -> selMsg(SelinuxAvcCopyKey.EXPLANATION_PERMISSION_LIMITED)
        SelinuxAvcLookupCollection.UNSUPPORTED -> selMsg(SelinuxAvcCopyKey.EXPLANATION_UNSUPPORTED)
        SelinuxAvcLookupCollection.INCONCLUSIVE -> selMsg(SelinuxAvcCopyKey.EXPLANATION_INCONCLUSIVE)
        SelinuxAvcLookupCollection.UNAVAILABLE, SelinuxAvcLookupCollection.COLLECTED ->
            selMsg(SelinuxAvcCopyKey.EXPLANATION_UNAVAILABLE)
        SelinuxAvcLookupCollection.NOT_COLLECTED -> selMsg(SelinuxAvcCopyKey.EXPLANATION_NOT_COLLECTED)
    }
}

private fun avcCollectionKey(collection: SelinuxAvcLookupCollection): SelinuxCommonCopyKey? = when (collection) {
    SelinuxAvcLookupCollection.NOT_COLLECTED -> SelinuxCommonCopyKey.AVC_COLLECTION_NOT_COLLECTED
    SelinuxAvcLookupCollection.COLLECTED -> SelinuxCommonCopyKey.AVC_COLLECTION_COLLECTED
    SelinuxAvcLookupCollection.TIMING_ONLY -> SelinuxCommonCopyKey.AVC_COLLECTION_TIMING_ONLY
    SelinuxAvcLookupCollection.PERMISSION_LIMITED -> SelinuxCommonCopyKey.AVC_COLLECTION_PERMISSION_LIMITED
    SelinuxAvcLookupCollection.UNSUPPORTED -> SelinuxCommonCopyKey.AVC_COLLECTION_UNSUPPORTED
    SelinuxAvcLookupCollection.UNAVAILABLE -> SelinuxCommonCopyKey.AVC_COLLECTION_UNAVAILABLE
    SelinuxAvcLookupCollection.INCONCLUSIVE -> SelinuxCommonCopyKey.AVC_COLLECTION_INCONCLUSIVE
}

private fun avcProfileKey(profile: SelinuxAvcLookupProfile): SelinuxCommonCopyKey = when (profile) {
    SelinuxAvcLookupProfile.ONE_ONE -> SelinuxCommonCopyKey.AVC_PROFILE_ONE_ONE
    SelinuxAvcLookupProfile.ONE_TWO -> SelinuxCommonCopyKey.AVC_PROFILE_ONE_TWO
    SelinuxAvcLookupProfile.TWO_TWO -> SelinuxCommonCopyKey.AVC_PROFILE_TWO_TWO
    SelinuxAvcLookupProfile.UNCLASSIFIED -> SelinuxCommonCopyKey.AVC_PROFILE_UNCLASSIFIED
}

internal fun buildAvcLookupRowCopy(result: SelinuxCheckResult): SelinuxRowCopy {
    val reading = requireNotNull(result.avcLookup)
    val details = reading.details
    val value: UiText = reading.profile?.let { selMsg(avcProfileKey(it)) }
        ?: avcCollectionKey(reading.collection)?.let { selMsg(it) }
        ?: selRaw(reading.label)
    val detail = buildList {
        add(avcLookupExplanationCopy(reading))
        val failed = reading.collection != SelinuxAvcLookupCollection.COLLECTED &&
            reading.collection != SelinuxAvcLookupCollection.TIMING_ONLY && details.failureReason != null
        val failureText = details.failureReason?.let(::selRaw)
        if (failed && failureText != null) {
            add(selMsg(SelinuxAvcCopyKey.ROW_COLLECTION_FAILED, nestedArg(failureText)))
        }
        add(selMsg(SelinuxAvcCopyKey.ROW_RETAINED))
        add(avcStepCopy(details))
        details.unexpectedWrite?.let {
            add(selMsg(SelinuxAvcCopyKey.ROW_UNEXPECTED_WRITE, rawArg(it)))
        }
        if (details.identityChanged) add(selMsg(SelinuxAvcCopyKey.ROW_IDENTITY_CHANGED))
        add(selMsg(
            SelinuxAvcCopyKey.ROW_CPU,
            countArg(details.cpu), countArg(details.cpuRow), countArg(details.cpuRows),
            countArg(details.possibleCpus),
        ))
        add(selMsg(
            SelinuxAvcCopyKey.ROW_ROUNDS,
            countArg(reading.completedRounds), countArg(reading.writesPerBatch),
            rawArg(reading.batchesA.joinToString()), rawArg(reading.batchesB.joinToString()),
        ))
        reading.rateA?.let {
            add(selMsg(SelinuxAvcCopyKey.ROW_RATE_A, rawArg(String.format(Locale.ROOT, "%.3f", it))))
        }
        reading.rateB?.let {
            add(selMsg(SelinuxAvcCopyKey.ROW_RATE_B, rawArg(String.format(Locale.ROOT, "%.3f", it))))
        }
        add(selMsg(
            SelinuxAvcCopyKey.ROW_TIMING,
            countArg(reading.pairs),
            nestedArg(nsCopy(if (reading.timingMediansAvailable) reading.medianANs else null)),
            nestedArg(nsCopy(if (reading.timingMediansAvailable) reading.medianBNs else null)),
            nestedArg(nsCopy(if (reading.timingMediansAvailable) reading.medianDeltaNs else null)),
        ))
        add(selMsg(SelinuxAvcCopyKey.ROW_TIMING_NOTE))
    }
    return SelinuxRowCopy(
        label = result.typedMethod(),
        value = value,
        status = reading.status,
        detail = detail,
    )
}

private fun avcStepCopy(details: SelinuxAvcLookupCollectionDetails): UiText = selMsg(
    SelinuxAvcCopyKey.ROW_STEP,
    rawArg(details.step ?: "null"),
    countArg(details.errno),
    rawArg(details.childEnd ?: "null"),
    countArg(details.childExitStatus),
    countArg(details.childSignal),
    countArg(details.childErrno),
)

private fun timingVerdictKey(verdict: SelinuxAppZygoteTimingVerdict): SelinuxCommonCopyKey = when (verdict) {
    SelinuxAppZygoteTimingVerdict.POSITIVE -> SelinuxCommonCopyKey.TIMING_VERDICT_POSITIVE
    SelinuxAppZygoteTimingVerdict.NEGATIVE -> SelinuxCommonCopyKey.TIMING_VERDICT_NEGATIVE
    SelinuxAppZygoteTimingVerdict.BASELINE -> SelinuxCommonCopyKey.TIMING_VERDICT_BASELINE
    SelinuxAppZygoteTimingVerdict.INCONCLUSIVE -> SelinuxCommonCopyKey.TIMING_VERDICT_INCONCLUSIVE
    SelinuxAppZygoteTimingVerdict.UNAVAILABLE -> SelinuxCommonCopyKey.TIMING_VERDICT_UNAVAILABLE
}

internal fun buildAppZygoteTimingRowCopy(result: SelinuxCheckResult): SelinuxRowCopy {
    val reading = requireNotNull(result.avcLookup)
    val verdict = reading.timingVerdict
    val parent = reading.parentTiming
    val status = if (verdict == SelinuxAppZygoteTimingVerdict.POSITIVE)
        com.eltavine.duckdetector.core.evidence.DetectorStatus.danger()
    else com.eltavine.duckdetector.core.evidence.DetectorStatus.info(
        com.eltavine.duckdetector.core.evidence.InfoKind.SUPPORT)
    val details = reading.details
    val missing = details.failureReason?.let(::selRaw)?.takeIf {
        reading.collection != SelinuxAvcLookupCollection.COLLECTED &&
            reading.collection != SelinuxAvcLookupCollection.TIMING_ONLY
    }
    return SelinuxRowCopy(
        label = result.typedMethod(),
        value = selMsg(timingVerdictKey(verdict)),
        status = status,
        detail = buildList {
            if (missing != null) add(selMsg(SelinuxTimingCopyKey.ROW_COLLECTION_FAILED, nestedArg(missing)))
            if (!parent.attempted) add(selMsg(SelinuxTimingCopyKey.ROW_NO_PARENT))
            add(selMsg(SelinuxTimingCopyKey.ROW_PREAMBLE))
            if (parent.attempted) {
                add(parentTimingCopy(parent))
                add(selMsg(
                    if (parent.protocol == 1) SelinuxTimingCopyKey.ROW_PARENT_PROTOCOL_CURRENT
                    else SelinuxTimingCopyKey.ROW_PARENT_PROTOCOL_LEGACY,
                ))
                if (!parent.complete && verdict == SelinuxAppZygoteTimingVerdict.POSITIVE) {
                    add(selMsg(SelinuxTimingCopyKey.ROW_PARENT_MIGRATION_PARTIAL))
                } else if (!parent.complete) {
                    add(selMsg(SelinuxTimingCopyKey.ROW_PARENT_PARTIAL_DIAGNOSTIC))
                }
            } else {
                add(selMsg(SelinuxTimingCopyKey.ROW_PARENT_MISSING))
            }
            add(childTimingCopy(reading, details))
            add(selMsg(SelinuxTimingCopyKey.ROW_CHILD_NOTE))
        },
    )
}

private fun nsCopy(value: Long?): UiText = value?.let {
    selMsg(SelinuxTimingCopyKey.ROW_VALUE_NS, countArg(it))
} ?: selMsg(SelinuxTimingCopyKey.ROW_VALUE_NOT_AVAILABLE)

private fun parentTimingCopy(parent: SelinuxParentTimingReading): UiText = selMsg(
    SelinuxTimingCopyKey.ROW_PARENT,
    countArg(parent.pid), countArg(parent.cpu),
    nestedArg(nsCopy(parent.medianDeltaNs)), nestedArg(nsCopy(parent.medianANs)), nestedArg(nsCopy(parent.medianBNs)),
    countArg(parent.aSlower), countArg(parent.pairs),
    countArg(parent.positiveBlocks), countArg(parent.negativeBlocks), countArg(parent.zeroBlocks),
    countArg(parent.migrations), rawArg(parent.complete.toString()), countArg(parent.error),
)

private fun childTimingCopy(reading: SelinuxAvcLookupReading, details: SelinuxAvcLookupCollectionDetails): UiText =
    selMsg(
        SelinuxTimingCopyKey.ROW_CHILD,
        countArg(details.childPid), countArg(details.cpu),
        nestedArg(nsCopy(if (reading.timingMediansAvailable) reading.medianDeltaNs else null)),
        nestedArg(nsCopy(if (reading.timingMediansAvailable) reading.medianANs else null)),
        nestedArg(nsCopy(if (reading.timingMediansAvailable) reading.medianBNs else null)),
        countArg(reading.aSlower), countArg(reading.pairs),
        countArg(reading.positiveBlocks), countArg(reading.negativeBlocks), countArg(reading.zeroBlocks),
        countArg(reading.cpuMigrations), nestedArg(selMsg(avcCollectionKey(reading.collection)!!)),
    )
