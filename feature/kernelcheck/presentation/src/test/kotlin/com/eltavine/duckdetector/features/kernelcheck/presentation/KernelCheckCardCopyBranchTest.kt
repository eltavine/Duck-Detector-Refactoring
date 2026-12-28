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

package com.eltavine.duckdetector.features.kernelcheck.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCveDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCvePatchState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckDivergenceExplanation
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSemantics
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSeverity
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethod
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodOutcome
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckProbeDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckReport
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckStage
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentityField
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCardCopyMapper
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCopyKey
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.cveDefaultDetailText
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.cveDetailText
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingLabelCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingValueCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcCount
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcMessage
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcNested
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcPlural
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcRaw
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.probeDetailText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelCheckCardCopyBranchTest {
    private val mapper = KernelCheckCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)

    @Test fun hardVerdictPrefersCpuThenIdentityAndBuildsAllImpactItems() {
        val cpuAndIdentity = mapper.map(
            kcReadyReport(
                dangerFindings = listOf(
                    kcFinding(KernelCheckFindingKind.KERNEL_IDENTITY_MISMATCH, semantics = KernelCheckFindingSemantics()),
                    kcFinding(KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH, semantics = KernelCheckFindingSemantics(count = 1)),
                ),
            ),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_OK), cpuAndIdentity.headerFacts[2].value)
        assertEquals(UiText.Literal("2"), cpuAndIdentity.headerFacts[0].value)
        assertEquals(DetectorStatus.danger(), cpuAndIdentity.headerFacts[0].status)
        assertEquals(
            listOf(
                kcPlural(KernelCheckCopyKey.VERDICT_HARD, 2, kcCount(2)),
                kcMessage(KernelCheckCopyKey.SUMMARY_CPU_MISMATCH),
            ),
            listOf(cpuAndIdentity.verdict, cpuAndIdentity.summary),
        )
        assertEquals(
            listOf(
                KernelCheckCopyKey.IMPACT_IDENTITY_REWRITTEN,
                KernelCheckCopyKey.IMPACT_CPU_MISMATCH,
                KernelCheckCopyKey.IMPACT_MODIFIED_KERNELS,
                KernelCheckCopyKey.IMPACT_HEURISTICS_NOT_COMPROMISE,
                KernelCheckCopyKey.IMPACT_PLAY_INTEGRITY,
            ),
            cpuAndIdentity.impactItems.map { (it.text as UiText.Message).key },
        )
        assertEquals(
            listOf(
                DetectorStatus.danger(),
                DetectorStatus.danger(),
                DetectorStatus.danger(),
                DetectorStatus.warning(),
                DetectorStatus.warning(),
            ),
            cpuAndIdentity.impactItems.map { it.status },
        )
        val identityOnly = mapper.map(
            kcReadyReport(
                dangerFindings = listOf(
                    kcFinding(KernelCheckFindingKind.KERNEL_IDENTITY_MISMATCH, semantics = KernelCheckFindingSemantics()),
                ),
            ),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_IDENTITY_MISMATCH), identityOnly.summary)
        assertEquals(
            listOf(
                KernelCheckCopyKey.IMPACT_IDENTITY_REWRITTEN,
                KernelCheckCopyKey.IMPACT_MODIFIED_KERNELS,
                KernelCheckCopyKey.IMPACT_HEURISTICS_NOT_COMPROMISE,
                KernelCheckCopyKey.IMPACT_PLAY_INTEGRITY,
            ),
            identityOnly.impactItems.map { (it.text as UiText.Message).key },
        )

        val emojiOnly = mapper.map(
            kcReadyReport(
                dangerFindings = listOf(
                    kcFinding(KernelCheckFindingKind.EMOJI, semantics = KernelCheckFindingSemantics()),
                ),
            ),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_HARD), emojiOnly.summary)
        assertEquals(kcPlural(KernelCheckCopyKey.VERDICT_HARD, 1, kcCount(1)), emojiOnly.verdict)
        assertEquals(
            listOf(
                KernelCheckCopyKey.IMPACT_MODIFIED_KERNELS,
                KernelCheckCopyKey.IMPACT_HEURISTICS_NOT_COMPROMISE,
                KernelCheckCopyKey.IMPACT_PLAY_INTEGRITY,
            ),
            emojiOnly.impactItems.map { (it.text as UiText.Message).key },
        )
    }

    @Test fun infoOnlyBranchesChooseReviewInformationalAndInconclusiveCopies() {
        val review = mapper.map(
            kcReadyReport(
                kptrExposed = true,
                infoFindings = listOf(
                    kcFinding(
                        KernelCheckFindingKind.KPTR_EXPOSED,
                        severity = KernelCheckFindingSeverity.INFO,
                        semantics = KernelCheckFindingSemantics(rawDetail = false),
                    ),
                ),
                cvePatchState = KernelCheckCvePatchState.PATCHED,
            ),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.VERDICT_REVIEW), review.verdict)
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_REVIEW), review.summary)
        assertEquals(UiText.Literal("1"), review.headerFacts[2].value)
        assertEquals(DetectorStatus.warning(), review.headerFacts[2].status)
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_EXPOSED), review.behaviorRows[1].value)
        assertEquals(DetectorStatus.warning(), review.behaviorRows[1].status)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_DISABLED)),
            review.behaviorRows[1].detail,
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_PATCHED), review.scanRows[4].value)
        assertEquals(DetectorStatus.allClear(), review.scanRows[4].status)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.IMPACT_BEHAVIOR_SIGNAL_WEIGHT), kcMessage(KernelCheckCopyKey.IMPACT_CVE_OR_POINTER)),
            review.impactItems.map { it.text },
        )
        assertEquals(listOf(DetectorStatus.warning(), support), review.impactItems.map { it.status })

        for (state in listOf(KernelCheckCvePatchState.UNPATCHED, KernelCheckCvePatchState.PARTIALLY_PATCHED)) {
            val copy = mapper.map(kcReadyReport(cvePatchState = state))
            assertEquals(kcMessage(KernelCheckCopyKey.VERDICT_INFO_CVE), copy.verdict)
            assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_INFO_CVE), copy.summary)
            assertEquals(
                listOf(kcMessage(KernelCheckCopyKey.IMPACT_CVE_FIX_MISSING), kcMessage(KernelCheckCopyKey.IMPACT_SIGNAL_NOT_CARD_WARNING)),
                copy.impactItems.map { it.text },
            )
            assertEquals(copy.behaviorRows[0].value, copy.headerFacts[2].value)
            assertEquals(support, copy.behaviorRows[0].status)
        }
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_CVE_DEFAULT_UNPATCHED)),
            mapper.map(kcReadyReport(cvePatchState = KernelCheckCvePatchState.UNPATCHED)).behaviorRows[0].detail,
        )
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_CVE_DEFAULT_PARTIAL)),
            mapper.map(kcReadyReport(cvePatchState = KernelCheckCvePatchState.PARTIALLY_PATCHED)).behaviorRows[0].detail,
        )

        val inconclusive = mapper.map(kcReadyReport(cvePatchState = KernelCheckCvePatchState.INCONCLUSIVE))
        assertEquals(kcMessage(KernelCheckCopyKey.VERDICT_INCONCLUSIVE), inconclusive.verdict)
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_INCONCLUSIVE), inconclusive.summary)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_CVE_DEFAULT_INCONCLUSIVE)),
            inconclusive.behaviorRows[0].detail,
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_INCONCLUSIVE), inconclusive.headerFacts[2].value)
        assertEquals(
            listOf(
                kcMessage(KernelCheckCopyKey.IMPACT_CVE_INCONCLUSIVE),
                kcMessage(KernelCheckCopyKey.IMPACT_CVE_INCONCLUSIVE_EXPLANATION),
            ),
            inconclusive.impactItems.map { it.text },
        )

        val rawDetail = mapper.map(kcReadyReport(cvePatchDetail = "raw sentence"))
        assertEquals(listOf(UiText.Literal("raw sentence")), rawDetail.behaviorRows[0].detail)
        val typedDetail = mapper.map(kcReadyReport(cveDetailCopy = KernelCheckCveDetail.Patched(7)))
        assertEquals(
            listOf(kcPlural(KernelCheckCopyKey.DETAIL_CVE_PATCHED, 7, kcCount(7))),
            typedDetail.behaviorRows[0].detail,
        )
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_CVE_DEFAULT_PATCHED)),
            mapper.map(kcReadyReport()).behaviorRows[0].detail,
        )
    }

    @Test fun subtitleUsesTypedCountsAndNativeSourceCopy() {
        val native = mapper.map(kcReadyReport(checkedKeywordCount = 17, checkedCmdlineRuleCount = 9))
        assertEquals(
            kcPlural(
                KernelCheckCopyKey.SUBTITLE_READY,
                17,
                kcCount(17),
                kcCount(9),
                kcNested(kcMessage(KernelCheckCopyKey.NATIVE_PROC)),
            ),
            native.subtitle,
        )
        val fallback = mapper.map(kcReadyReport(checkedKeywordCount = 17, checkedCmdlineRuleCount = 9, nativeAvailable = false))
        assertEquals(
            kcPlural(
                KernelCheckCopyKey.SUBTITLE_READY,
                17,
                kcCount(17),
                kcCount(9),
                kcNested(kcMessage(KernelCheckCopyKey.FALLBACK_FILE_READS)),
            ),
            fallback.subtitle,
        )
        val zero = mapper.map(kcReadyReport(checkedKeywordCount = 0, checkedCmdlineRuleCount = 0))
        assertEquals(
            kcPlural(
                KernelCheckCopyKey.SUBTITLE_READY,
                0,
                kcCount(0),
                kcCount(0),
                kcNested(kcMessage(KernelCheckCopyKey.NATIVE_PROC)),
            ),
            zero.subtitle,
        )
    }

}
