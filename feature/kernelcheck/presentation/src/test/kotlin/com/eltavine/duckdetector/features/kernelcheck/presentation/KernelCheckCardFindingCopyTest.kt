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
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFinding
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
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingDetailLines
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingLabelCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingValueCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcCount
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcMessage
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcNested
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcPlural
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcRaw
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.probeDetailText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelCheckCardFindingCopyTest {
    private val mapper = KernelCheckCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)

    @Test fun findingCopiesKeepCanonicalRawFallbackAndMapTypedArgs() {
        val rawEmoji = kcFinding(KernelCheckFindingKind.EMOJI, value = "raw value", detail = "raw detail")
        assertEquals(kcMessage(KernelCheckCopyKey.LABEL_EMOJI_MARKERS), findingLabelCopy(rawEmoji))
        assertEquals(UiText.Literal("raw value"), findingValueCopy(rawEmoji))
        assertEquals(UiText.Literal("raw detail"), singleFindingDetail(rawEmoji))
        assertEquals(UiText.Literal("raw value"), findingValueCopy(rawEmoji.copy(semantics = null)))

        val emoji = kcFinding(KernelCheckFindingKind.EMOJI, semantics = KernelCheckFindingSemantics())
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_EMOJI), singleFindingDetail(emoji))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_CHINESE), singleFindingDetail(kcFinding(KernelCheckFindingKind.CHINESE_CHARS, semantics = KernelCheckFindingSemantics())))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_TELEGRAM), singleFindingDetail(kcFinding(KernelCheckFindingKind.TELEGRAM_REF, semantics = KernelCheckFindingSemantics())))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_AT_MENTION), singleFindingDetail(kcFinding(KernelCheckFindingKind.AT_MENTION, semantics = KernelCheckFindingSemantics())))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_CUSTOM_KERNEL), singleFindingDetail(kcFinding(KernelCheckFindingKind.CUSTOM_KERNEL, semantics = KernelCheckFindingSemantics())))
        assertNull(singleFindingDetail(kcFinding(KernelCheckFindingKind.EMOJI, detail = null, semantics = KernelCheckFindingSemantics())))

        val nonLatin = kcFinding(
            KernelCheckFindingKind.NON_LATIN_SCRIPTS,
            semantics = KernelCheckFindingSemantics(args = listOf("Han, Cyrillic", "样本 Ж")),
        )
        assertEquals(
            kcMessage(KernelCheckCopyKey.DETAIL_NON_LATIN_WITH_SCRIPTS, kcRaw("Han, Cyrillic"), kcRaw("样本 Ж")),
            singleFindingDetail(nonLatin),
        )
        val noScripts = kcFinding(
            KernelCheckFindingKind.NON_LATIN_SCRIPTS,
            semantics = KernelCheckFindingSemantics(args = listOf("", "样本")),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_NON_LATIN_NO_SCRIPTS, kcRaw("样本")), singleFindingDetail(noScripts))
        assertEquals(
            UiText.Literal("raw detail"),
            singleFindingDetail(
                kcFinding(KernelCheckFindingKind.NON_LATIN_SCRIPTS, semantics = null, detail = "raw detail"),
            ),
        )

        val nonRelease = kcFinding(
            KernelCheckFindingKind.NON_RELEASE_KERNEL_VERSION,
            value = "raw major",
            semantics = KernelCheckFindingSemantics(args = listOf("7")),
        )
        assertEquals(UiText.Literal("raw major"), findingValueCopy(nonRelease))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_NON_RELEASE_VERSION, kcRaw("7")), singleFindingDetail(nonRelease))

        val cmdline = kcFinding(
            KernelCheckFindingKind.SUSPICIOUS_CMDLINE,
            value = "3 hit(s)",
            detail = "raw command line",
            semantics = KernelCheckFindingSemantics(count = 3),
        )
        assertEquals(kcPlural(KernelCheckCopyKey.CMDLINE_HITS_VALUE, 3, kcCount(3)), findingValueCopy(cmdline))
        assertEquals(UiText.Literal("raw command line"), singleFindingDetail(cmdline))
        assertEquals(UiText.Literal("3 hit(s)"), findingValueCopy(kcFinding(KernelCheckFindingKind.SUSPICIOUS_CMDLINE, value = "3 hit(s)")))

        val cpuRaw = kcFinding(KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH, value = "2 core mismatch(es)", detail = "raw observations")
        assertEquals(UiText.Literal("2 core mismatch(es)"), findingValueCopy(cpuRaw))
        assertEquals(UiText.Literal("raw observations"), singleFindingDetail(cpuRaw))
        val cpuTyped = cpuRaw.copy(semantics = KernelCheckFindingSemantics(count = 2))
        assertEquals(kcPlural(KernelCheckCopyKey.ARM64_MISMATCH_VALUE, 2, kcCount(2)), findingValueCopy(cpuTyped))
        assertEquals(kcMessage(KernelCheckCopyKey.LABEL_ARM64_CPU_IDENTITY), findingLabelCopy(cpuTyped))

        val kptrRaw = kcFinding(
            KernelCheckFindingKind.KPTR_EXPOSED,
            value = "Exposed",
            detail = "kptr_restrict = 0",
            semantics = KernelCheckFindingSemantics(rawDetail = true),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_EXPOSED), findingValueCopy(kptrRaw))
        assertEquals(UiText.Literal("kptr_restrict = 0"), singleFindingDetail(kptrRaw))
        val kptrFixed = kptrRaw.copy(semantics = KernelCheckFindingSemantics(rawDetail = false))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_DISABLED), singleFindingDetail(kptrFixed))
        val cveLabel = kcFinding(KernelCheckFindingKind.CVE_PATCH_STATE, value = "Patched")
        assertEquals(UiText.Literal("raw-label-cve_patch_state"), findingLabelCopy(cveLabel))
        assertEquals(UiText.Literal("Patched"), findingValueCopy(cveLabel))
        assertEquals(UiText.Literal("raw-detail-cve_patch_state"), singleFindingDetail(cveLabel))
    }

    @Test fun identityDivergenceCopyUsesTypedFieldsReadsAndExplanations() {
        val single = kcFinding(
            KernelCheckFindingKind.KERNEL_IDENTITY_MISMATCH,
            value = "raw value",
            detail = "raw detail",
            semantics = KernelCheckFindingSemantics(
                identityDivergences = listOf(
                    kcDivergence(KernelIdentityField.RELEASE, KernelCheckDivergenceExplanation.LIVE_SYSCALL_READS_DISAGREE),
                ),
            ),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.LABEL_KERNEL_IDENTITY_SOURCES), findingLabelCopy(single))
        assertEquals(
            kcMessage(KernelCheckCopyKey.IDENTITY_MISMATCH_VALUE_ONE, kcNested(kcMessage(KernelCheckCopyKey.LABEL_KERNEL_RELEASE))),
            findingValueCopy(single),
        )
        val singleDivergence = kcDivergence(KernelIdentityField.RELEASE, KernelCheckDivergenceExplanation.LIVE_SYSCALL_READS_DISAGREE)
        assertEquals(
            kcMessage(
                KernelCheckCopyKey.DETAIL_IDENTITY_MISMATCH_ONE,
                kcNested(kcMessage(KernelCheckCopyKey.LABEL_KERNEL_RELEASE)),
                kcRaw("uname() syscall = raw-release\n/proc/sys/kernel/osrelease = other-release"),
                kcNested(kcMessage(KernelCheckCopyKey.DIVERGENCE_LIVE_SYSCALL_READS_DISAGREE)),
            ),
            singleFindingDetail(single),
        )

        val two = single.copy(
            semantics = KernelCheckFindingSemantics(
                identityDivergences = listOf(
                    singleDivergence,
                    kcDivergence(KernelIdentityField.BUILD_VERSION, KernelCheckDivergenceExplanation.OTHER_SOURCES_DISAGREE),
                ),
            ),
        )
        assertEquals(
            kcMessage(
                KernelCheckCopyKey.IDENTITY_MISMATCH_VALUE_TWO,
                kcNested(kcMessage(KernelCheckCopyKey.LABEL_KERNEL_RELEASE)),
                kcNested(kcMessage(KernelCheckCopyKey.LABEL_KERNEL_BUILD_VERSION)),
            ),
            findingValueCopy(two),
        )
        val twoDetail = singleFindingDetail(two) as UiText.Message
        assertEquals(KernelCheckCopyKey.DETAIL_IDENTITY_MISMATCH_TWO, twoDetail.key)
        assertEquals(6, twoDetail.args.size)
        assertEquals(kcNested(kcMessage(KernelCheckCopyKey.LABEL_KERNEL_BUILD_VERSION)), twoDetail.args[3])
        assertEquals(kcNested(kcMessage(KernelCheckCopyKey.DIVERGENCE_OTHER_SOURCES_DISAGREE)), twoDetail.args[5])

        val expectedExplanations = mapOf(
            KernelCheckDivergenceExplanation.LIVE_SYSCALL_READS_DISAGREE to KernelCheckCopyKey.DIVERGENCE_LIVE_SYSCALL_READS_DISAGREE,
            KernelCheckDivergenceExplanation.PROCFS_READS_DISAGREE to KernelCheckCopyKey.DIVERGENCE_PROCFS_READS_DISAGREE,
            KernelCheckDivergenceExplanation.SYSCALL_VS_PROCFS to KernelCheckCopyKey.DIVERGENCE_SYSCALL_VS_PROCFS,
            KernelCheckDivergenceExplanation.ZYGOTE_VS_SYSCALL to KernelCheckCopyKey.DIVERGENCE_ZYGOTE_VS_SYSCALL,
            KernelCheckDivergenceExplanation.ZYGOTE_VS_PROCFS to KernelCheckCopyKey.DIVERGENCE_ZYGOTE_VS_PROCFS,
            KernelCheckDivergenceExplanation.OTHER_SOURCES_DISAGREE to KernelCheckCopyKey.DIVERGENCE_OTHER_SOURCES_DISAGREE,
        )
        assertEquals(KernelCheckDivergenceExplanation.entries.toSet(), expectedExplanations.keys)
        for ((explanation, key) in expectedExplanations) {
            val finding = single.copy(
                semantics = KernelCheckFindingSemantics(
                    identityDivergences = listOf(kcDivergence(KernelIdentityField.RELEASE, explanation)),
                ),
            )
            val detail = singleFindingDetail(finding) as UiText.Message
            assertEquals(kcNested(kcMessage(key)), detail.args[2])
        }

        val fallbackValue = single.copy(semantics = null)
        assertEquals(UiText.Literal("raw value"), findingValueCopy(fallbackValue))
        assertEquals(UiText.Literal("raw detail"), singleFindingDetail(fallbackValue))
        val tooMany = single.copy(
            semantics = KernelCheckFindingSemantics(
                identityDivergences = listOf(
                    singleDivergence,
                    singleDivergence,
                    singleDivergence,
                ),
            ),
        )
        assertEquals(UiText.Literal("raw value"), findingValueCopy(tooMany))
        assertEquals(UiText.Literal("raw detail"), singleFindingDetail(tooMany))
    }

    @Test fun cveAndProbeCopyKeepsRawNamesAndUsesPluralCounts() {
        assertEquals(
            kcMessage(KernelCheckCopyKey.DETAIL_CVE_UNPATCHED, kcRaw("Soft Hyphen"), kcRaw("U+00AD")),
            cveDetailText(KernelCheckCveDetail.Unpatched("Soft Hyphen", "U+00AD")),
        )
        assertEquals(
            kcMessage(KernelCheckCopyKey.DETAIL_CVE_PARTIAL, kcRaw("Combining Grapheme Joiner"), kcRaw("U+034F")),
            cveDetailText(KernelCheckCveDetail.PartiallyPatched("Combining Grapheme Joiner", "U+034F")),
        )
        assertEquals(
            kcPlural(KernelCheckCopyKey.DETAIL_CVE_PATCHED, 7, kcCount(7)),
            cveDetailText(KernelCheckCveDetail.Patched(7)),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_CVE_INCONCLUSIVE_MIXED), cveDetailText(KernelCheckCveDetail.InconclusiveMixed))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_CVE_ZWC_STABLE), cveDetailText(KernelCheckCveDetail.ZwcInconclusive()))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_CVE_OTHER_STABLE), cveDetailText(KernelCheckCveDetail.OtherProbeInconclusive()))
        assertEquals(kcMessage(KernelCheckCopyKey.DETAIL_CVE_INSUFFICIENT), cveDetailText(KernelCheckCveDetail.InsufficientEvidence))
        assertEquals(
            kcMessage(KernelCheckCopyKey.PROBE_BYPASSED, kcRaw("Zero Width Joiner")),
            cveDetailText(KernelCheckCveDetail.ZwcInconclusive(KernelCheckProbeDetail.Bypassed("Zero Width Joiner"))),
        )
        assertEquals(
            kcMessage(KernelCheckCopyKey.PROBE_BLOCKED, kcRaw("Word Joiner")),
            probeDetailText(KernelCheckProbeDetail.Blocked("Word Joiner")),
        )
        assertEquals(
            kcMessage(KernelCheckCopyKey.PROBE_NOT_EXECUTED, kcRaw("Byte Order Mark")),
            probeDetailText(KernelCheckProbeDetail.CouldNotExecute("Byte Order Mark")),
        )
        assertEquals(kcMessage(KernelCheckCopyKey.PROBE_BASE_LISTABLE), probeDetailText(KernelCheckProbeDetail.BasePathListable))
        for (state in KernelCheckCvePatchState.entries) {
            val key = when (state) {
                KernelCheckCvePatchState.UNPATCHED -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_UNPATCHED
                KernelCheckCvePatchState.PARTIALLY_PATCHED -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_PARTIAL
                KernelCheckCvePatchState.PATCHED -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_PATCHED
                KernelCheckCvePatchState.INCONCLUSIVE -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_INCONCLUSIVE
            }
            assertEquals(kcMessage(key), cveDefaultDetailText(state))
        }
    }

    @Test fun methodsWithoutTypedCopyKeepRawSummaryAndDetailLiterals() {
        val report = kcReadyReport(
            methods = listOf(
                kcMethodResult(method = KernelCheckMethod.EMOJI_SCAN, summary = "raw summary only"),
                kcMethodResult(
                    method = KernelCheckMethod.EMOJI_SCAN,
                    summary = "raw summary with detail",
                    outcome = KernelCheckMethodOutcome.DETECTED,
                    detail = "raw method detail",
                ),
            ),
        )
        val rows = mapper.map(report).methodRows
        assertEquals(kcMessage(KernelCheckCopyKey.METHOD_EMOJI_SCAN), rows[0].label)
        assertEquals(UiText.Literal("raw summary only"), rows[0].value)
        assertTrue(rows[0].detail.isEmpty())
        assertEquals(UiText.Literal("raw summary with detail"), rows[1].value)
        assertEquals(listOf(UiText.Literal("raw method detail")), rows[1].detail)
        assertEquals(DetectorStatus.danger(), rows[1].status)
        assertTrue(rows.all { it.detailMonospace })
        assertTrue(kcMessage(KernelCheckCopyKey.TITLE) != UiText.Literal("Kernel Check"))
    }

    private fun singleFindingDetail(finding: KernelCheckFinding): UiText? =
        findingDetailLines(finding).singleOrNull()

}
