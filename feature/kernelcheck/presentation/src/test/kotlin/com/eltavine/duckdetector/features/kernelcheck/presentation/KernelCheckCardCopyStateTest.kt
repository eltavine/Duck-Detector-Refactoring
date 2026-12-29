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

class KernelCheckCardCopyStateTest {
    private val mapper = KernelCheckCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)

    @Test fun loadingCopyCoversAllPlaceholderBranches() {
        val copy = mapper.map(KernelCheckReport.loading())
        assertEquals(kcMessage(KernelCheckCopyKey.TITLE), copy.title)
        assertEquals(kcMessage(KernelCheckCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(kcMessage(KernelCheckCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_LOADING), copy.summary)
        assertEquals(listOf("IDENTITY", "BOOT", "BEHAVIOR", "NATIVE"), copy.headerFacts.map { it.fact.name })
        assertEquals(
            listOf(
                KernelCheckCopyKey.HEADER_IDENTITY,
                KernelCheckCopyKey.HEADER_BOOT,
                KernelCheckCopyKey.HEADER_BEHAVIOR,
                KernelCheckCopyKey.HEADER_NATIVE,
            ),
            copy.headerFacts.map { (it.label as UiText.Message).key },
        )
        copy.headerFacts.forEach {
            assertEquals(kcMessage(KernelCheckCopyKey.STATE_PENDING), it.value)
            assertEquals(support, it.status)
        }
        assertEquals(
            listOf("uname -a", "/proc/version", "/proc/cmdline"),
            copy.identityRows.map { (it.label as UiText.Literal).value },
        )
        copy.identityRows.forEach {
            assertEquals(kcMessage(KernelCheckCopyKey.STATE_PENDING), it.value)
            assertEquals(support, it.status)
            assertTrue(it.detail.isEmpty())
            assertTrue(it.detailMonospace)
        }
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.LABEL_KERNEL_NAMING), kcMessage(KernelCheckCopyKey.LABEL_BOOT_PARAMETERS)),
            copy.anomalyRows.map { it.label },
        )
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.LABEL_CVE_PATCH_STATE), UiText.Literal("kptr_restrict")),
            copy.behaviorRows.map { it.label },
        )
        assertEquals(listOf(kcMessage(KernelCheckCopyKey.IMPACT_GATHERING)), copy.impactItems.map { it.text })
        assertEquals(support, copy.impactItems.single().status)
        assertEquals(13, copy.methodRows.size)
        assertEquals(kcMessage(KernelCheckCopyKey.METHOD_EMOJI_SCAN), copy.methodRows.first().label)
        copy.methodRows.forEach {
            assertEquals(kcMessage(KernelCheckCopyKey.STATE_PENDING), it.value)
            assertEquals(support, it.status)
            assertTrue(it.detail.isEmpty())
        }
        assertEquals(
            listOf(
                KernelCheckCopyKey.LABEL_KEYWORD_FAMILIES_CHECKED,
                KernelCheckCopyKey.LABEL_CMDLINE_RULES_CHECKED,
                KernelCheckCopyKey.LABEL_HARD_FINDINGS,
                KernelCheckCopyKey.LABEL_INFO_FINDINGS,
                KernelCheckCopyKey.LABEL_CVE_PATCH_STATE,
                KernelCheckCopyKey.LABEL_IDENTITY_SOURCES,
                KernelCheckCopyKey.LABEL_NATIVE_LIBRARY,
            ),
            copy.scanRows.map { (it.label as UiText.Message).key },
        )
        copy.scanRows.forEach { assertEquals(kcMessage(KernelCheckCopyKey.STATE_PENDING), it.value) }
        with(copy.sections) {
            assertEquals(
                listOf(
                    KernelCheckCopyKey.SECTION_IDENTITY,
                    KernelCheckCopyKey.SECTION_ANOMALIES,
                    KernelCheckCopyKey.SECTION_BEHAVIOR,
                    KernelCheckCopyKey.SECTION_IMPACT,
                    KernelCheckCopyKey.SECTION_METHODS,
                    KernelCheckCopyKey.SECTION_SCAN,
                ),
                listOf(identity, anomalies, behavior, impact, methods, scan).map { (it as UiText.Message).key },
            )
        }
    }

    @Test fun failedCopyKeepsRawErrorLiteralAndFallsBackForMissingError() {
        val failed = mapper.map(KernelCheckReport.failed("native bridge exploded: EACCES"))
        assertEquals(kcMessage(KernelCheckCopyKey.SUBTITLE_FAILED), failed.subtitle)
        assertEquals(kcMessage(KernelCheckCopyKey.VERDICT_FAILED), failed.verdict)
        assertEquals(UiText.Literal("native bridge exploded: EACCES"), failed.summary)
        assertEquals(UiText.Literal("native bridge exploded: EACCES"), failed.impactItems.single().text)
        assertEquals(DetectorStatus.info(InfoKind.ERROR), failed.impactItems.single().status)
        failed.headerFacts.forEach {
            assertEquals(kcMessage(KernelCheckCopyKey.STATE_ERROR), it.value)
            assertEquals(DetectorStatus.info(InfoKind.ERROR), it.status)
        }
        failed.identityRows.forEach {
            assertEquals(kcMessage(KernelCheckCopyKey.STATE_ERROR), it.value)
            assertTrue(it.detail.isEmpty())
            assertTrue(it.detailMonospace)
        }
        (failed.anomalyRows + failed.behaviorRows + failed.scanRows).forEach {
            assertEquals(kcMessage(KernelCheckCopyKey.STATE_ERROR), it.value)
        }
        failed.methodRows.forEach {
            assertEquals(kcMessage(KernelCheckCopyKey.STATE_FAILED), it.value)
            assertEquals(DetectorStatus.info(InfoKind.ERROR), it.status)
        }

        val blank = mapper.map(kcReadyReport(stage = KernelCheckStage.FAILED, errorMessage = null, nativeAvailable = false))
        assertEquals(kcMessage(KernelCheckCopyKey.SUBTITLE_FAILED), blank.subtitle)
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_FAILED), blank.summary)
        assertEquals(kcMessage(KernelCheckCopyKey.IMPACT_FAILED), blank.impactItems.single().text)
    }

    @Test fun cleanNativeReportPreservesCanonicalFieldsAndAttachesCopy() {
        val report = kcReadyReport(checkedKeywordCount = 17, checkedCmdlineRuleCount = 9)
        val model = KernelCheckCardModelMapper().map(report)
        assertEquals("Kernel Check", model.title)
        assertEquals("17 keyword families · 9 cmdline rules · native /proc", model.subtitle)
        assertEquals(DetectorStatus.allClear(), model.status)
        assertEquals("No suspicious kernel markers", model.verdict)
        assertEquals("Kernel identity, boot parameters, and behavior heuristics stayed within expected bounds.", model.summary)
        assertEquals(listOf("Clean", "Clean", "OK", "Loaded"), model.headerFacts.map { it.value })
        assertEquals(listOf("Identity", "Boot", "Behavior", "Native"), model.headerFacts.map { it.label })
        assertEquals(3, model.identityRows.size)
        model.identityRows.forEach {
            assertEquals("Captured", it.value)
            assertTrue(it.detail!!.isNotBlank())
            assertTrue(it.detailMonospace)
        }
        assertEquals("Anomalies", model.anomalyRows.single().label)
        assertEquals("Clean", model.anomalyRows.single().value)
        assertEquals("No hard kernel naming or boot-time anomaly surfaced.", model.anomalyRows.single().detail)
        assertEquals(listOf("CVE-2024-43093", "kptr_restrict"), model.behaviorRows.map { it.label })
        assertEquals(listOf("Patched", "Protected"), model.behaviorRows.map { it.value })
        assertEquals("The tested bypass characters were blocked.", model.behaviorRows[0].detail)
        assertEquals("Kernel addresses remained hidden during the native probe.", model.behaviorRows[1].detail)
        assertEquals(mapper.map(report), model.copy)
        assertEquals(kcMessage(KernelCheckCopyKey.TITLE), model.copy.title)
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_CLEAN), model.copy.summary)

        val exported = model.toDetectorReport()
        assertEquals("Kernel Check", exported.title)
        assertEquals("No suspicious kernel markers", exported.verdict)
        assertEquals(listOf("Clean", "Clean", "OK", "Loaded"), exported.quickFacts.map { it.value })
        val rows = exported.blocks.filterIsInstance<ReportBlock.Rows>()
        assertEquals(listOf("Identity", "Anomalies", "Behavior", "Methods", "Scan"), rows.map { it.title })
        assertEquals("No hard kernel naming or boot-time anomaly surfaced.", rows[1].rows.single().detail)
        assertEquals("Kernel addresses remained hidden during the native probe.", rows[2].rows[1].detail)
        val bullets = exported.blocks.filterIsInstance<ReportBlock.Bullets>().single()
        assertEquals("Impact & Guidance", bullets.title)
        assertEquals(
            listOf(
                "No suspicious naming, boot parameter, or behavior signal surfaced.",
                "This remains heuristic evidence rather than proof of a fully stock device.",
            ),
            bullets.items,
        )
    }

    @Test fun readyHeaderFactsAndBehaviorRowsFollowTypedSignals() {
        val cleanWithNoData = mapper.map(
            kcReadyReport(unameOutput = "", procVersion = "", procCmdline = "", nativeAvailable = true),
        )
        assertEquals(
            listOf(
                kcMessage(KernelCheckCopyKey.STATE_NA),
                kcMessage(KernelCheckCopyKey.STATE_CLEAN),
                kcMessage(KernelCheckCopyKey.STATE_OK),
                kcMessage(KernelCheckCopyKey.STATE_LOADED),
            ),
            cleanWithNoData.headerFacts.map { it.value },
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_UNAVAILABLE), cleanWithNoData.identityRows[0].value)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.IDENTITY_NO_DATA, kcRaw("uname -a"))),
            cleanWithNoData.identityRows[0].detail,
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_CLEAN), cleanWithNoData.anomalyRows.single().value)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.ANOMALIES_NONE_NATIVE)),
            cleanWithNoData.anomalyRows.single().detail,
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_PROTECTED), cleanWithNoData.behaviorRows[1].value)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_HIDDEN)),
            cleanWithNoData.behaviorRows[1].detail,
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_LOADED), cleanWithNoData.scanRows.last().value)
        assertEquals(DetectorStatus.allClear(), cleanWithNoData.scanRows.last().status)

        val fallback = mapper.map(kcReadyReport(nativeAvailable = false, procCmdline = ""))
        assertEquals(
            listOf(
                kcMessage(KernelCheckCopyKey.STATE_CLEAN),
                kcMessage(KernelCheckCopyKey.STATE_NA),
                kcMessage(KernelCheckCopyKey.STATE_PARTIAL),
                kcMessage(KernelCheckCopyKey.STATE_NA),
            ),
            fallback.headerFacts.map { it.value },
        )
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_LIMITED), fallback.anomalyRows.single().value)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.ANOMALIES_NONE_FALLBACK)),
            fallback.anomalyRows.single().detail,
        )
        assertEquals(support, fallback.anomalyRows.single().status)
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_UNAVAILABLE), fallback.behaviorRows[1].value)
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_UNVERIFIED)),
            fallback.behaviorRows[1].detail,
        )
        assertEquals(kcMessage(KernelCheckCopyKey.VERDICT_REDUCED), fallback.verdict)
        assertEquals(kcMessage(KernelCheckCopyKey.SUMMARY_REDUCED), fallback.summary)
        assertEquals(
            listOf(
                kcMessage(KernelCheckCopyKey.IMPACT_FALLBACK_NO_NATIVE),
                kcMessage(KernelCheckCopyKey.IMPACT_SUPPORT_ONLY_REDUCED),
            ),
            fallback.impactItems.map { it.text },
        )
        assertEquals(listOf(support, support), fallback.impactItems.map { it.status })
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_UNAVAILABLE), fallback.scanRows.last().value)
        assertEquals(support, fallback.scanRows[2].status)
        assertEquals(UiText.Literal("0"), fallback.scanRows[3].value)
        assertEquals(support, fallback.scanRows[3].status)
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_PATCHED), fallback.scanRows[4].value)
        assertEquals(DetectorStatus.allClear(), fallback.scanRows[4].status)

        val bootFromCmdline = mapper.map(kcReadyReport(nativeAvailable = false, procCmdline = "console=ttyS0"))
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_CLEAN), bootFromCmdline.headerFacts[1].value)
        val bootFromNative = mapper.map(kcReadyReport(nativeAvailable = true, procCmdline = ""))
        assertEquals(kcMessage(KernelCheckCopyKey.STATE_CLEAN), bootFromNative.headerFacts[1].value)
    }

}
