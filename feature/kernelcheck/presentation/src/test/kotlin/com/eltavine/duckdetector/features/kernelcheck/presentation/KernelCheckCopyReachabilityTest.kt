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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCveDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCvePatchState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckDivergenceExplanation
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSemantics
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSeverity
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckReport
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckStage
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentityField
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentitySurface
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCardCopyMapper
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCopyKey
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckCardCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelCheckCopyReachabilityTest {
    @Test fun everyCopyKeyIsReachableThroughTypedMapperBranches() {
        val keys = mutableSetOf<KernelCheckCopyKey>()
        val literals = mutableListOf<String>()
        val mapper = KernelCheckCardCopyMapper()
        for (report in reachabilityReports()) {
            collect(mapper.map(report), keys, literals)
        }
        val missing = KernelCheckCopyKey.entries.toSet() - keys
        assertEquals("Unreachable copy keys: $missing", emptySet<KernelCheckCopyKey>(), missing)
        assertEquals(KernelCheckCopyKey.entries.toSet(), keys)
        assertEquals(169, keys.size)
        assertTrue(literals.contains("raw failure text"))
        assertTrue(literals.contains("Linux version raw-uname"))
        assertTrue(literals.contains("raw-detail-suspicious_cmdline"))
        assertTrue(literals.contains("kptr_restrict = 0"))
        assertTrue(literals.contains("raw-label-cve_patch_state"))
        assertTrue(literals.contains("raw summary only"))
        assertTrue(literals.contains("raw method detail"))
        assertTrue(literals.contains("0x410fd034"))
    }

    private fun reachabilityReports(): List<KernelCheckReport> {
        val loading = KernelCheckReport.loading()
        val failed = KernelCheckReport.failed("raw failure text")
        val failedWithoutMessage = kcReadyReport(
            stage = KernelCheckStage.FAILED,
            errorMessage = null,
            nativeAvailable = false,
        )
        val clean = kcReadyReport(
            identityReads = listOf(
                kcRead(KernelIdentityField.RELEASE, KernelIdentitySurface.ZYGOTE_SNAPSHOT, "Linux version raw"),
                kcRead(KernelIdentityField.RELEASE, KernelIdentitySurface.LIVE_SYSCALL, "Linux version raw"),
                kcRead(KernelIdentityField.BUILD_VERSION, KernelIdentitySurface.PROCFS, "raw build"),
            ),
        )
        val noIdentityData = kcReadyReport(
            unameOutput = "",
            procVersion = "",
            procCmdline = "",
        )
        val fallback = kcReadyReport(nativeAvailable = false, procCmdline = "")
        val unpatched = kcReadyReport(cvePatchState = KernelCheckCvePatchState.UNPATCHED)
        val partiallyPatched = kcReadyReport(cvePatchState = KernelCheckCvePatchState.PARTIALLY_PATCHED)
        val inconclusive = kcReadyReport(cvePatchState = KernelCheckCvePatchState.INCONCLUSIVE)
        val reviewKptr = kcReadyReport(
            kptrExposed = true,
            infoFindings = listOf(
                kcFinding(
                    KernelCheckFindingKind.KPTR_EXPOSED,
                    severity = KernelCheckFindingSeverity.INFO,
                    semantics = KernelCheckFindingSemantics(rawDetail = false),
                ),
            ),
        )
        val cpuMismatch = kcReadyReport(
            dangerFindings = listOf(
                kcFinding(
                    KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH,
                    semantics = KernelCheckFindingSemantics(
                        count = 1,
                        cpuObservations = kcCpuObservationDetails(),
                    ),
                    detail = "raw cpu observation",
                ),
            ),
        )
        val identityExplanations = listOf(
            KernelCheckDivergenceExplanation.LIVE_SYSCALL_READS_DISAGREE,
            KernelCheckDivergenceExplanation.PROCFS_READS_DISAGREE,
            KernelCheckDivergenceExplanation.SYSCALL_VS_PROCFS,
            KernelCheckDivergenceExplanation.ZYGOTE_VS_SYSCALL,
            KernelCheckDivergenceExplanation.ZYGOTE_VS_PROCFS,
            KernelCheckDivergenceExplanation.OTHER_SOURCES_DISAGREE,
        )
        val identityMismatch = kcReadyReport(
            dangerFindings = identityExplanations.mapIndexed { index, explanation ->
                val divergences = if (index == 1) {
                    listOf(
                        kcDivergence(KernelIdentityField.RELEASE, explanation),
                        kcDivergence(
                            KernelIdentityField.BUILD_VERSION,
                            KernelCheckDivergenceExplanation.OTHER_SOURCES_DISAGREE,
                        ),
                    )
                } else {
                    listOf(kcDivergence(KernelIdentityField.RELEASE, explanation))
                }
                kcFinding(
                    KernelCheckFindingKind.KERNEL_IDENTITY_MISMATCH,
                    semantics = KernelCheckFindingSemantics(identityDivergences = divergences),
                    detail = "raw identity detail $index",
                )
            },
            identityReads = listOf(
                kcRead(KernelIdentityField.RELEASE, KernelIdentitySurface.LIVE_SYSCALL, "raw live value"),
                kcRead(KernelIdentityField.RELEASE, KernelIdentitySurface.PROCFS, "raw proc value"),
            ),
        )
        val allFindings = kcReadyReport(
            dangerFindings = listOf(
                kcFinding(KernelCheckFindingKind.EMOJI, semantics = KernelCheckFindingSemantics()),
                kcFinding(KernelCheckFindingKind.CHINESE_CHARS, semantics = KernelCheckFindingSemantics()),
                kcFinding(
                    KernelCheckFindingKind.NON_LATIN_SCRIPTS,
                    semantics = KernelCheckFindingSemantics(args = listOf("Han, Cyrillic", "样本 Ж")),
                ),
                kcFinding(
                    KernelCheckFindingKind.NON_LATIN_SCRIPTS,
                    semantics = KernelCheckFindingSemantics(args = listOf("", "raw samples")),
                ),
                kcFinding(KernelCheckFindingKind.TELEGRAM_REF, semantics = KernelCheckFindingSemantics()),
                kcFinding(KernelCheckFindingKind.AT_MENTION, semantics = KernelCheckFindingSemantics()),
                kcFinding(KernelCheckFindingKind.CUSTOM_KERNEL, semantics = KernelCheckFindingSemantics()),
                kcFinding(
                    KernelCheckFindingKind.NON_RELEASE_KERNEL_VERSION,
                    semantics = KernelCheckFindingSemantics(args = listOf("7")),
                ),
                kcFinding(
                    KernelCheckFindingKind.SUSPICIOUS_CMDLINE,
                    value = "3 hit(s)",
                    detail = "raw-detail-suspicious_cmdline",
                    semantics = KernelCheckFindingSemantics(count = 3),
                ),
                kcFinding(
                    KernelCheckFindingKind.KPTR_EXPOSED,
                    semantics = KernelCheckFindingSemantics(rawDetail = true),
                    detail = "kptr_restrict = 0",
                ),
                kcFinding(
                    KernelCheckFindingKind.CVE_PATCH_STATE,
                    semantics = KernelCheckFindingSemantics(
                        cvePatchState = KernelCheckCvePatchState.PATCHED,
                        cveDetail = KernelCheckCveDetail.Patched(7),
                    ),
                ),
            ),
        )
        val methodCoverage = kcReadyReport(methods = kcCveDetailCoverageMethods())
        return listOf(
            loading,
            failed,
            failedWithoutMessage,
            clean,
            noIdentityData,
            fallback,
            unpatched,
            partiallyPatched,
            inconclusive,
            reviewKptr,
            cpuMismatch,
            identityMismatch,
            allFindings,
            methodCoverage,
        )
    }

    private fun collect(copy: KernelCheckCardCopy, keys: MutableSet<KernelCheckCopyKey>, literals: MutableList<String>) {
        collect(copy.title, keys, literals)
        collect(copy.subtitle, keys, literals)
        collect(copy.verdict, keys, literals)
        collect(copy.summary, keys, literals)
        copy.headerFacts.forEach { fact ->
            collect(fact.label, keys, literals)
            collect(fact.value, keys, literals)
        }
        listOf(
            copy.identityRows,
            copy.anomalyRows,
            copy.behaviorRows,
            copy.methodRows,
            copy.scanRows,
        ).flatten().forEach { row ->
            collect(row.label, keys, literals)
            collect(row.value, keys, literals)
            row.detail.forEach { collect(it, keys, literals) }
        }
        copy.impactItems.forEach { collect(it.text, keys, literals) }
        with(copy.sections) {
            listOf(identity, anomalies, behavior, impact, methods, scan).forEach { collect(it, keys, literals) }
        }
    }

    private fun collect(text: UiText, keys: MutableSet<KernelCheckCopyKey>, literals: MutableList<String>) {
        when (text) {
            is UiText.Literal -> literals += text.value
            is UiText.Message -> {
                keys += text.key as KernelCheckCopyKey
                text.args.forEach { collect(it, keys, literals) }
            }

            is UiText.Plural -> {
                keys += text.key as KernelCheckCopyKey
                text.args.forEach { collect(it, keys, literals) }
            }
        }
    }

    private fun collect(arg: TextArg, keys: MutableSet<KernelCheckCopyKey>, literals: MutableList<String>) {
        when (arg) {
            is TextArg.Literal -> literals += arg.value
            is TextArg.Count -> Unit
            is TextArg.Nested -> collect(arg.text, keys, literals)
        }
    }
}
