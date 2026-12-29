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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeReport
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeAnomalyCountCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCollapsedCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceItemCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustSummaryCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class TeeReportCopyTextTest {

    private fun item(
        key: TeeReportCopyKey? = TeeReportCopyKey.SUMMARY_LOADING,
        level: TeeSignalLevel = TeeSignalLevel.WARN,
    ) = TeeEvidenceItem(
        title = "canonical title",
        body = "canonical body",
        level = level,
        copy = key?.let {
            TeeEvidenceItemCopy(
                title = DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_LOADING),
                body = DomainCopyText.Message<TeeCopyKey>(it),
            )
        },
    )

    @Test
    fun `headline copy covers every verdict and consistent sub-branch`() {
        val reached = mutableSetOf<TeeReportCopyKey>()
        fun collect(verdict: TeeVerdict, extra: List<TeeEvidenceItem>, native: Boolean, limited: Boolean) {
            val text = headlineCopyFor(verdict, extra, native, limited)
            reached += (text as DomainCopyText.Message<TeeCopyKey>).key as TeeReportCopyKey
        }
        val extra = listOf(item())
        collect(TeeVerdict.CONSISTENT, extra, true, false)
        collect(TeeVerdict.CONSISTENT, emptyList(), false, false)
        collect(TeeVerdict.CONSISTENT, emptyList(), true, true)
        collect(TeeVerdict.CONSISTENT, emptyList(), true, false)
        TeeVerdict.entries.filter { it != TeeVerdict.CONSISTENT }
            .forEach { collect(it, emptyList(), true, false) }
        reached += ((TeeReport.failed("raw").copy?.headline as DomainCopyText.Message<TeeCopyKey>).key as TeeReportCopyKey)
        assertEquals(
            TeeReportCopyKey.entries.filter { it.name.startsWith("HEADLINE_") }.toSet(),
            reached,
        )
    }

    @Test
    fun `consistent summary quotes typed indicator body or stays untyped when source lacks copy`() {
        val artifacts = baseArtifacts()
        val quoted = summaryCopyFor(
            TeeVerdict.CONSISTENT, artifacts, emptyList(), emptyList(),
            listOf(item(TeeReportCopyKey.SUMMARY_LOADING)), nativeProbesAvailable = true,
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(
                TeeReportCopyKey.SUMMARY_CONSISTENT_WITH_INDICATOR,
                listOf(DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_LOADING))),
            ),
            quoted,
        )
        assertNull(
            summaryCopyFor(
                TeeVerdict.CONSISTENT, artifacts, emptyList(), emptyList(),
                listOf(item(key = null)), nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_CONSISTENT_COVERAGE_LIMITED),
            summaryCopyFor(
                TeeVerdict.CONSISTENT, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true, keystoreCoverageLimited = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_CONSISTENT_NATIVE_AVAILABLE),
            summaryCopyFor(
                TeeVerdict.CONSISTENT, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_CONSISTENT_NATIVE_UNAVAILABLE),
            summaryCopyFor(
                TeeVerdict.CONSISTENT, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = false,
            ),
        )
    }

    @Test
    fun `summary copy follows policy evidence and keeps raw collection error as literal`() {
        val artifacts = baseArtifacts()
        val body = DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_LOADING)
        assertEquals(
            body,
            summaryCopyFor(
                TeeVerdict.TAMPERED, artifacts, listOf(item(TeeReportCopyKey.SUMMARY_LOADING)),
                emptyList(), emptyList(), nativeProbesAvailable = true,
            ),
        )
        assertNull(
            summaryCopyFor(
                TeeVerdict.TAMPERED, artifacts, listOf(item(key = null)), emptyList(),
                emptyList(), nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_TAMPERED_FALLBACK),
            summaryCopyFor(
                TeeVerdict.TAMPERED, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            body,
            summaryCopyFor(
                TeeVerdict.SUSPICIOUS, artifacts, emptyList(),
                listOf(item(TeeReportCopyKey.SUMMARY_LOADING)),
                emptyList(), nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_SUSPICIOUS_FALLBACK),
            summaryCopyFor(
                TeeVerdict.SUSPICIOUS, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true,
            ),
        )
        val failed = artifacts.copy(snapshot = artifacts.snapshot.copy(errorMessage = "raw error"))
        assertEquals(
            DomainCopyText.Literal("raw error"),
            summaryCopyFor(
                TeeVerdict.BROKEN, failed, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_BROKEN_FALLBACK),
            summaryCopyFor(
                TeeVerdict.BROKEN, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_INCONCLUSIVE),
            summaryCopyFor(
                TeeVerdict.INCONCLUSIVE, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true,
            ),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.SUMMARY_LOADING),
            summaryCopyFor(
                TeeVerdict.LOADING, artifacts, emptyList(), emptyList(), emptyList(),
                nativeProbesAvailable = true,
            ),
        )
    }

    @Test
    fun `collapsed summary uses message variants and count plurals`() {
        val reached = mutableSetOf<TeeCollapsedCopyKey>()
        fun collect(verdict: TeeVerdict, extra: List<TeeEvidenceItem> = emptyList(), native: Boolean = true) {
            val text = collapsedSummaryCopyFor(verdict, extra, extra, extra, native)
            reached += ((text as DomainCopyText.Message<TeeCopyKey>).key as TeeCollapsedCopyKey)
        }
        collect(TeeVerdict.CONSISTENT, extra = listOf(item()))
        collect(TeeVerdict.CONSISTENT, native = false)
        reached += (collapsedSummaryCopyFor(
            TeeVerdict.CONSISTENT, emptyList(), emptyList(), emptyList(), true,
            keystoreCoverageLimited = true,
        ) as DomainCopyText.Message<TeeCopyKey>).key as TeeCollapsedCopyKey
        collect(TeeVerdict.CONSISTENT)
        listOf(TeeVerdict.BROKEN, TeeVerdict.INCONCLUSIVE, TeeVerdict.LOADING).forEach { collect(it) }
        reached += ((TeeReport.failed("raw").copy?.collapsedSummary as DomainCopyText.Message<TeeCopyKey>).key as TeeCollapsedCopyKey)
        assertEquals(TeeCollapsedCopyKey.entries.toSet(), reached)

        val tampered = collapsedSummaryCopyFor(
            TeeVerdict.TAMPERED, listOf(item(), item()), emptyList(), emptyList(), true,
        ) as DomainCopyText.Plural<TeeCopyKey>
        assertEquals(TeeAnomalyCountCopyKey.TAMPERED, tampered.key)
        assertEquals(2L, tampered.count)
        assertEquals(listOf<TeeTextArg>(DomainCopyArg.Count(2L)), tampered.args)
        val suspicious = collapsedSummaryCopyFor(
            TeeVerdict.SUSPICIOUS, emptyList(), listOf(item()), emptyList(), true,
        ) as DomainCopyText.Plural<TeeCopyKey>
        assertEquals(TeeAnomalyCountCopyKey.SUSPICIOUS, suspicious.key)
        assertEquals(1L, suspicious.count)
    }

    @Test
    fun `trust summary nests typed root chain and optional components`() {
        val artifacts = baseArtifacts()
        val text = trustSummaryCopyFor(artifacts) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeTrustSummaryCopyKey.TEMPLATE, text.key)
        val args = text.args
        val root = (args[0] as DomainCopyArg.Nested).text
        val chain = (args[1] as DomainCopyArg.Nested).text
        assertEquals(TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE, (root as DomainCopyText.Message<TeeCopyKey>).key)
        assertEquals(TeeTrustSummaryCopyKey.CHAIN_VERIFIED, (chain as DomainCopyText.Message<TeeCopyKey>).key)
        assertEquals(DomainCopyArg.Literal(""), args[2])
        assertEquals(DomainCopyArg.Literal(""), args[3])

        val reached = mutableSetOf<TeeHeaderValueCopyKey>()
        TeeTrustRoot.entries.forEach { root ->
            val result = trustSummaryCopyFor(
                artifacts.copy(
                    trust = artifacts.trust.copy(trustRoot = root),
                    chainValidation = artifacts.chainValidation.copy(verified = false, observationOnly = false, unsupportedIssuer = false),
                ),
            ) as DomainCopyText.Message<TeeCopyKey>
            val rootArg = (result.args.first() as DomainCopyArg.Nested).text as DomainCopyText.Message<TeeCopyKey>
            reached += rootArg.key as TeeHeaderValueCopyKey
        }
        assertEquals(
            setOf(
                TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE,
                TeeHeaderValueCopyKey.TRUST_ROOT_AOSP,
                TeeHeaderValueCopyKey.TRUST_ROOT_FACTORY,
                TeeHeaderValueCopyKey.TRUST_ROOT_UNKNOWN,
            ),
            reached,
        )
    }

    @Test
    fun `reducer attaches typed copy while retaining canonical headline and summary`() {
        val artifacts = baseArtifacts()
        val report = TeeReportReducer().reduce(artifacts)
        val copy = report.copy
        assertNotNull(copy)
        assertNotNull(copy?.headline)
        assertNotNull(copy?.trustSummary)
        assertNotNull(copy?.collapsedSummary)
        assertEquals(headlineFor(report.verdict, emptyList(), true), report.headline)
        assertEquals(
            summaryFor(
                report.verdict, artifacts, emptyList(), emptyList(), emptyList(), true,
            ),
            report.summary,
        )
    }
}
